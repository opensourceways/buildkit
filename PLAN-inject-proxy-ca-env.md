# 计划：`--proxy-network` 下为不读系统信任库的工具注入 CA 环境变量

- 分支：`v0.33.0-inject-env`（基点 = tag `v0.33.0`，`dddd5621a`）
- 状态：**仅计划，尚未改动任何代码**
- 目标：开启 `--proxy-network` 时，BuildKit 已经会把自签代理 CA 追加进 rootfs 的系统 trust bundle，
  但 pip / requests / git / Node 等工具不读系统 trust bundle，导致 HTTPS 走代理时校验失败。
  需要在不修改用户 Dockerfile 的前提下，自动向被代理的 exec 注入指向该 bundle 的 CA 环境变量。

---

## 一、已确认的代码事实（在 v0.33.0 上逐一核对）

| # | 事实 | 位置 |
|---|---|---|
| 1 | 签名为 `InjectProxyCA(rootfsPath string, caPEM []byte) (func() error, error)`，只返回 cleanup，**不返回路径** | `executor/proxyca_linux.go:37` |
| 2 | `bundle` 变量存的是 `fs.RootPath` 解析后的**宿主路径**；**容器内路径是被丢弃的循环变量 `name`** | `executor/proxyca_linux.go:47-57` |
| 3 | 三个 no-op 分支：caPEM 为空 / 未找到 bundle / CA 已存在 | `executor/proxyca_linux.go:38-40`、`58-60`、`66-68` |
| 4 | 非 Linux stub 必须同步改签名 | `executor/proxyca_unsupported.go:6` |
| 5 | 单测直接使用两个返回值，签名变更会打断 | `executor/proxyca_linux_test.go:33` |
| 6 | 只有两个调用点（均只在 `Run` 路径，不在 gateway `Exec` 路径） | `executor/runcexecutor/executor.go:281-287`、`executor/containerdexecutor/executor.go:197-204` |
| 7 | **顺序可行**：runc 中 `meta.Env` 在 `:216` 设 proxy env，`InjectProxyCA` 在 `:282`，`oci.GenerateSpec(ctx, meta, ...)` 在 `:314` → 在 `:287` 之后追加 `meta.Env` 会被 spec 采纳 | `executor/runcexecutor/executor.go:216,282,314` |
| 8 | containerd 中两者同块，`createOCISpec` 紧随其后 | `executor/containerdexecutor/executor.go:197-206` |
| 9 | env 只进 `spec.Process.Env`，**不落盘、不进镜像层** → 无需"清理 env"，只有文件需要回滚（机制详见 §二） | `executor/runcexecutor/executor.go:521-523` |
| 10 | `FilterProxyEnv` 白名单 `proxyEnvNames` 只含 8 个 proxy 变量；**新增的 CA 变量绝不能加进这个白名单**（原因见 §五.6） | `util/network/proxy.go:38-50`、`executor/runcexecutor/executor.go:498-501` |
| 11 | **gateway `Exec` 路径不注入 CA**（只做 proxy env 的 re-filter），两个 executor 都一样 | `executor/runcexecutor/executor.go:453-527`、`executor/containerdexecutor/executor.go:282,330-352` |
| 12 | 已有集成测试断言 CA 进了 bundle、NetModeNone 不注入 | `client/policy_test.go:89-91` |
| 13 | 文档已描述 CA 注入，需补 env 说明 | `docs/proxy.md:92-94` |

---

## 二、机制说明：为什么 env 不需要"清理"

`meta.Env` 是**每次 exec 现算的运行时状态**，其生命周期严格限定在单次 exec 之内：

1. **起点**：`Run` 从 `executor.ProcessInfo.Meta` 取到 `meta`，
   若是代理命名空间则先叠加 proxy env（`runcexecutor:216`）。
2. **传递**：`oci.GenerateSpec(ctx, meta, ...)`（`runcexecutor:314`）把 `meta.Env` 写进本次生成的
   OCI spec，最终落到 bundle 内 `config.json` 的 `spec.Process.Env`（`runcexecutor:521-523`）。
3. **终点**：runc / containerd 按该 spec 启动进程；进程退出后，本次 exec 的 bundle 即被销毁。

由此得到三条结论：

- **只进 `config.json`，不进 rootfs**：`spec.Process.Env` 属于本次 exec 的 OCI 运行时配置，
  不写入 rootfs 文件系统。
- **不进最终镜像层**：镜像层来自 rootfs 快照的 diff。env 从未落到 rootfs，因此既不会被 commit，
  也不会出现在导出的镜像里。
- **无需回滚**：下一次 exec 会重新从 `ProcessInfo.Meta` 现算 `meta.Env`，上一次的注入不会残留。

**对比：CA 文件注入必须回滚。**
`InjectProxyCA` 直接改写 rootfs 内的 `/etc/ssl/certs/ca-certificates.crt` 等文件，
这些改动**是 rootfs diff 的一部分**，不清理就会被 commit 进镜像层。
所以 `cleanProxyCA` 是必需的（`runcexecutor:286`、`containerdexecutor:203`）。

**结论：只有文件需要 `cleanProxyCA`，env 天然"用完即弃"。**
这也正是本方案优于在 Dockerfile 里写 `ENV PIP_CERT=...` 的根本原因——
后者会把路径固化进镜像层，而运行时该 CA 早已被回滚，属于埋雷。

---

## 三、设计决定

### 3.1 注入的 6 个环境变量（用户指定，全部包含）

取值统一为 **`InjectProxyCA` 实际命中的那个 bundle 的容器内路径**
（例如 `/etc/ssl/certs/ca-certificates.crt`，RHEL 系则为 `/etc/pki/tls/certs/ca-bundle.crt`）。

| 变量 | 覆盖的工具链 |
|---|---|
| `SSL_CERT_FILE` | OpenSSL 系（curl 底层、Python `ssl` 模块、Ruby 等） |
| `CURL_CA_BUNDLE` | curl / libcurl |
| `REQUESTS_CA_BUNDLE` | requests / urllib3（含 pip 内置的 vendored requests） |
| `PIP_CERT` | pip（`--cert` 等价，优先级最高） |
| `GIT_SSL_CAINFO` | git（`http.sslCAInfo` 等价） |
| `NODE_EXTRA_CA_CERTS` | Node.js（>= 7.3，**追加**到 Node 内置 CA，语义与我们的 append 一致） |

这 6 个变量的值都是**文件路径**（不是目录），因此同一个 bundle 路径可以通用。

### 3.2 行为约定

1. **只在真的注入了 CA 时设置**。bundle 路径为空（caPEM 为空 / 未找到 bundle）时，
   **一个变量都不设**——否则工具会因指向不存在的文件而直接报错，比不设更糟。
2. **不覆盖用户已设置的同名变量**（用户可能指向内网自签 CA）。
   仅当 `meta.Env` 中不存在该名字时才追加。
3. 只对**被代理的 exec** 注入（即 `namespace` 实现了 `network.ProxyNamespace` 的分支）；
   `NetModeNone` 的 exec 不注入，与 CA 文件注入范围严格一致。
4. 变量值必须是**容器内路径**，不能是宿主 rootfs 路径。

---

## 四、实施步骤

### 步骤 1 — `InjectProxyCA` 回传容器内路径

文件：`executor/proxyca_linux.go`

```go
// InjectProxyCA 把 caPEM 追加进 rootfs 的系统 trust bundle，
// 返回实际命中的容器内 bundle 路径（未注入时为空串）与只回滚该 CA 的 cleanup。
func InjectProxyCA(rootfsPath string, caPEM []byte) (bundlePath string, cleanup func() error, err error)
```

- 扫描循环中同时记录宿主路径与容器内路径：`bundle, bundleName = p, name`
- `len(caPEM) == 0` → `("", noop, nil)`
- 未找到 bundle → `("", noop, nil)`
- **CA 已存在 → `(name, noop, nil)`**（bundle 里已有该 CA，工具仍可用，不能返回空串）
- 正常注入 → `(name, cleanupFn, nil)`

### 步骤 2 — 同步非 Linux stub

文件：`executor/proxyca_unsupported.go`

```go
func InjectProxyCA(rootfsPath string, caPEM []byte) (string, func() error, error) {
    return "", func() error { return nil }, nil
}
```

### 步骤 3 — 新增平台无关的 helper

文件：`executor/env.go`（无 build tag，供两个 executor 共用）

```go
// AppendEnvIfAbsent 仅在 env 中不存在同名项时追加，避免覆盖用户自设的值。
func AppendEnvIfAbsent(env []string, entries ...string) []string

// proxyCAEnvNames 是不读系统 trust store 的 TLS 工具链所用的 CA 变量。
var proxyCAEnvNames = []string{
    "SSL_CERT_FILE",
    "CURL_CA_BUNDLE",
    "REQUESTS_CA_BUNDLE",
    "PIP_CERT",
    "GIT_SSL_CAINFO",
    "NODE_EXTRA_CA_CERTS",
}

// ProxyCAEnv 返回把上述变量指向 bundlePath 的 env 项；bundlePath 为空时返回 nil。
func ProxyCAEnv(bundlePath string) []string
```

放在 `env.go` 而非 `proxyca_linux.go`，是为了让 executor 侧调用点不带平台条件编译。

### 步骤 4 — 两个 executor 接上

`executor/runcexecutor/executor.go`，紧接 `:287` 之后：

```go
if proxyNS, ok := namespace.(network.ProxyNamespace); ok {
    bundlePath, cleanProxyCA, err := executor.InjectProxyCA(rootFSPath, proxyNS.ProxyCACert())
    if err != nil {
        return nil, err
    }
    defer cleanProxyCA()
    meta.Env = executor.AppendEnvIfAbsent(meta.Env, executor.ProxyCAEnv(bundlePath)...)
}
```

`executor/containerdexecutor/executor.go:197-204` 同样处理（与 `meta.Env` 同块，最自然）。

### 步骤 5 — 单元测试

文件：`executor/proxyca_linux_test.go`

- 适配三返回值，断言返回路径等于 `/etc/ssl/certs/ca-certificates.crt`
- 新增：rootfs 中无任何 bundle → 返回 `""`
- 新增：CA 已存在 → 返回路径，且 cleanup 幂等（不报错、不改内容）
- 新增（`env.go`）：`ProxyCAEnv("")` 返回 nil；`AppendEnvIfAbsent` 不覆盖同名项

### 步骤 6 — 集成测试

文件：`client/policy_test.go`

- `testProxyNetworkNoRootless`（`:49`）的 chain 中追加：
  - 走代理的 exec：`sh -c 'test "$PIP_CERT" = /etc/ssl/certs/ca-certificates.crt'`
  - 再断言另外 5 个变量同样已设置且值一致（`env | grep`）
  - `llb.NetModeNone` 的 exec：`sh -c '[ -z "$PIP_CERT" ]'`
- 验证方式采用**真实可用性**而非仅存在性：`wget`/`curl` 走代理访问一个需要 TLS 的地址，
  证明注入的 bundle 被接受（现有 `:83` 的 `buildkit-ca-test.invalid` 案例可复用）。

### 步骤 7 — 文档

文件：`docs/proxy.md:92-94`

补充说明：除注入 CA 文件外，还会向被代理的 exec 注入
`SSL_CERT_FILE` / `CURL_CA_BUNDLE` / `REQUESTS_CA_BUNDLE` / `PIP_CERT` / `GIT_SSL_CAINFO` /
`NODE_EXTRA_CA_CERTS`，指向实际命中的系统 bundle；用户已设置的同名变量不会被覆盖。

---

## 五、边界与陷阱（必须遵守）

1. **容器内路径 vs 宿主路径**：返回给 env 的必须是 `linuxSystemCertFiles` 中的 `name`，
   不是 `fs.RootPath` 的结果。
2. **未找到 bundle 时全部不设**：指向不存在文件会让 pip 直接
   `Could not find a suitable TLS CA certificate bundle`，属于引入新故障。
3. **不覆盖用户值**：用 `AppendEnvIfAbsent`，不要用 `ReplaceEnv`（后者按名无条件覆盖）。
4. **不落盘**：只改 `meta.Env`，绝不写进 rootfs 的 `/etc/environment`、profile 之类，
   否则会固化进镜像层并在运行时失效。
5. **不做 Dockerfile 改动**：这正是本方案相对 `ENV PIP_CERT=...` 的优势。
6. **绝不能把这 6 个名字加进 `proxyEnvNames`**：
   gateway `Exec` 路径（`runcexecutor:498-501`）会用 `FilterProxyEnv` 从初始容器的
   `config.json` 里把这些变量搬进子进程 env。但那时 `cleanProxyCA` 已经执行，
   bundle 里**已经没有**代理 CA，搬过去只会误导并覆盖子进程自己的设置。
7. **`NODE_EXTRA_CA_CERTS` 是追加语义**，与 bundle append 一致；但它只在 Node 进程启动时读取，
   所以必须靠 env（不能用运行时改文件的方式补）。
8. **`SSL_CERT_FILE` 覆盖 OpenSSL 默认路径**，对静态链接或显式 `--cacert` 的工具无效，
   属于可接受的覆盖盲区。

---

## 六、范围外（已识别，需另行决定）

**gateway `Exec` 路径没有 CA 注入。**
两个 executor 的 `Exec`（`runcexecutor:453-527`、`containerdexecutor:282,330-352`）
只做 proxy env 的 re-filter，从不调用 `InjectProxyCA`；且 `Run` 结束时 CA 已被 cleanup，
bundle 中不再含代理 CA。

因此本计划**只覆盖 `Run` 路径**（即 Dockerfile 中 `RUN pip install ...` 这一主场景）。

若要让 gateway exec 也支持，需要额外：
1. 在 `Exec` 路径内解析容器 rootfs 并调用 `InjectProxyCA`（目前该路径拿不到 rootfs 的挂载点）；
2. 为每次 exec 独立注入/回滚 CA；
3. 相应扩展集成测试 `testProxyNetworkGatewayExecEnvNoRootless`。

工作量明显更大，建议作为后续独立改动，不在本次范围。

---

## 七、验证

```bash
go build ./...
go test ./executor/...

# 集成测试需要 rootful 环境（相关用例均带 NoRootless 后缀）
go test -tags integration ./client -run TestIntegration/ProxyNetwork
```

---

## 八、待确认（唯一剩余决策点）

**用户已自设同名变量时，保留还是覆盖？**
本计划默认 **保留**（`AppendEnvIfAbsent` 语义）。若希望强制覆盖为 BuildKit 的 bundle，
改为 `ReplaceEnv` 即可，但会冲掉用户的内网 CA 配置。
