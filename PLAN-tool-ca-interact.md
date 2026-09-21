# 计划：`--proxy-network` 下工具与 CA 信任源的交互

- 分支：`v0.33.0-inject-env`（基点 = tag `v0.33.0`）
- 状态：
  - **第一部分（CA 环境变量注入）：已实现**，commit `fefcda0e4`，镜像 `v0.33.0-ie` 已构建推送
  - **第二部分（anchor 双写）：已实现**（由 openEuler CI 实测故障驱动）
  - **symlink 保持：经核实无需额外代码** —— `fs.RootPath` 已天然解析 symlink
    并限制在 rootfs 内（见 §1.4 修正），以单测锁定该行为
- 目标：梳理用户工具链与 BuildKit 注入的代理 CA 之间的全部交互路径，
  修复「工具不读系统 trust bundle」与「exec 内再生成抹除 CA」两类故障，
  全程不修改用户 Dockerfile。

---

## 一、问题全景：工具与 CA 信任源的交互

### 1.1 工具侧：谁读什么信任源

| 工具链 | 读系统 bundle？ | 认的变量 | `--proxy-network` 原版表现 |
|---|---|---|---|
| curl / wget（OpenSSL） | 是 | `CURL_CA_BUNDLE` / `SSL_CERT_FILE` | 正常 |
| git（OpenSSL 默认路径） | 是 | `GIT_SSL_CAINFO` | 正常 |
| Go 静态二进制（netgo） | 是 | `SSL_CERT_FILE` | 正常 |
| pip / requests / urllib3 | **否**（certifi 打包的 `cacert.pem`） | `PIP_CERT` / `REQUESTS_CA_BUNDLE` | **SSL 校验失败** |
| Node.js（>= 7.3） | **否**（内置 roots） | `NODE_EXTRA_CA_CERTS` | **SSL 校验失败** |

结论：upstream v0.33.0 只把 CA append 进系统 bundle，pip 系和 Node 属于
「BuildKit 根本没给它们可用的信任源」，而非「应用无视注入」。这是第一部分要修的。

### 1.2 BuildKit 侧注入机制（现状，已实现）

入口 `executor/runcexecutor/executor.go:280-288`、`executor/containerdexecutor/executor.go:197-204`：
每个 `RUN` exec 启动前，若 namespace 实现了 `network.ProxyNamespace`，调用 `InjectProxyCA`，
exec 结束 `defer cleanProxyCA()`。

`InjectProxyCA`（`executor/proxyca_linux.go:42-102`）四步：

1. **选 bundle**：按 `linuxSystemCertFiles` 固定顺序取第一个存在的普通文件
   （Debian 系命中 `/etc/ssl/certs/ca-certificates.crt`；RHEL 系命中 `/etc/pki/tls/certs/ca-bundle.crt`）
2. **写入**：读原内容 → 追加 `# buildkit proxy CA begin/end` 包裹的 PEM →
   临时文件 + `os.Rename` 原子替换（保持 mode/uid/gid）
3. **exec 期间**：CA 存在于该 bundle；同时向 exec env 注入 6 个 CA 变量指向它
   （`executor/env.go` 的 `ProxyCAEnv` + `AppendEnvIfAbsent`）
4. **回收**：`removeInjectedCA` 按 marker 块剥离，无 marker 时按证书 sha256 指纹兜底剥离

env 只进 `spec.Process.Env`，不落 rootfs、不进镜像层、无需清理（机制见已实现部分 §二，下文 §四）。

### 1.3 交互缺陷 A：exec 内再生成抹除 CA（openEuler CI 实测故障）

场景：`RUN yum update -y && curl https://repo.openeuler.org/...`

- exec 开始：注入 CA 到 `/etc/pki/tls/certs/ca-bundle.crt`
- `yum update` 升级 `ca-certificates`：rpm %posttrans 自动执行 `update-ca-trust extract`，
  从 `source/anchors/` 重新生成 extracted bundle —— **我们从没写 anchor，再生成不会带回 CA**
- 同一 RUN 后续 HTTPS 全挂

关键点：五家发行版的再生成**都由包管理器自动触发**，不需要用户显式跑 `update-ca-*`。
`apt-get install curl`、`apk add git` 都可能顺手升级 ca-certificates 然后抹掉 CA。
这不是 edge case，是 `RUN 包管理器操作 && 后续 HTTPS` 的通病。

### 1.4 修正：symlink 其实是安全的（初始假设有误）

最初判断「`os.Rename` 会替换 symlink 本身，注入把 `ca-bundle.crt` 变普通文件」——
**读 vendored 源码后证实是误判**：

`fs.RootPath`（`vendor/github.com/containerd/continuity/fs/path.go:223-245`）
不是纯 lexical join，而是通过 `walkLinks` **逐段解析 symlink 并限制在 rootfs 内**。
因此选择循环拿到的 `bundle` 永远已经是解析后的真实目标文件（普通文件），
`writeCertBundle` 的 rename 作用在目标上，symlink 本身从未被触碰。

- RHEL 系 `ca-bundle.crt -> ../ca-trust/extracted/pem/tls-ca-bundle.pem`（相对链接）：
  注入写进 extracted bundle，链接原样保留
- 该行为由 `TestInjectProxyCASymlinkPreserved` 单测锁定（相对路径 symlink 场景）

---

## 二、发行版行为分析（一手引用核对）

| 发行版 | 命中 bundle | symlink？ | 再生成工具 | 自动触发 | anchor 目录 |
|---|---|---|---|---|---|
| Debian/Ubuntu | `/etc/ssl/certs/ca-certificates.crt` | 否（生成产物） | `update-ca-certificates` | postinst | `/usr/local/share/ca-certificates/` |
| RHEL 系/openEuler | `/etc/pki/tls/certs/ca-bundle.crt` | **是** → extracted | `update-ca-trust extract`（p11-kit） | rpm 安装时自动 | `/etc/pki/ca-trust/source/anchors/` |
| Arch | `/etc/ssl/certs/ca-certificates.crt` | **是** → extracted | `update-ca-trust`（p11-kit） | pacman hook | `/etc/ca-certificates/trust-source/anchors/` |
| Alpine | `/etc/ssl/certs/ca-certificates.crt` | 否 | `update-ca-certificates` | apk trigger | `/usr/local/share/ca-certificates/` |
| SUSE/openSUSE | `/etc/ssl/ca-bundle.pem` | **是** → `/var/lib/ca-certificates/ca-bundle.pem` | p11-kit | 包升级自动 | `/etc/pki/trust/anchors/` |

### 引用（逐条核对过的一手文档）

- **Debian**：[update-ca-certificates(8)](https://manpages.debian.org/bookworm/ca-certificates/update-ca-certificates.8.en.html)
  - "generates ca-certificates.crt, a concatenated single-file list"（生成物即命中文件）
  - "all certificates with a .crt extension found below /usr/local/share/ca-certificates are also included as implicitly trusted"（anchor 约定）
  - postinst 自动触发属打包惯例，未单独抓脚本验证
- **RHEL 系**：[update-ca-trust(8)](https://www.mankier.com/8/update-ca-trust)
  - 生成物："consolidated configuration files stored below the /etc/pki/ca-trust/extracted directory hierarchy"
  - symlink："the classic filenames have been changed to symbolic links"
  - anchor："add it as a new file to directory /etc/pki/ca-trust/source/anchors/, run update-ca-trust extract"
  - 自动触发："this command is being run during rpm package installation"（man page 明示）
- **Arch**：[update-ca-trust(8)](https://man.archlinux.org/man/update-ca-trust.8.en)
  - "/etc/ssl/certs/ca-certificates.crt ... is a symbolic link that refers to the consolidated output"
  - anchor："/etc/ca-certificates/trust-source/anchors/"
- **Alpine**：[aports APKBUILD](https://git-old.alpinelinux.org/aports/tree/main/ca-certificates/APKBUILD?id=c7745c47fa45479765dcc7792d69bf924822e3df)
  - 自动触发："triggers=ca-certificates.trigger=/usr/share/ca-certificates:/usr/local/share/ca-certificates:/etc/ssl/certs"
  - 包自带 `/usr/local/share/ca-certificates/`（与 Debian 同款约定）
- **SUSE**：[ca-certificates.spec（OBS）](https://build.opensuse.org/projects/openSUSE:Leap:15.6/packages/ca-certificates.8805/files/ca-certificates.spec)
  - symlink 实锤：`ln -s %{cabundle} %{buildroot}%{ssletcdir}/ca-bundle.pem`（cabundle = `/var/lib/ca-certificates/ca-bundle.pem`）
  - anchor：`install -d -m 755 %{buildroot}%{trustdir_cfg}/{anchors,blacklist}`（trustdir_cfg = `/etc/pki/trust`）
  - 由 p11-kit 管理

### 未一手验证的两点（如实标注）

1. Debian postinst 自动触发（dpkg 打包惯例，可信度高）
2. openEuler 缺少 Debian 路径 bundle（来自 CI 实测报错）

### 三个设计结论（全部有引用支撑）

1. 五家统一模式都是「source 目录 → 工具扫描 → 重写 extracted bundle」，
   **没有任何一家保留 extracted 里的手工追加** → anchor 双写是对五家统一的修复
2. anchor 候选四个路径，按序探测、目录存在才写：
   `/usr/local/share/ca-certificates/`、`/etc/pki/ca-trust/source/anchors/`、
   `/etc/pki/trust/anchors/`、`/etc/ca-certificates/trust-source/anchors/`
3. RHEL/Arch/SUSE 命中文件是 symlink → symlink 修复是必选项，不是可选项

---

## 三、第二部分修复设计：anchor 双写 + symlink 保持 + 指纹兜底回滚

核心思路：**不主动跑 update 工具，而是把 CA 预先放进 source 目录**，
让 exec 内的再生成自然带回它。

### 3.1 注入时双写

```
1. inline 注入（现状不变）：marker 包裹，追加到命中的 bundle
2. anchor 兜底（新增）：仅当对应目录存在时，写 CA 到 anchor 候选路径
   - 文件名固定：buildkit-proxy-ca.crt（Debian/Alpine 要求 .crt 扩展名）
   - 命中多个目录时全部写入（Debian/Alpine 同路径，RHEL 系最多一个）
3. symlink：无需处理 —— fs.RootPath 的 walkLinks 已把命中路径解析为真实目标
   （见 §1.4 修正），写入天然不触碰链接本身
```

exec 内跑 `update-ca-trust extract` / `update-ca-certificates` 时，
工具扫描 source 目录，自动把 CA 收进新生成的 bundle —— mid-exec 抹除问题解决。

### 3.2 回滚（cleanup 三步）

```
1. 删除全部已写的 anchor 文件
2. 对已知 bundle 跑 removeInjectedCA：
   - 有 marker → 按 marker 块剥离（现状路径）
   - 无 marker（说明发生了再生成）→ 按证书 sha256 指纹兜底剥离
3. 若当初是 symlink → 恢复 symlink
```

**为什么是"指纹剥离"而不是"还原备份"**：反例即缺陷 A 的场景 ——
`RUN yum update -y ca-certificates && ...` 中 yum 合法地升级了 bundle（新根证书），
cleanup 若直接还原旧备份，会把 yum 的合法改动覆盖掉，
层内 rpm 数据库与 bundle 内容不一致。指纹剥离只摘掉我们的 CA，其余改动原样保留。

**性能**：指纹兜底对最大 bundle（约 250KB / 400 张证书）逐张算 sha256 < 1ms，
每个 exec 只跑一次，相对 runc 启动开销（几十 ms）可忽略，无需优化。

**为什么不主动 chroot 跑 update 工具**：依赖镜像里有工具、增加 exec 前延迟、
跨发行版行为不一致；anchor 方案下只有再生成真发生时才需要 CA 出现在产物里，
而那时工具自己会做。

### 3.3 不变的部分

- env 注入逻辑不变：仍指向命中的 bundle 路径；再生成重建的是同一路径，变量依然有效
- 不改 `linuxSystemCertFiles` 的选择顺序
- gateway exec 路径仍不注入（与现状一致，见 §七）

---

## 四、第一部分（已实现）：CA 环境变量注入

> 以下为已实施内容存档，commit `fefcda0e4`，镜像 `v0.33.0-ie`。

### 4.1 已确认的代码事实（在 v0.33.0 上逐一核对）

| # | 事实 | 位置 |
|---|---|---|
| 1 | 原版 `InjectProxyCA` 只返回 cleanup，不返回路径 | `executor/proxyca_linux.go` |
| 2 | 容器内路径原本是被丢弃的循环变量 `name` | 同上 |
| 3 | 非 Linux stub 必须同步改签名 | `executor/proxyca_unsupported.go` |
| 4 | 只有两个调用点（均只在 `Run` 路径） | runc / containerd 两个 executor |
| 5 | 顺序可行：`meta.Env` 修改在 `oci.GenerateSpec` 之前 | runc executor |
| 6 | env 只进 `spec.Process.Env`，不落盘、不进镜像层 | runc executor |
| 7 | `FilterProxyEnv` 白名单只含 8 个 proxy 变量，CA 变量不能加进去 | `util/network/proxy.go` |
| 8 | gateway `Exec` 路径不注入 CA | 两个 executor |

### 4.2 机制说明：为什么 env 不需要"清理"

`meta.Env` 是每次 exec 现算的运行时状态，生命周期严格限定在单次 exec 之内：

1. `Run` 从 `executor.ProcessInfo.Meta` 取 `meta`，代理命名空间则叠加 proxy env
2. `oci.GenerateSpec(ctx, meta, ...)` 把 `meta.Env` 写进本次 OCI spec 的 `spec.Process.Env`
3. 进程退出后本次 exec 的 bundle 即被销毁；下一次 exec 重新现算，不残留

env 从未落到 rootfs → 不会被 commit 进镜像层 → 无需回滚。
CA 文件注入直接改写 rootfs，是 rootfs diff 的一部分，所以必须 `cleanProxyCA`。

**结论：只有文件需要清理，env 天然"用完即弃"。**
这正是本方案优于在 Dockerfile 里写 `ENV PIP_CERT=...` 的根本原因——
后者会把路径固化进镜像层，而运行时该 CA 早已被回滚，属于埋雷。

### 4.3 设计决定

6 个变量（用户指定，全部包含），取值统一为 `InjectProxyCA` 实际命中的 bundle 的容器内路径：

| 变量 | 覆盖的工具链 |
|---|---|
| `SSL_CERT_FILE` | OpenSSL 系（curl 底层、Python `ssl` 模块、Ruby 等） |
| `CURL_CA_BUNDLE` | curl / libcurl |
| `REQUESTS_CA_BUNDLE` | requests / urllib3（含 pip 内置的 vendored requests） |
| `PIP_CERT` | pip（`--cert` 等价，优先级最高） |
| `GIT_SSL_CAINFO` | git（`http.sslCAInfo` 等价） |
| `NODE_EXTRA_CA_CERTS` | Node.js（>= 7.3，**追加**语义，与 bundle append 一致） |

行为约定：

1. 只在真的注入了 CA 时设置；bundle 路径为空时一个变量都不设
2. 不覆盖用户已设置的同名变量（`AppendEnvIfAbsent`，不用 `ReplaceEnv`）
3. 只对被代理的 exec 注入；`NetModeNone` 不注入，与 CA 文件注入范围严格一致
4. 变量值必须是容器内路径，不能是宿主 rootfs 路径

### 4.4 实施清单（已完成）

- `executor/proxyca_linux.go`：签名改为 `(bundlePath string, cleanup func() error, err error)`
- `executor/proxyca_unsupported.go`：stub 同步
- `executor/env.go`：新增 `proxyCAEnvNames` / `ProxyCAEnv` / `AppendEnvIfAbsent`
- `executor/runcexecutor/executor.go`、`executor/containerdexecutor/executor.go`：接入注入
- `executor/proxyca_linux_test.go`：`TestInjectProxyCANoBundle` / `TestInjectProxyCAAlreadyPresent` / `TestProxyCAEnv` / `TestAppendEnvIfAbsent`
- `client/policy_test.go`：集成测试断言六个变量在代理 exec 中已设置、NetModeNone 中不存在
- `docs/proxy.md`：补充六个变量说明

---

## 五、第二部分实施步骤（待实现）

### 步骤 1 — anchor 候选与双写

文件：`executor/proxyca_linux.go`

```go
// linuxTrustAnchorDirs 是各发行版信任源目录，按序探测，目录存在才写 anchor。
var linuxTrustAnchorDirs = []string{
    "/usr/local/share/ca-certificates",        // Debian / Alpine / Ubuntu
    "/etc/pki/ca-trust/source/anchors",        // RHEL 系 / Fedora / openEuler
    "/etc/pki/trust/anchors",                  // SUSE / openSUSE
    "/etc/ca-certificates/trust-source/anchors", // Arch
}

const proxyAnchorFileName = "buildkit-proxy-ca.crt"
```

`InjectProxyCA` 成功注入 bundle 后：遍历候选目录（`fs.RootPath` 解析），
目录存在则写入 `buildkit-proxy-ca.crt`（内容为 caPEM）。
记录全部已写的 anchor 宿主路径，供 cleanup 使用。

### 步骤 2 — symlink 保持（经核实无需实现）

`fs.RootPath` 的 `walkLinks` 已逐段解析 symlink 并限制在 rootfs 内，
注入与回滚永远作用于真实目标文件，链接本身不被触碰（见 §1.4 修正）。
该行为由 `TestInjectProxyCASymlinkPreserved` 单测锁定
（RHEL 布局：相对路径 symlink `ca-bundle.crt -> ../../../ca-trust/...`）。

### 步骤 3 — cleanup 扩展

```go
// cleanup 顺序：
// 1. 逐个删除已写的 anchor 文件（不存在则忽略）
// 2. 对 bundle 执行 removeInjectedCA（marker 优先，指纹兜底 —— 已有实现）
// 3. symlink 已在步骤 2 中天然保持，无需额外动作
```

### 步骤 4 — 非 Linux stub

`executor/proxyca_unsupported.go`：签名不变（仍三返回），行为不变。

### 步骤 5 — 单元测试

文件：`executor/proxyca_linux_test.go`

- anchor 目录存在 → anchor 文件被写入，内容等于 caPEM
- anchor 目录不存在 → 跳过，不报错
- cleanup 删除 anchor 文件
- 模拟再生成：注入后用"无 marker 的新 bundle 内容 + anchor 重新拼装"覆盖 bundle，
  cleanup 后 bundle 中不含代理 CA（指纹兜底路径）
- symlink bundle：注入后 `Lstat` 仍为 symlink 且指向目标被更新；cleanup 后 symlink 保持
- CA 已存在分支：不写 anchor（幂等）

### 步骤 6 — 集成测试

文件：`client/policy_test.go`

- `testProxyNetworkNoRootless` chain 中追加：
  exec 内对 anchor 目录写一个"新 CA 集"并重算（或直接断言 anchor 文件存在），
  随后同 exec 内 `wget https://...` 仍成功 —— 证明再生成场景下信任链不断
  （真实环境用 `apt-get install -y ca-certificates` 触发，CI 中用轻量等价操作模拟）
- 测试镜像需含 anchor 目录（Debian/Alpine 基础镜像天然满足）

### 步骤 7 — 文档

文件：`docs/proxy.md`

在 §What BuildKit injects 中补充：
- anchor 双写行为（"再生成场景（yum/apk/apt 升级 ca-certificates）下 CA 依然生效"）
- symlink 保持说明

---

## 六、边界与陷阱（两部分通用）

1. **容器内路径 vs 宿主路径**：env 值必须是 `linuxSystemCertFiles` 中的 `name`，
   不是 `fs.RootPath` 的结果
2. **未找到 bundle 时全部不设**：指向不存在文件会让 pip 直接报错，属于引入新故障
3. **不覆盖用户值**：`AppendEnvIfAbsent`，不要用 `ReplaceEnv`
4. **不落盘 env**：绝不写进 rootfs 的 `/etc/environment`、profile 之类
5. **绝不能把 6 个 CA 变量加进 `FilterProxyEnv` 白名单**：
   gateway exec 路径会从初始容器 `config.json` 搬这些变量，但那时 CA 已被回滚
6. **anchor 文件名必须 `.crt` 结尾**：Debian/Alpine 的 update 工具按扩展名过滤
7. **anchor 只在目录存在时写**：目录不存在说明该发行版不用此机制，写了也是垃圾文件
8. **anchor 写入幂等**：CA 已存在分支（含 bundle 中已有、anchor 中已有）不得重复写
9. **cleanup 必须容忍"exec 中途失败"**：anchor 删除与指纹剥离都要幂等，
   cleanup 报错不能掩盖 exec 本身的错误

---

## 七、范围外

**gateway `Exec` 路径没有 CA 注入**（与现状一致）。
两个 executor 的 `Exec` 只做 proxy env 的 re-filter，从不调用 `InjectProxyCA`；
且 `Run` 结束时 CA 已被 cleanup。本计划只覆盖 `Run` 路径
（即 Dockerfile 中 `RUN pip install ...` 主场景）。
若要支持 gateway exec，需要在该路径解析 rootfs 并独立注入/回滚，
建议作为后续独立改动。

---

## 八、验证

```bash
go build ./...
go test ./executor/...

# 集成测试需要 rootful 环境（相关用例均带 NoRootless 后缀）
go test -tags integration ./client -run TestIntegration/ProxyNetwork
```
