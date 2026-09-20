package executor

import "strings"

// ReplaceEnv removes entries whose names are present in replacement, then
// appends replacement in order.
func ReplaceEnv(env, replacement []string) []string {
	names := make(map[string]struct{}, len(replacement))
	for _, entry := range replacement {
		name, _, _ := strings.Cut(entry, "=")
		names[name] = struct{}{}
	}
	out := make([]string, 0, len(env)+len(replacement))
	for _, entry := range env {
		name, _, _ := strings.Cut(entry, "=")
		if _, ok := names[name]; !ok {
			out = append(out, entry)
		}
	}
	return append(out, replacement...)
}

// proxyCAEnvNames are the CA bundle variables honored by TLS toolchains that do
// not read the system trust store.
var proxyCAEnvNames = []string{
	"SSL_CERT_FILE",
	"CURL_CA_BUNDLE",
	"REQUESTS_CA_BUNDLE",
	"PIP_CERT",
	"GIT_SSL_CAINFO",
	"NODE_EXTRA_CA_CERTS",
}

// ProxyCAEnv returns env entries pointing the toolchains above at bundlePath,
// which must be a path inside the container. It returns nil when bundlePath is
// empty, so that tools are never pointed at a missing file.
func ProxyCAEnv(bundlePath string) []string {
	if bundlePath == "" {
		return nil
	}
	env := make([]string, 0, len(proxyCAEnvNames))
	for _, name := range proxyCAEnvNames {
		env = append(env, name+"="+bundlePath)
	}
	return env
}

// AppendEnvIfAbsent appends entries whose names are not already present in env,
// leaving existing values untouched.
func AppendEnvIfAbsent(env []string, entries ...string) []string {
	if len(entries) == 0 {
		return env
	}
	names := make(map[string]struct{}, len(env))
	for _, entry := range env {
		name, _, _ := strings.Cut(entry, "=")
		names[name] = struct{}{}
	}
	var added []string
	for _, entry := range entries {
		name, _, _ := strings.Cut(entry, "=")
		if _, ok := names[name]; ok {
			continue
		}
		names[name] = struct{}{}
		added = append(added, entry)
	}
	if len(added) == 0 {
		return env
	}
	out := make([]string, 0, len(env)+len(added))
	out = append(out, env...)
	return append(out, added...)
}
