//go:build linux

package executor

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestInjectProxyCACleanupPreservesContainerChanges(t *testing.T) {
	rootfs := t.TempDir()
	root, err := os.OpenRoot(rootfs)
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, root.Close())
	})
	const bundle = "etc/ssl/certs/ca-certificates.crt"
	require.NoError(t, root.MkdirAll(filepath.Dir(bundle), 0o755))
	original := []byte("original bundle\n")
	require.NoError(t, root.WriteFile(bundle, original, 0o644))

	caPEM := testCertPEM(t)
	bundlePath, cleanup, err := InjectProxyCA(rootfs, caPEM)
	require.NoError(t, err)
	require.Equal(t, "/etc/ssl/certs/ca-certificates.crt", bundlePath)

	dt, err := root.ReadFile(bundle)
	require.NoError(t, err)
	require.Contains(t, string(dt), string(caPEM))

	require.NoError(t, root.WriteFile(bundle, append(dt, []byte("container change\n")...), 0o644))
	require.NoError(t, cleanup())

	dt, err = root.ReadFile(bundle)
	require.NoError(t, err)
	require.NotContains(t, string(dt), string(caPEM))
	require.Contains(t, string(dt), string(original))
	require.Contains(t, string(dt), "container change\n")
}

func TestInjectProxyCANoBundle(t *testing.T) {
	rootfs := t.TempDir()

	bundlePath, cleanup, err := InjectProxyCA(rootfs, testCertPEM(t))
	require.NoError(t, err)
	require.Empty(t, bundlePath)
	require.NoError(t, cleanup())
}

func TestInjectProxyCAAlreadyPresent(t *testing.T) {
	rootfs := t.TempDir()
	root, err := os.OpenRoot(rootfs)
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, root.Close())
	})
	const bundle = "etc/ssl/certs/ca-certificates.crt"
	require.NoError(t, root.MkdirAll(filepath.Dir(bundle), 0o755))

	caPEM := testCertPEM(t)
	original := append([]byte("original bundle\n"), caPEM...)
	require.NoError(t, root.WriteFile(bundle, original, 0o644))

	bundlePath, cleanup, err := InjectProxyCA(rootfs, caPEM)
	require.NoError(t, err)
	require.Equal(t, "/etc/ssl/certs/ca-certificates.crt", bundlePath)

	// cleanup must be a no-op so that a pre-existing CA is not removed.
	require.NoError(t, cleanup())
	dt, err := root.ReadFile(bundle)
	require.NoError(t, err)
	require.Equal(t, original, dt)
}

func TestProxyCAEnv(t *testing.T) {
	require.Nil(t, ProxyCAEnv(""))
	require.Equal(t, []string{
		"SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt",
		"CURL_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt",
		"REQUESTS_CA_BUNDLE=/etc/ssl/certs/ca-certificates.crt",
		"PIP_CERT=/etc/ssl/certs/ca-certificates.crt",
		"GIT_SSL_CAINFO=/etc/ssl/certs/ca-certificates.crt",
		"NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt",
	}, ProxyCAEnv("/etc/ssl/certs/ca-certificates.crt"))
}

func TestAppendEnvIfAbsent(t *testing.T) {
	env := []string{"PATH=/usr/bin", "PIP_CERT=/custom/ca.pem"}
	out := AppendEnvIfAbsent(env, ProxyCAEnv("/etc/ssl/certs/ca-certificates.crt")...)
	require.Contains(t, out, "PIP_CERT=/custom/ca.pem")
	require.NotContains(t, out, "PIP_CERT=/etc/ssl/certs/ca-certificates.crt")
	require.Contains(t, out, "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt")
	require.Len(t, out, len(env)+5)
}

func testCertPEM(t *testing.T) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test buildkit proxy"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IsCA:         true,
		KeyUsage:     x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}
