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

func TestInjectProxyCAWritesAndCleansAnchors(t *testing.T) {
	rootfs := t.TempDir()
	root, err := os.OpenRoot(rootfs)
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, root.Close())
	})
	const bundle = "etc/ssl/certs/ca-certificates.crt"
	const anchor = "usr/local/share/ca-certificates/" + proxyAnchorFileName
	require.NoError(t, root.MkdirAll(filepath.Dir(bundle), 0o755))
	require.NoError(t, root.MkdirAll(filepath.Dir(anchor), 0o755))
	original := []byte("original bundle\n")
	require.NoError(t, root.WriteFile(bundle, original, 0o644))

	caPEM := testCertPEM(t)
	bundlePath, cleanup, err := InjectProxyCA(rootfs, caPEM)
	require.NoError(t, err)
	require.Equal(t, "/etc/ssl/certs/ca-certificates.crt", bundlePath)

	// The CA must be present both inline and as an anchor.
	dt, err := root.ReadFile(bundle)
	require.NoError(t, err)
	require.Contains(t, string(dt), string(caPEM))
	anchorDT, err := root.ReadFile(anchor)
	require.NoError(t, err)
	require.Equal(t, caPEM, anchorDT)

	require.NoError(t, cleanup())

	// The anchor file must be gone and the bundle must be restored.
	_, err = root.ReadFile(anchor)
	require.ErrorIs(t, err, os.ErrNotExist)
	dt, err = root.ReadFile(bundle)
	require.NoError(t, err)
	require.Equal(t, original, dt)
}

func TestInjectProxyCANoAnchorDir(t *testing.T) {
	rootfs := t.TempDir()
	root, err := os.OpenRoot(rootfs)
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, root.Close())
	})
	const bundle = "etc/ssl/certs/ca-certificates.crt"
	require.NoError(t, root.MkdirAll(filepath.Dir(bundle), 0o755))
	require.NoError(t, root.WriteFile(bundle, []byte("original bundle\n"), 0o644))

	// No trust anchor directory exists in this rootfs; injection must still
	// work and only touch the bundle.
	caPEM := testCertPEM(t)
	bundlePath, cleanup, err := InjectProxyCA(rootfs, caPEM)
	require.NoError(t, err)
	require.Equal(t, "/etc/ssl/certs/ca-certificates.crt", bundlePath)
	require.NoError(t, cleanup())

	dt, err := root.ReadFile(bundle)
	require.NoError(t, err)
	require.Equal(t, []byte("original bundle\n"), dt)
}

func TestInjectProxyCAAnchorKeepsForeignFile(t *testing.T) {
	rootfs := t.TempDir()
	root, err := os.OpenRoot(rootfs)
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, root.Close())
	})
	const bundle = "etc/ssl/certs/ca-certificates.crt"
	const anchor = "usr/local/share/ca-certificates/" + proxyAnchorFileName
	require.NoError(t, root.MkdirAll(filepath.Dir(bundle), 0o755))
	require.NoError(t, root.MkdirAll(filepath.Dir(anchor), 0o755))
	require.NoError(t, root.WriteFile(bundle, []byte("original bundle\n"), 0o644))
	foreign := []byte("not ours\n")
	require.NoError(t, root.WriteFile(anchor, foreign, 0o644))

	caPEM := testCertPEM(t)
	_, cleanup, err := InjectProxyCA(rootfs, caPEM)
	require.NoError(t, err)
	require.NoError(t, cleanup())

	// A pre-existing anchor file with different content is not ours; it must
	// survive both injection and cleanup.
	dt, err := root.ReadFile(anchor)
	require.NoError(t, err)
	require.Equal(t, foreign, dt)
}

func TestInjectProxyCACleanupAfterRegeneration(t *testing.T) {
	rootfs := t.TempDir()
	root, err := os.OpenRoot(rootfs)
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, root.Close())
	})
	const bundle = "etc/ssl/certs/ca-certificates.crt"
	const anchor = "usr/local/share/ca-certificates/" + proxyAnchorFileName
	require.NoError(t, root.MkdirAll(filepath.Dir(bundle), 0o755))
	require.NoError(t, root.MkdirAll(filepath.Dir(anchor), 0o755))
	require.NoError(t, root.WriteFile(bundle, []byte("original bundle\n"), 0o644))

	caPEM := testCertPEM(t)
	_, cleanup, err := InjectProxyCA(rootfs, caPEM)
	require.NoError(t, err)

	// Simulate a trust store regeneration inside the exec: the update tool
	// rebuilds the bundle from its sources (no marker block) and picks the CA
	// up from the anchor directory.
	regenerated := append([]byte("regenerated bundle\n"), caPEM...)
	require.NoError(t, root.WriteFile(bundle, regenerated, 0o644))

	// Cleanup must remove the anchors and strip the CA by fingerprint,
	// preserving the regenerated content.
	require.NoError(t, cleanup())
	dt, err := root.ReadFile(bundle)
	require.NoError(t, err)
	require.Equal(t, []byte("regenerated bundle\n"), dt)
	_, err = root.ReadFile(anchor)
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestInjectProxyCASymlinkPreserved(t *testing.T) {
	rootfs := t.TempDir()
	root, err := os.OpenRoot(rootfs)
	require.NoError(t, err)
	t.Cleanup(func() {
		require.NoError(t, root.Close())
	})
	// Model the RHEL-family layout: the classic bundle path is a relative
	// symlink that points into the trust store.
	const target = "etc/ca-trust/extracted/pem/tls-ca-bundle.pem"
	const link = "etc/pki/tls/certs/ca-bundle.crt"
	require.NoError(t, root.MkdirAll(filepath.Dir(target), 0o755))
	require.NoError(t, root.MkdirAll(filepath.Dir(link), 0o755))
	original := []byte("original bundle\n")
	require.NoError(t, root.WriteFile(target, original, 0o644))
	require.NoError(t, os.Symlink(
		"../../../ca-trust/extracted/pem/tls-ca-bundle.pem",
		filepath.Join(rootfs, filepath.FromSlash(link)),
	))

	caPEM := testCertPEM(t)
	bundlePath, cleanup, err := InjectProxyCA(rootfs, caPEM)
	require.NoError(t, err)
	require.Equal(t, "/etc/pki/tls/certs/ca-bundle.crt", bundlePath)

	// The link must still be a link and the target must hold the CA.
	linkSt, err := os.Lstat(filepath.Join(rootfs, filepath.FromSlash(link)))
	require.NoError(t, err)
	require.NotZero(t, linkSt.Mode()&os.ModeSymlink)
	dt, err := root.ReadFile(target)
	require.NoError(t, err)
	require.Contains(t, string(dt), string(caPEM))

	require.NoError(t, cleanup())

	// The link must survive the exec and the target must be restored.
	linkSt, err = os.Lstat(filepath.Join(rootfs, filepath.FromSlash(link)))
	require.NoError(t, err)
	require.NotZero(t, linkSt.Mode()&os.ModeSymlink)
	dt, err = root.ReadFile(target)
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
