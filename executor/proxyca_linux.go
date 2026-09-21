//go:build linux

package executor

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"syscall"

	"github.com/containerd/continuity/fs"
	"github.com/pkg/errors"
)

var linuxSystemCertFiles = []string{
	"/etc/ssl/certs/ca-certificates.crt",
	"/etc/pki/tls/certs/ca-bundle.crt",
	"/etc/ssl/ca-bundle.pem",
	"/etc/pki/tls/cacert.pem",
	"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
	"/etc/ssl/cert.pem",
}

// linuxTrustAnchorDirs lists the trust source directories scanned by the
// update tools of the common distributions. When one of these directories
// exists in the rootfs, the proxy CA is also written there as an anchor, so
// that a trust store regeneration (for example the one triggered by
// upgrading the ca-certificates package) picks the CA back up instead of
// wiping it from the extracted bundle.
var linuxTrustAnchorDirs = []string{
	"/usr/local/share/ca-certificates",          // Debian, Ubuntu, Alpine
	"/etc/pki/ca-trust/source/anchors",          // RHEL, Fedora, openEuler
	"/etc/pki/trust/anchors",                    // SUSE, openSUSE
	"/etc/ca-certificates/trust-source/anchors", // Arch
}

// proxyAnchorFileName is the name of the anchor file written into
// linuxTrustAnchorDirs. The .crt suffix is required by the update tools of
// Debian-based distributions, which only include .crt files.
const proxyAnchorFileName = "buildkit-proxy-ca.crt"

var (
	proxyCABegin = []byte("\n# buildkit proxy CA begin\n")
	proxyCAEnd   = []byte("# buildkit proxy CA end\n")
)

const maxCertBundleBytes = 10 << 20

// InjectProxyCA appends caPEM to the rootfs trust bundle used by common Linux
// TLS stacks and returns a cleanup that removes only the injected CA.
//
// The returned bundlePath is the in-container path of the bundle that was
// picked, or empty when nothing was injected (no CA to inject or the rootfs
// has none of the known bundles). Callers use it to point TLS toolchains that
// do not read the system trust store at the bundle.
//
// In addition to the inline bundle injection, the CA is also written into the
// trust anchor directories that exist in the rootfs (see linuxTrustAnchorDirs),
// so that a trust store regeneration performed inside the exec keeps the CA.
// If the picked bundle path is a symbolic link, the real target is updated and
// the link itself is preserved.
func InjectProxyCA(rootfsPath string, caPEM []byte) (bundlePath string, cleanup func() error, err error) {
	if len(caPEM) == 0 {
		return "", func() error { return nil }, nil
	}
	cert, err := firstCertificate(caPEM)
	if err != nil {
		return "", nil, err
	}
	certSum := sha256.Sum256(cert.Raw)

	var bundle string
	for _, name := range linuxSystemCertFiles {
		p, err := fs.RootPath(rootfsPath, name)
		if err != nil {
			return "", nil, errors.Wrapf(err, "failed to resolve certificate bundle %s", name)
		}
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			bundle, bundlePath = p, name
			break
		}
	}
	if bundle == "" {
		return "", func() error { return nil }, nil
	}

	// fs.RootPath already resolves symbolic links and bounds them to the
	// rootfs, so bundle is always the real target file and the classic
	// symlinked bundle paths (for example /etc/pki/tls/certs/ca-bundle.crt)
	// survive the exec untouched.

	original, st, err := readCertBundle(bundle)
	if err != nil {
		return "", nil, err
	}
	if containsCertificate(original, certSum) {
		return bundlePath, func() error { return nil }, nil
	}

	anchors, err := writeProxyAnchors(rootfsPath, caPEM)
	if err != nil {
		return "", nil, err
	}

	next := append([]byte{}, original...)
	if len(next) > 0 && next[len(next)-1] != '\n' {
		next = append(next, '\n')
	}
	next = append(next, proxyCABegin...)
	next = append(next, caPEM...)
	if len(next) > 0 && next[len(next)-1] != '\n' {
		next = append(next, '\n')
	}
	next = append(next, proxyCAEnd...)
	if err := writeCertBundle(bundle, next, st); err != nil {
		// Do not leave anchor files behind when the bundle write failed.
		removeProxyAnchors(anchors)
		return "", nil, err
	}

	return bundlePath, func() error {
		if err := removeProxyAnchors(anchors); err != nil {
			return err
		}
		current, st, err := readCertBundle(bundle)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		cleaned := removeInjectedCA(current, certSum)
		if bytes.Equal(current, cleaned) {
			return nil
		}
		return writeCertBundle(bundle, cleaned, st)
	}, nil
}

// writeProxyAnchors writes caPEM into every trust anchor directory that exists
// in the rootfs and returns the written host paths. A pre-existing anchor file
// with identical content is kept and reported for cleanup; one with different
// content is left untouched.
func writeProxyAnchors(rootfsPath string, caPEM []byte) ([]string, error) {
	var written []string
	for _, dir := range linuxTrustAnchorDirs {
		d, err := fs.RootPath(rootfsPath, dir)
		if err != nil {
			return written, errors.Wrapf(err, "failed to resolve trust anchor dir %s", dir)
		}
		if st, err := os.Stat(d); err != nil || !st.IsDir() {
			continue
		}
		p := filepath.Join(d, proxyAnchorFileName)
		if cur, err := os.ReadFile(p); err == nil {
			if bytes.Equal(cur, caPEM) {
				written = append(written, p)
			}
			continue
		}
		if err := os.WriteFile(p, caPEM, 0o644); err != nil {
			return written, errors.Wrapf(err, "failed to write proxy CA anchor %s", dir)
		}
		written = append(written, p)
	}
	return written, nil
}

// removeProxyAnchors removes the anchor files written by writeProxyAnchors.
// Missing files are ignored so that cleanup stays idempotent when a trust
// store regeneration already consumed or removed them.
func removeProxyAnchors(paths []string) error {
	var firstErr error
	for _, p := range paths {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func readCertBundle(path string) ([]byte, os.FileInfo, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, errors.WithStack(err)
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil {
		return nil, nil, errors.WithStack(err)
	}
	if !st.Mode().IsRegular() {
		return nil, nil, errors.Errorf("%s is not a regular file", path)
	}

	limited := &io.LimitedReader{R: f, N: maxCertBundleBytes + 1}
	dt, err := io.ReadAll(limited)
	if err != nil {
		return nil, nil, errors.WithStack(err)
	}
	if limited.N == 0 {
		return nil, nil, errors.Errorf("%s exceeds %d bytes", path, maxCertBundleBytes)
	}
	return dt, st, nil
}

func firstCertificate(dt []byte) (*x509.Certificate, error) {
	for {
		block, rest := pem.Decode(dt)
		if block == nil {
			return nil, errors.New("proxy CA PEM does not contain a certificate")
		}
		dt = rest
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, errors.WithStack(err)
		}
		return cert, nil
	}
}

func containsCertificate(dt []byte, sum [sha256.Size]byte) bool {
	for {
		block, rest := pem.Decode(dt)
		if block == nil {
			return false
		}
		dt = rest
		if block.Type != "CERTIFICATE" {
			continue
		}
		if sha256.Sum256(block.Bytes) == sum {
			return true
		}
	}
}

func removeInjectedCA(dt []byte, sum [sha256.Size]byte) []byte {
	begin := bytes.Index(dt, proxyCABegin)
	if begin >= 0 {
		end := bytes.Index(dt[begin+len(proxyCABegin):], proxyCAEnd)
		if end >= 0 {
			end += begin + len(proxyCABegin) + len(proxyCAEnd)
			block := dt[begin:end]
			if containsCertificate(block, sum) {
				out := append([]byte{}, dt[:begin]...)
				out = append(out, dt[end:]...)
				return out
			}
		}
	}

	var out []byte
	for len(dt) > 0 {
		idx := bytes.Index(dt, []byte("-----BEGIN "))
		if idx < 0 {
			out = append(out, dt...)
			break
		}
		out = append(out, dt[:idx]...)
		block, rest := pem.Decode(dt[idx:])
		if block == nil {
			out = append(out, dt[idx:]...)
			break
		}
		consumed := len(dt[idx:]) - len(rest)
		if block.Type != "CERTIFICATE" || sha256.Sum256(block.Bytes) != sum {
			out = append(out, dt[idx:idx+consumed]...)
		}
		dt = rest
	}
	return out
}

func writeCertBundle(path string, dt []byte, st os.FileInfo) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".buildkit-ca-*")
	if err != nil {
		return errors.WithStack(err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(dt); err != nil {
		tmp.Close()
		return errors.WithStack(err)
	}
	if err := tmp.Chmod(st.Mode()); err != nil {
		tmp.Close()
		return errors.WithStack(err)
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		if err := tmp.Chown(int(sys.Uid), int(sys.Gid)); err != nil {
			tmp.Close()
			return errors.WithStack(err)
		}
	}
	if err := tmp.Close(); err != nil {
		return errors.WithStack(err)
	}
	return errors.WithStack(os.Rename(tmpName, path))
}
