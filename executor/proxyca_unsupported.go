//go:build !linux

package executor

// InjectProxyCA is only implemented for Linux rootfs layouts.
func InjectProxyCA(rootfsPath string, caPEM []byte) (string, func() error, error) {
	return "", func() error { return nil }, nil
}
