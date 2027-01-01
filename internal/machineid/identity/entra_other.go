//go:build !windows

package identity

// readEntraDeviceIDPlatform reports no Microsoft Entra device ID: only Windows machines are named by one.
func readEntraDeviceIDPlatform() (string, error) {
	return "", nil
}
