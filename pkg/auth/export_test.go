//go:build linux || darwin

package auth

// newSystemSourceForTest is DetectSystemMachineSource with the marker paths and the socket path injected,
// so that the end-to-end tests run without root. The marker's owner is still the peer's uid check, so the
// tests create the marker as the test user.
func newSystemSourceForTest(markerPaths []string, socketPath string) SystemMachineSource {
	return detectSystemMachineSource(markerPaths, socketPath)
}
