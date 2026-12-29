//go:build windows

package machinecredential

// readTrustedFile keeps the system scope off on Windows until its ownership and ACL check exists.
func readTrustedFile(string, string, uint32, string) ([]byte, error) {
	return nil, errSystemScopeUnsupported
}
