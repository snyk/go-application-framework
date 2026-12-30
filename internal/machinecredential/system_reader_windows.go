//go:build windows

package machinecredential

// checkTrustedFile keeps the system scope off on Windows until its ownership and ACL check exists.
func checkTrustedFile(string, string, uint32, string) error {
	return errSystemScopeUnsupported
}
