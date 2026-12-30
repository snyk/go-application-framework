//go:build windows

package systemscope

// checkTrustedFile keeps the system scope off on Windows until its ownership and ACL check exists.
func checkTrustedFile(string, string, uint32, string) error {
	return errSystemScopeUnsupported
}

func checkSystemWritePlatform(uint32) error {
	return errSystemScopeUnsupported
}

func checkSystemWriteDirs(string, []string, uint32, string) error {
	return errSystemScopeUnsupported
}

func checkSystemWriteTarget(string, string, uint32, string) error {
	return errSystemScopeUnsupported
}

func defaultSystemFileGroup() int {
	return -1
}
