//go:build windows

package machinecredential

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
