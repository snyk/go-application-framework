//go:build windows

package machinecredential

import "io/fs"

func checkSystemWritePlatform(uint32) error {
	return errSystemScopeUnsupported
}

func checkSystemPathOwnership(string, fs.FileInfo, uint32) error {
	return nil
}

func checkSystemAncestors(string, uint32, string) error {
	return nil
}

func defaultSystemFileGroup() int {
	return -1
}
