//go:build !windows

package machinecredential

import "runtime"

func systemBaseDir() (string, error) {
	if runtime.GOOS == "darwin" {
		return "/Library/Application Support/Snyk", nil
	}
	return "/etc/snyk", nil
}
