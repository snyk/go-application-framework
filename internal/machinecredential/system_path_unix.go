//go:build !windows

package machinecredential

import "runtime"

func systemBaseDir() (string, error) {
	return unixSystemBaseDir(runtime.GOOS), nil
}
