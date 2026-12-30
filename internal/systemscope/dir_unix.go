//go:build !windows

package systemscope

import "runtime"

func systemBaseDir() (string, error) {
	return unixSystemBaseDir(runtime.GOOS), nil
}
