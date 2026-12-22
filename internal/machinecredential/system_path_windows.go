//go:build windows

package machinecredential

import (
	"fmt"

	"golang.org/x/sys/windows"
)

func systemBaseDir() (string, error) {
	programData, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
	if err != nil {
		return "", fmt.Errorf("failed resolving Windows ProgramData folder: %w", err)
	}
	return windowsSystemBaseDir(programData)
}
