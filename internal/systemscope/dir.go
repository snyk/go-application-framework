package systemscope

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/snyk/go-application-framework/internal/configprofile"
	"github.com/snyk/go-application-framework/pkg/configuration/profile"
)

const systemConfigFileName = "snyk.json"

// EnrollBaseDir is the directory the system scope file is read and written under. Tests replace it so they run
// against a temporary directory.
var EnrollBaseDir = BaseDir

// BaseDir returns the fixed OS-specific directory holding the system scope files.
// User profile-directory overrides and user environment variables do not change it.
func BaseDir() (string, error) {
	return systemBaseDir()
}

func unixSystemBaseDir(goos string) string {
	if goos == "darwin" {
		return "/Library/Application Support/Snyk"
	}
	return "/etc/snyk"
}

func windowsSystemBaseDir(programData string) (string, error) {
	programData = strings.TrimSpace(programData)
	if !isWindowsDrivePath(programData) {
		return "", errors.New("Windows ProgramData folder is not a local absolute path")
	}
	return filepath.Join(programData, "Snyk"), nil
}

func isWindowsDrivePath(p string) bool {
	if len(p) < 3 || strings.ContainsRune(p, 0) {
		return false
	}
	drive := p[0]
	isASCIIAlpha := (drive >= 'a' && drive <= 'z') || (drive >= 'A' && drive <= 'Z')
	return isASCIIAlpha && p[1] == ':' && (p[2] == '\\' || p[2] == '/')
}

func hasUNCPrefix(p string) bool {
	return len(p) >= 2 && (p[0] == '\\' || p[0] == '/') && (p[1] == '\\' || p[1] == '/')
}

// FilePath returns the system scope file path for profileName under baseDir.
// Empty or "default" selects <baseDir>/snyk.json; any other name must pass configprofile.ValidateName
// and selects <baseDir>/snyk_profiles/<name>.json.
func FilePath(baseDir, profileName string) (string, error) {
	if baseDir == "" || strings.ContainsRune(baseDir, 0) || hasUNCPrefix(baseDir) || !filepath.IsAbs(baseDir) {
		return "", fmt.Errorf("system configuration directory %q must be a local absolute path", baseDir)
	}
	if profileName == "" || profileName == profile.DefaultName {
		return filepath.Join(baseDir, systemConfigFileName), nil
	}
	if err := configprofile.ValidateName(profileName); err != nil {
		return "", err
	}
	return filepath.Join(baseDir, configprofile.DirName, profileName+configprofile.FileExt), nil
}
