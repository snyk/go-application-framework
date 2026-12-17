package machinecredential

import (
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/snyk/go-application-framework/pkg/configuration/profile"
)

const (
	systemConfigFileName = "snyk.json"
	systemProfilesDir    = "snyk_profiles"
)

var profileNamePattern = regexp.MustCompile("^[a-z0-9_-]+$")

// SystemBaseDir returns the fixed OS-specific directory holding system-scope credential files.
// User profile-directory overrides and user environment variables do not change it.
func SystemBaseDir() (string, error) {
	return systemBaseDir()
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

// SystemFilePath returns the system-scope credential file path for profileName under baseDir.
// Empty or "default" selects <baseDir>/snyk.json; any other name must match ^[a-z0-9_-]+$ and
// selects <baseDir>/snyk_profiles/<name>.json.
func SystemFilePath(baseDir, profileName string) (string, error) {
	if baseDir == "" || strings.ContainsRune(baseDir, 0) || hasUNCPrefix(baseDir) || !filepath.IsAbs(baseDir) {
		return "", fmt.Errorf("system configuration directory %q must be a local absolute path", baseDir)
	}
	if profileName == "" || profileName == profile.DefaultName {
		return filepath.Join(baseDir, systemConfigFileName), nil
	}
	if !profileNamePattern.MatchString(profileName) {
		return "", fmt.Errorf("invalid profile name %q: use lowercase letters, digits, \"-\" or \"_\"", profileName)
	}
	return filepath.Join(baseDir, systemProfilesDir, profileName+".json"), nil
}
