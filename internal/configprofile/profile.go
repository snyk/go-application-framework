package configprofile

import (
	"fmt"
	"regexp"

	"github.com/snyk/error-catalog-golang-public/cli"
)

const (
	// DirName is the directory holding named profile files under a storage or system base directory.
	DirName = "snyk_profiles"
	// FileExt is the file extension of a named profile file.
	FileExt = ".json"
)

var namePattern = regexp.MustCompile(`^[a-z0-9_-]+$`)

// ValidateName checks that name is a valid, portable configuration profile name and returns
// SNYK-CLI-0034 when it is not.
func ValidateName(name string) error {
	if !namePattern.MatchString(name) {
		return cli.NewInvalidConfigProfileNameError(
			fmt.Sprintf(`Profile name %q is invalid: use lowercase letters, digits, "-" or "_".`, name),
		)
	}
	if isWindowsReservedDeviceName(name) {
		return cli.NewInvalidConfigProfileNameError(
			fmt.Sprintf("Profile name %q is reserved and cannot be used.", name),
		)
	}
	return nil
}

func isWindowsReservedDeviceName(name string) bool {
	switch name {
	case "con", "prn", "aux", "nul":
		return true
	}
	if len(name) == 4 && name[3] >= '1' && name[3] <= '9' {
		prefix := name[:3]
		return prefix == "com" || prefix == "lpt"
	}
	return false
}
