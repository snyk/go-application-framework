package configuration

import (
	"fmt"
	"os"
	"path/filepath"
)

// WorkingDirConfigFileWarning returns a warning message when a configuration file of config is in the working directory
// and is read, or is not read because the home directory is unknown, since the one in the configstore directory does
// not exist. It returns an empty string otherwise.
func WorkingDirConfigFileWarning(config Configuration) string {
	for _, name := range config.GetFiles() {
		if name == "" {
			continue
		}
		cfgFile := name + "." + configFileType

		configStoreAvailable := true
		storeDir, err := basePath()
		homeKnown := err == nil
		if err != nil {
			configStoreAvailable = false
		} else {
			configFilePath := filepath.Join(storeDir, cfgFile)
			if info, statErr := os.Stat(configFilePath); statErr != nil || !info.Mode().IsRegular() {
				configStoreAvailable = false
			}
		}

		workingDirConfigFileAvailable := true
		var workingDirFile string
		workingDir, err := os.Getwd()
		if err != nil {
			workingDirConfigFileAvailable = false
		} else {
			workingDirFile = filepath.Join(workingDir, cfgFile)
			if info, statErr := os.Stat(workingDirFile); statErr != nil || !info.Mode().IsRegular() {
				workingDirConfigFileAvailable = false
			}
		}

		if !configStoreAvailable && workingDirConfigFileAvailable {
			if !homeKnown {
				return fmt.Sprintf("%s is not read because the home directory could not be determined. To use it, set SNYK_CONFIG_FILE to its absolute path.",
					workingDirFile)
			}
			return fmt.Sprintf("%s is read from the working directory. Reading configuration from the working directory is deprecated and will stop in a future release; set SNYK_CONFIG_FILE to its absolute path.",
				workingDirFile)
		}
	}

	return ""
}

// WorkingDirConfigFile returns the absolute path of a configuration file of config that is in the working directory and
// is not read, because the configstore file takes precedence or the home directory is unknown, or "" when there is none.
// A working directory file that is read, because the configstore has none, is not returned.
func WorkingDirConfigFile(config Configuration) string {
	workingDir, err := os.Getwd()
	if err != nil {
		return ""
	}
	storeDir, storeErr := basePath()

	for _, name := range config.GetFiles() {
		if name == "" {
			continue
		}
		cfgFile := name + "." + configFileType

		ignored := filepath.Join(workingDir, cfgFile)
		info, statErr := os.Stat(ignored)
		if statErr != nil || !info.Mode().IsRegular() {
			continue
		}

		if storeErr == nil {
			storeInfo, err := os.Stat(filepath.Join(storeDir, cfgFile))
			if err != nil || !storeInfo.Mode().IsRegular() {
				continue
			}
			// in the configstore directory the working-directory file is the one that is read
			if os.SameFile(info, storeInfo) {
				continue
			}
		}

		return ignored
	}

	return ""
}
