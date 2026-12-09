package configuration

import (
	"fmt"
	"os"
	"path/filepath"
)

// WorkingDirConfigFileWarning returns a warning message when a configuration file of config is in the working directory
// and the one in the configstore directory does not exist. It returns an empty string otherwise.
func WorkingDirConfigFileWarning(config Configuration) string {
	for _, name := range config.GetFiles() {
		if name == "" {
			continue
		}
		cfgFile := name + "." + configFileType

		configStoreAvailable := true
		storeDir, err := basePath()
		if err != nil {
			configStoreAvailable = false
		} else {
			configFilePath := filepath.Join(storeDir, cfgFile)
			if info, statErr := os.Stat(configFilePath); statErr != nil || !info.Mode().IsRegular() {
				configStoreAvailable = false
			}
		}

		workingDirConfigFileAvailable := true
		var ignored string
		workingDir, err := os.Getwd()
		if err != nil {
			workingDirConfigFileAvailable = false
		} else {
			ignored = filepath.Join(workingDir, cfgFile)
			if info, statErr := os.Stat(ignored); statErr != nil || !info.Mode().IsRegular() {
				workingDirConfigFileAvailable = false
			}
		}

		if !configStoreAvailable && workingDirConfigFileAvailable {
			return fmt.Sprintf("The expected configuration file does not exist, and %s is ignored for security reasons. To use it, configure its absolute path explicitly.",
				ignored)
		}
	}

	return ""
}

// WorkingDirConfigFile returns the absolute path of a configuration file of config that is in the working directory and
// therefore ignored, or "" when there is none.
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

		// in the configstore directory the working-directory file is the one that is read
		if storeErr == nil {
			if storeInfo, err := os.Stat(filepath.Join(storeDir, cfgFile)); err == nil && os.SameFile(info, storeInfo) {
				continue
			}
		}

		return ignored
	}

	return ""
}
