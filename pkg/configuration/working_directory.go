package configuration

import (
	"fmt"
	"os"
	"path/filepath"
)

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

// WorkingDirConfigFileWarning returns a warning that names the file WorkingDirConfigFile reports, or "" when there is none.
func WorkingDirConfigFileWarning(config Configuration) string {
	ignored := WorkingDirConfigFile(config)
	if ignored == "" {
		return ""
	}
	return fmt.Sprintf("%s is ignored for security reasons. To use it, configure its absolute path explicitly.", ignored)
}
