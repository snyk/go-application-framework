//go:build !linux && !darwin

package auth

import "github.com/snyk/go-application-framework/pkg/configuration"

// DetectSystemMachineSource reports an unmanaged machine. Managed mode is Linux and macOS only: on other hosts a
// marker file is ignored, even one at the Linux or macOS path, so a machine managed there is not managed here. The
// service directory in config is ignored too.
func DetectSystemMachineSource(configuration.Configuration) SystemMachineSource {
	return SystemMachineSource{}
}
