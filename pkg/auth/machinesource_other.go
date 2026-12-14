//go:build !linux && !darwin

package auth

// DetectSystemMachineSource reports an unmanaged machine. Managed mode is Linux and macOS only: on other hosts a
// marker file is ignored, even one at the Linux or macOS path, so a machine managed there is not managed here.
func DetectSystemMachineSource() SystemMachineSource { return SystemMachineSource{} }
