//go:build windows

package identity

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	netapi32                      = windows.NewLazySystemDLL("netapi32.dll")
	procNetGetAadJoinInformation  = netapi32.NewProc("NetGetAadJoinInformation")
	procNetFreeAadJoinInformation = netapi32.NewProc("NetFreeAadJoinInformation")
)

// dsregJoinInfo is the start of DSREG_JOIN_INFO (lmjoin.h), up to the device ID. Windows allocates
// the structure, so the members after it are left out.
type dsregJoinInfo struct {
	_        uint32  // joinType
	_        uintptr // pJoinCertificate
	deviceID *uint16 // pszDeviceId
}

// readEntraDeviceIDPlatform returns the device ID of the default join information: the machine's
// Microsoft Entra join or, failing that, a work account the current user added. It is empty when
// there is neither.
func readEntraDeviceIDPlatform() (string, error) {
	if err := procNetGetAadJoinInformation.Find(); err != nil {
		return "", fmt.Errorf("NetGetAadJoinInformation: %w", err)
	}
	var info *dsregJoinInfo
	// A NULL tenant ID asks for the default join information. The function reports failure in its
	// HRESULT, so the thread's last error, the third result, means nothing here.
	hr, _, _ := procNetGetAadJoinInformation.Call(0, uintptr(unsafe.Pointer(&info))) //nolint:errcheck // see above
	if int32(uint32(hr)) < 0 {
		return "", fmt.Errorf("NetGetAadJoinInformation: HRESULT %#08x", uint32(hr))
	}
	if info == nil {
		return "", nil
	}
	defer procNetFreeAadJoinInformation.Call(uintptr(unsafe.Pointer(info))) //nolint:errcheck // it returns nothing
	return windows.UTF16PtrToString(info.deviceID), nil
}
