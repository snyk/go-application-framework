//go:build windows

package udshttp

import (
	"fmt"
	"os/exec"
	"strings"
)

// ApplySocketAllowlist sets a simple spike DACL on socketPath via icacls:
// inheritance removed; full control for SYSTEM, Administrators, and each
// allowSID; optional deny for each denySID (RD,WD). Returns the icacls listing.
//
// SPIKE only — production should use Win32 SetNamedSecurityInfo / SDDL.
func ApplySocketAllowlist(socketPath string, allowSIDs, denySIDs []string) (string, error) {
	if out, err := exec.Command("icacls", socketPath, "/inheritance:r").CombinedOutput(); err != nil {
		return string(out), fmt.Errorf("icacls inheritance: %w: %s", err, out)
	}
	// Grant known principals. BUILTIN\Administrators and SYSTEM by SID.
	grants := append([]string{"*S-1-5-18", "*S-1-5-32-544"}, allowSIDs...)
	for _, sid := range grants {
		sid = strings.TrimSpace(sid)
		if sid == "" {
			continue
		}
		if out, err := exec.Command("icacls", socketPath, "/grant", sid+":(F)").CombinedOutput(); err != nil {
			return string(out), fmt.Errorf("icacls grant %s: %w: %s", sid, err, out)
		}
	}
	for _, sid := range denySIDs {
		sid = strings.TrimSpace(sid)
		if sid == "" {
			continue
		}
		if out, err := exec.Command("icacls", socketPath, "/deny", sid+":(RD,WD)").CombinedOutput(); err != nil {
			return string(out), fmt.Errorf("icacls deny %s: %w: %s", sid, err, out)
		}
	}
	out, err := exec.Command("icacls", socketPath).CombinedOutput()
	return string(out), err
}
