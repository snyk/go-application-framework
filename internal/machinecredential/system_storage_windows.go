//go:build windows

package machinecredential

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

type platformWriteConfig struct {
	policy     *trustPolicy
	extraOwner *windows.SID
}

func defaultPlatformWriteConfig() platformWriteConfig {
	return platformWriteConfig{}
}

func (*platformWriteConfig) setTrustedOwner(uint32) {}

func (*platformWriteConfig) setTrustRoot(string) {}

// withWriteWindowsPolicy overrides the Windows trust policy and elevation check for tests,
// which cannot assume SYSTEM/Administrators ownership on an unprivileged developer machine.
func withWriteWindowsPolicy(policy trustPolicy, extraOwner *windows.SID) SystemWriteOption {
	return func(c *systemWriteConfig) {
		p := policy
		c.platform.policy = &p
		c.platform.extraOwner = extraOwner
	}
}

func resolveWindowsWritePolicy(trust systemWriteConfig) (trustPolicy, error) {
	if trust.platform.policy != nil {
		return *trust.platform.policy, nil
	}
	return defaultTrustPolicy()
}

func checkSystemWritePlatform(trust systemWriteConfig) error {
	if trust.platform.policy != nil {
		return nil
	}
	return checkWindowsElevation()
}

func checkWindowsElevation() error {
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return err
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	tokenUser, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("cannot determine current Windows user: %w", err)
	}
	return checkWindowsElevationWith(tokenUser.User.Sid, system, admins, func(sid *windows.SID) (bool, error) {
		return windows.Token(0).IsMember(sid)
	})
}

func checkWindowsElevationWith(userSID, systemSID, adminsSID *windows.SID, isMember func(*windows.SID) (bool, error)) error {
	if userSID != nil && userSID.Equals(systemSID) {
		return nil
	}
	member, err := isMember(adminsSID)
	if err != nil {
		return fmt.Errorf("cannot check Windows administrator membership: %w", err)
	}
	if !member {
		return errors.New("system-scope enrollment requires administrator privileges")
	}
	return nil
}

// checkSystemAncestors is a no-op on Windows because readTrustedFile checks from path's directory
// up to baseDir inclusive; ProgramData itself intentionally lets users create subdirectories.
func checkSystemAncestors(string, systemWriteConfig) error {
	return nil
}

func checkSystemDir(dir string, trust systemWriteConfig) error {
	policy, err := resolveWindowsWritePolicy(trust)
	if err != nil {
		return err
	}
	handle, err := openNoFollow(dir, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("system configuration directory %q cannot be checked: %w", dir, err)
	}
	defer func() { _ = os.NewFile(uintptr(handle), dir).Close() }()

	info, err := fileInformation(dir, handle)
	if err != nil {
		return fmt.Errorf("system configuration directory %q cannot be checked: %w", dir, err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("system configuration directory %q is a reparse point", dir)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return fmt.Errorf("system configuration directory %q is not a directory", dir)
	}
	if err = checkSecurity(dir, handle, policy); err != nil {
		return fmt.Errorf("system configuration directory %q is not trusted: %w", dir, err)
	}
	return nil
}

func checkSystemFile(file string, trust systemWriteConfig) error {
	policy, err := resolveWindowsWritePolicy(trust)
	if err != nil {
		return err
	}
	handle, err := openNoFollow(file, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("system configuration file %q cannot be checked: %w", file, err)
	}
	defer func() { _ = os.NewFile(uintptr(handle), file).Close() }()

	info, err := fileInformation(file, handle)
	if err != nil {
		return fmt.Errorf("system configuration file %q cannot be checked: %w", file, err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("system configuration file %q is a reparse point", file)
	}
	if info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_DEVICE) != 0 {
		return fmt.Errorf("system configuration file %q is not a regular file", file)
	}
	if err = checkSecurity(file, handle, policy); err != nil {
		return fmt.Errorf("system configuration file %q is not trusted: %w", file, err)
	}
	return nil
}

// createSystemDir creates dir atomically with a protected DACL granting SYSTEM and Administrators
// full control and Users read/execute only, so it never inherits ProgramData's Users write entry.
func createSystemDir(dir string, trust systemWriteConfig) error {
	sd, err := buildProtectedDirSD(trust.platform.extraOwner)
	if err != nil {
		return err
	}
	pathPtr, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}
	err = windows.CreateDirectory(pathPtr, &sa)
	runtime.KeepAlive(sd)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return os.ErrExist
	}
	return err
}

func buildProtectedDirSD(extraOwner *windows.SID) (*windows.SECURITY_DESCRIPTOR, error) {
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return nil, err
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return nil, err
	}
	users, err := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	if err != nil {
		return nil, err
	}
	entries := []windows.EXPLICIT_ACCESS{
		inheritableGrant(system, windows.GENERIC_ALL),
		inheritableGrant(admins, windows.GENERIC_ALL),
		inheritableGrant(users, windows.FILE_GENERIC_READ|windows.FILE_GENERIC_EXECUTE),
	}
	if extraOwner != nil && !extraOwner.Equals(system) && !extraOwner.Equals(admins) {
		entries = append(entries, inheritableGrant(extraOwner, windows.GENERIC_ALL))
	}
	acl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		return nil, err
	}
	sd, err := windows.NewSecurityDescriptor()
	if err != nil {
		return nil, err
	}
	if err = sd.SetDACL(acl, true, false); err != nil {
		return nil, err
	}
	if err = sd.SetControl(windows.SE_DACL_PROTECTED, windows.SE_DACL_PROTECTED); err != nil {
		return nil, err
	}
	selfRelative, err := sd.ToSelfRelative()
	runtime.KeepAlive(acl)
	if err != nil {
		return nil, err
	}
	return selfRelative, nil
}

func inheritableGrant(sid *windows.SID, rights windows.ACCESS_MASK) windows.EXPLICIT_ACCESS {
	return windows.EXPLICIT_ACCESS{
		AccessPermissions: rights,
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
			TrusteeValue: windows.TrusteeValueFromSID(sid),
		},
	}
}

func verifyProbeFileSecurity(file *os.File, trust systemWriteConfig) error {
	policy, err := resolveWindowsWritePolicy(trust)
	if err != nil {
		return err
	}
	dir := filepath.Dir(file.Name())
	err = checkSecurity(fmt.Sprintf("new file in %s", dir), windows.Handle(file.Fd()), policy)
	runtime.KeepAlive(file)
	if err != nil {
		return fmt.Errorf("new files in %q do not inherit a trusted security descriptor: %w", dir, err)
	}
	return nil
}

func defaultSystemFileGroup() int {
	return -1
}
