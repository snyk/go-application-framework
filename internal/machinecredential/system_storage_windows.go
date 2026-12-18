//go:build windows

package machinecredential

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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
	return checkWindowsElevationWith(func(sid *windows.SID) (bool, error) {
		return windows.Token(0).IsMember(sid)
	})
}

func checkWindowsElevationWith(isMember func(*windows.SID) (bool, error)) error {
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return err
	}
	member, err := isMember(system)
	if err != nil {
		return fmt.Errorf("cannot check Windows SYSTEM membership: %w", err)
	}
	if member {
		return nil
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return err
	}
	member, err = isMember(admins)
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
	dirFile, err := checkDirectory(dir, policy)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("system configuration directory %q is not trusted: %w", dir, err)
	}
	_ = dirFile.Close()
	return nil
}

func checkRegularFileHandle(path string, handle windows.Handle) error {
	info, err := fileInformation(path, handle)
	if err != nil {
		return err
	}
	switch {
	case info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0:
		return fmt.Errorf("%s is a reparse point", path)
	case info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_DEVICE) != 0:
		return fmt.Errorf("%s is not a regular file", path)
	default:
		return nil
	}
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

	if err = checkRegularFileHandle(file, handle); err != nil {
		return fmt.Errorf("system configuration file %q is not trusted: %w", file, err)
	}
	if err = checkSecurity(file, handle, policy); err != nil {
		return fmt.Errorf("system configuration file %q is not trusted: %w", file, err)
	}
	return nil
}

func trustedWindowsOwner() (*windows.SID, string, error) {
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return nil, "", err
	}
	isSystem, err := windows.Token(0).IsMember(system)
	if err != nil {
		return nil, "", fmt.Errorf("cannot check Windows SYSTEM membership: %w", err)
	}
	if isSystem {
		return system, "SY", nil
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return nil, "", err
	}
	return admins, "BA", nil
}

// buildProtectedSD builds a self-relative security descriptor with SE_DACL_PROTECTED (D:P)
// granting SYSTEM and Administrators full control, plus read/execute for Users when
// allowUsersRead is true. Setting ownerToken ("SY" or "BA") ensures hosts whose token default
// owner is the admin's personal SID still satisfy readTrustedFile's owner check.
func buildProtectedSD(ownerToken string, extraOwner *windows.SID, allowUsersRead bool) (*windows.SECURITY_DESCRIPTOR, error) {
	var b strings.Builder
	if ownerToken != "" {
		b.WriteString("O:")
		b.WriteString(ownerToken)
	}
	flags := ""
	if allowUsersRead {
		flags = "OICI"
	}
	fmt.Fprintf(&b, "D:P(A;%s;FA;;;SY)(A;%s;FA;;;BA)", flags, flags)
	if allowUsersRead {
		b.WriteString("(A;OICI;FRFX;;;BU)")
	}
	if extraOwner != nil {
		fmt.Fprintf(&b, "(A;%s;FA;;;%s)", flags, extraOwner.String())
	}
	return windows.SecurityDescriptorFromString(b.String())
}

func buildSystemSD(trust systemWriteConfig, allowUsersRead bool) (*windows.SECURITY_DESCRIPTOR, error) {
	var ownerToken string
	if trust.platform.policy == nil {
		var err error
		_, ownerToken, err = trustedWindowsOwner()
		if err != nil {
			return nil, err
		}
	}
	return buildProtectedSD(ownerToken, trust.platform.extraOwner, allowUsersRead)
}

func createSystemDir(dir string, trust systemWriteConfig) error {
	sd, err := buildSystemSD(trust, true)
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

// ensureSystemLockFile pre-creates the lock file with an admin-only protected DACL so
// unprivileged users cannot open it with GENERIC_READ and hold LockFileEx to DoS enrollment.
func ensureSystemLockFile(lockPath string, trust systemWriteConfig) error {
	sd, err := buildSystemSD(trust, false)
	if err != nil {
		return err
	}
	pathPtr, err := windows.UTF16PtrFromString(lockPath)
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}
	handle, err := windows.CreateFile(pathPtr, windows.GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		&sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	runtime.KeepAlive(sd)
	if errors.Is(err, windows.ERROR_FILE_EXISTS) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("system configuration lock file %q cannot be created: %w", lockPath, err)
	}
	return os.NewFile(uintptr(handle), lockPath).Close()
}

// ensureTrustedFileOwner promotes a newly created regular file owned by the current elevated
// administrator's personal SID to SYSTEM or BUILTIN\Administrators. Files owned by any other
// principal are left untouched so checkSystemFile rejects them.
func ensureTrustedFileOwner(path string, trust systemWriteConfig) error {
	if trust.platform.policy != nil {
		return nil
	}
	policy, err := defaultTrustPolicy()
	if err != nil {
		return err
	}
	trustedOwner, _, err := trustedWindowsOwner()
	if err != nil {
		return err
	}
	tokenUser, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("cannot determine current Windows user: %w", err)
	}
	return promoteFileOwnerIfCurrentUser(path, policy.owners, tokenUser.User.Sid, trustedOwner)
}

func promoteFileOwnerIfCurrentUser(path string, trustedOwners []*windows.SID, currentUser, targetOwner *windows.SID) error {
	handle, err := openNoFollow(path, windows.READ_CONTROL|windows.WRITE_OWNER|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("system configuration file %q cannot update owner: %w", path, err)
	}
	defer func() { _ = os.NewFile(uintptr(handle), path).Close() }()

	if err = checkRegularFileHandle(path, handle); err != nil {
		return nil
	}
	sd, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("the security descriptor of %s cannot be read: %w", path, err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return fmt.Errorf("the owner of %s cannot be determined", path)
	}
	if containsSID(trustedOwners, owner) || !owner.Equals(currentUser) {
		return nil
	}
	if err = windows.SetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, targetOwner, nil, nil, nil); err != nil {
		return fmt.Errorf("system configuration file %q cannot set trusted owner: %w", path, err)
	}
	return nil
}

func verifyProbeFileSecurity(file *os.File, trust systemWriteConfig) error {
	if err := ensureTrustedFileOwner(file.Name(), trust); err != nil {
		return err
	}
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
