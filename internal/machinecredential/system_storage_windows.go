//go:build windows

package machinecredential

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/snyk/go-application-framework/pkg/configuration"
)

type platformReaderConfig struct {
	policy     *trustPolicy
	extraOwner *windows.SID
}

// withWindowsWritePolicy overrides the Windows trust policy and elevation check for tests,
// which cannot assume SYSTEM/Administrators ownership on an unprivileged developer machine.
func withWindowsWritePolicy(policy trustPolicy, extraOwner *windows.SID) SystemReaderOption {
	return func(r *systemReader) {
		p := policy
		r.platform.policy = &p
		r.platform.extraOwner = extraOwner
	}
}

func resolveWindowsWritePolicy(trust *systemReader) (trustPolicy, error) {
	if trust.platform.policy != nil {
		return *trust.platform.policy, nil
	}
	return defaultTrustPolicy()
}

func (p platformReaderConfig) checkWritePlatform(_ *systemReader) error {
	if p.policy != nil {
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

func checkSystemWriteDirs(_ string, dirs []string, trust *systemReader) error {
	policy, err := resolveWindowsWritePolicy(trust)
	if err != nil {
		return err
	}
	for _, dir := range dirs {
		dirFile, dirErr := checkDirectory(dir, policy)
		if errors.Is(dirErr, fs.ErrNotExist) {
			return nil
		}
		if dirErr != nil {
			return dirErr
		}
		_ = dirFile.Close()
	}
	return nil
}

func checkExistingSystemDir(dir string, trust *systemReader) error {
	policy, err := resolveWindowsWritePolicy(trust)
	if err != nil {
		return err
	}
	dirFile, err := checkDirectory(dir, policy)
	if err != nil {
		return fmt.Errorf("system configuration directory %q is not trusted: %w", dir, err)
	}
	_ = dirFile.Close()
	return nil
}

func checkSystemWriteTarget(path, baseDir string, trust *systemReader) error {
	policy, err := resolveWindowsWritePolicy(trust)
	if err != nil {
		return err
	}
	for _, dir := range directoriesTopDown(path, filepath.Clean(baseDir)) {
		dirFile, dirErr := checkDirectory(dir, policy)
		if dirErr != nil {
			return dirErr
		}
		_ = dirFile.Close()
	}
	for _, file := range []string{path, path + ".lock"} {
		if err = checkSystemFile(file, policy); err != nil {
			return err
		}
	}
	return nil
}

func checkSystemFile(file string, policy trustPolicy) error {
	handle, err := openNoFollow(file, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = os.NewFile(uintptr(handle), file).Close() }()

	if _, err = checkRegularFileHandle(file, handle); err != nil {
		return err
	}
	return checkSecurity(file, handle, policy)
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

// effectiveWindowsTokenUser returns the user SID of the current thread impersonation token when
// present, or the current process token otherwise, matching windows.Token(0).IsMember.
func effectiveWindowsTokenUser() (*windows.SID, error) {
	var tok windows.Token
	err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &tok)
	switch {
	case err == nil:
		defer func() { _ = tok.Close() }()
	case errors.Is(err, windows.ERROR_NO_TOKEN):
		tok = windows.GetCurrentProcessToken()
	default:
		return nil, fmt.Errorf("cannot open Windows thread token: %w", err)
	}
	tokenUser, err := tok.GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("cannot determine current Windows user: %w", err)
	}
	return tokenUser.User.Sid.Copy()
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

// buildProtectedFileSD builds a self-relative security descriptor with SE_DACL_PROTECTED (D:P)
// for a system-scope credential file: SYSTEM and Administrators full control, Users read-only.
func buildProtectedFileSD() (*windows.SECURITY_DESCRIPTOR, error) {
	return windows.SecurityDescriptorFromString("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)")
}

func buildSystemSD(trust *systemReader, allowUsersRead bool) (*windows.SECURITY_DESCRIPTOR, error) {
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

func createSystemDir(dir string, trust *systemReader) error {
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
// If the lock file already exists and grants access to non-admin principals (for example,
// inherited BUILTIN\Users read access), its DACL is tightened to admin-only.
func ensureSystemLockFile(lockPath string, trust *systemReader) error {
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
		return hardenExistingLockFile(lockPath, trust, sd)
	}
	if err != nil {
		return fmt.Errorf("system configuration lock file %q cannot be created: %w", lockPath, err)
	}
	return os.NewFile(uintptr(handle), lockPath).Close()
}

func hardenExistingLockFile(lockPath string, trust *systemReader, targetSD *windows.SECURITY_DESCRIPTOR) error {
	policy, err := resolveWindowsWritePolicy(trust)
	if err != nil {
		return err
	}
	needsHardening, err := lockFileNeedsHardening(lockPath, policy)
	if err != nil || !needsHardening {
		return err
	}
	handle, err := openNoFollow(lockPath, windows.READ_CONTROL|windows.WRITE_DAC|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("system configuration lock file %q cannot update permissions: %w", lockPath, err)
	}
	defer func() { _ = os.NewFile(uintptr(handle), lockPath).Close() }()

	if _, err = checkRegularFileHandle(lockPath, handle); err != nil {
		return fmt.Errorf("system configuration lock file %q is not trusted: %w", lockPath, err)
	}
	if err = checkSecurity(lockPath, handle, policy); err != nil {
		return fmt.Errorf("system configuration lock file %q is not trusted: %w", lockPath, err)
	}
	dacl, _, err := targetSD.DACL()
	if err != nil || dacl == nil {
		return fmt.Errorf("system configuration lock file %q cannot build protected DACL: %w", lockPath, err)
	}
	err = windows.SetSecurityInfo(handle, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
	runtime.KeepAlive(targetSD)
	if err != nil {
		return fmt.Errorf("system configuration lock file %q cannot tighten DACL: %w", lockPath, err)
	}
	return nil
}

func lockFileNeedsHardening(lockPath string, policy trustPolicy) (bool, error) {
	handle, err := openNoFollow(lockPath, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("system configuration lock file %q cannot be checked: %w", lockPath, err)
	}
	defer func() { _ = os.NewFile(uintptr(handle), lockPath).Close() }()

	if _, err = checkRegularFileHandle(lockPath, handle); err != nil {
		return false, fmt.Errorf("system configuration lock file %q is not trusted: %w", lockPath, err)
	}
	if err = checkSecurity(lockPath, handle, policy); err != nil {
		return false, fmt.Errorf("system configuration lock file %q is not trusted: %w", lockPath, err)
	}
	sd, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false, fmt.Errorf("the security descriptor of %s cannot be read: %w", lockPath, err)
	}
	control, _, err := sd.Control()
	if err != nil {
		return false, fmt.Errorf("the security control flags of %s cannot be read: %w", lockPath, err)
	}
	if control&windows.SE_DACL_PROTECTED == 0 {
		return true, nil
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return true, nil
	}
	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err = windows.GetAce(dacl, i, &ace); err != nil {
			return false, fmt.Errorf("the DACL of %s cannot be read: %w", lockPath, err)
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		switch ace.Header.AceType {
		case windows.ACCESS_ALLOWED_ACE_TYPE, accessAllowedCallbackACEType:
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if !containsSID(policy.writers, sid) {
				return true, nil
			}
		}
	}
	return false, nil
}

// setSystemCredential retries briefly when a concurrent Windows reader temporarily holds
// snyk.json open without FILE_SHARE_WRITE during MoveFileExW or overwrite fallback.
func setSystemCredential(ctx context.Context, file *configuration.JsonStorage, value string) error {
	backoff := 10 * time.Millisecond
	var err error
	for attempt := range 5 {
		err = file.Set(CONFIG_KEY_MACHINE_IDENTITY_STORAGE, value)
		if err == nil {
			return nil
		}
		if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) && !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			return err
		}
		if attempt == 4 {
			return err
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return err
		case <-timer.C:
		}
		backoff *= 2
	}
	return err
}

// hardenWrittenSystemFile promotes a newly created regular file owned by the current elevated
// administrator's personal SID to SYSTEM or BUILTIN\Administrators, and replaces its DACL with a
// protected file DACL when the only untrusted write ACE belongs to that same administrator (for
// example, inherited from ProgramData's CREATOR OWNER ACE). Files owned by or writable by any
// other untrusted principal are left untouched so verification rejects them.
func hardenWrittenSystemFile(path string, trust *systemReader) error {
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
	currentUser, err := effectiveWindowsTokenUser()
	if err != nil {
		return err
	}
	targetSD, err := buildProtectedFileSD()
	if err != nil {
		return err
	}
	return hardenSystemFileSecurity(path, policy, currentUser, trustedOwner, targetSD)
}

type fileHardeningNeeds struct {
	owner bool
	dacl  bool
}

func (n fileHardeningNeeds) any() bool {
	return n.owner || n.dacl
}

func appendSID(sids []*windows.SID, extra *windows.SID) []*windows.SID {
	out := make([]*windows.SID, 0, len(sids)+1)
	out = append(out, sids...)
	if extra != nil {
		out = append(out, extra)
	}
	return out
}

func hardenSystemFileSecurity(path string, policy trustPolicy, currentUser, targetOwner *windows.SID, targetSD *windows.SECURITY_DESCRIPTOR) error {
	needs, err := fileHardeningStatus(path, policy, currentUser)
	if err != nil || !needs.any() {
		return err
	}
	handle, err := openNoFollow(path, needs.accessMask(),
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("system configuration file %q cannot update security: %w", path, err)
	}
	defer func() { _ = os.NewFile(uintptr(handle), path).Close() }()

	stillNeeds, err := handleHardeningStatus(path, handle, policy, currentUser)
	if err != nil {
		return err
	}
	secInfo, ownerArg, daclArg, err := buildHardeningSecurityArgs(path, needs, stillNeeds, targetOwner, targetSD)
	if err != nil || secInfo == 0 {
		return err
	}
	err = windows.SetSecurityInfo(handle, windows.SE_FILE_OBJECT, secInfo, ownerArg, nil, daclArg, nil)
	runtime.KeepAlive(targetSD)
	if err != nil {
		return fmt.Errorf("system configuration file %q cannot harden security: %w", path, err)
	}
	return nil
}

func (n fileHardeningNeeds) accessMask() uint32 {
	access := uint32(windows.READ_CONTROL | windows.FILE_READ_ATTRIBUTES)
	if n.owner {
		access |= windows.WRITE_OWNER
	}
	if n.dacl {
		access |= windows.WRITE_DAC
	}
	return access
}

func buildHardeningSecurityArgs(
	path string,
	requested, current fileHardeningNeeds,
	targetOwner *windows.SID,
	targetSD *windows.SECURITY_DESCRIPTOR,
) (windows.SECURITY_INFORMATION, *windows.SID, *windows.ACL, error) {
	var secInfo windows.SECURITY_INFORMATION
	var ownerArg *windows.SID
	var daclArg *windows.ACL
	if current.owner && requested.owner {
		secInfo |= windows.OWNER_SECURITY_INFORMATION
		ownerArg = targetOwner
	}
	if current.dacl && requested.dacl {
		dacl, _, err := targetSD.DACL()
		if err != nil {
			return 0, nil, nil, fmt.Errorf("system configuration file %q cannot build protected DACL: %w", path, err)
		}
		if dacl == nil {
			return 0, nil, nil, fmt.Errorf("system configuration file %q cannot build protected DACL: nil DACL", path)
		}
		secInfo |= windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION
		daclArg = dacl
	}
	return secInfo, ownerArg, daclArg, nil
}

func fileHardeningStatus(path string, policy trustPolicy, currentUser *windows.SID) (fileHardeningNeeds, error) {
	handle, err := openNoFollow(path, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE)
	if errors.Is(err, fs.ErrNotExist) {
		return fileHardeningNeeds{}, nil
	}
	if err != nil {
		return fileHardeningNeeds{}, fmt.Errorf("system configuration file %q cannot inspect security: %w", path, err)
	}
	defer func() { _ = os.NewFile(uintptr(handle), path).Close() }()

	return handleHardeningStatus(path, handle, policy, currentUser)
}

func handleHardeningStatus(path string, handle windows.Handle, policy trustPolicy, currentUser *windows.SID) (fileHardeningNeeds, error) {
	if _, err := checkRegularFileHandle(path, handle); err != nil {
		return fileHardeningNeeds{}, fmt.Errorf("system configuration file %q is not trusted: %w", path, err)
	}
	sd, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fileHardeningNeeds{}, fmt.Errorf("the security descriptor of %s cannot be read: %w", path, err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return fileHardeningNeeds{}, fmt.Errorf("the owner of %s cannot be read: %w", path, err)
	}
	if owner == nil {
		return fileHardeningNeeds{}, fmt.Errorf("the owner of %s cannot be determined", path)
	}
	ownerTrusted := containsSID(policy.owners, owner)
	ownerIsCurrentUser := currentUser != nil && owner.Equals(currentUser)
	if !ownerTrusted && !ownerIsCurrentUser {
		return fileHardeningNeeds{}, nil
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fileHardeningNeeds{}, fmt.Errorf("the DACL of %s cannot be read: %w", path, err)
	}
	return fileHardeningNeeds{
		owner: !ownerTrusted && ownerIsCurrentUser,
		dacl:  daclNeedsCurrentUserHardening(path, dacl, policy.writers, currentUser),
	}, nil
}

func daclNeedsCurrentUserHardening(path string, dacl *windows.ACL, writers []*windows.SID, currentUser *windows.SID) bool {
	if dacl == nil || currentUser == nil {
		return false
	}
	return checkDACL(path, dacl, writers) != nil && checkDACL(path, dacl, appendSID(writers, currentUser)) == nil
}

func verifyWrittenSystemFile(path string, trust *systemReader) error {
	policy, err := resolveWindowsWritePolicy(trust)
	if err != nil {
		return err
	}
	return checkSystemFile(path, policy)
}

func verifyProbeFileSecurity(file *os.File, trust *systemReader) error {
	if err := hardenWrittenSystemFile(file.Name(), trust); err != nil {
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
