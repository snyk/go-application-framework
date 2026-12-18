//go:build windows

package machinecredential

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

const trustedInstallerSID = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

// ACE types and rights that golang.org/x/sys/windows does not define.
const (
	accessAllowedObjectACEType         = 0x5
	accessDeniedObjectACEType          = 0x6
	accessAllowedCallbackACEType       = 0x9
	accessDeniedCallbackACEType        = 0xA
	accessAllowedCallbackObjectACEType = 0xB
	accessDeniedCallbackObjectACEType  = 0xC
	fileDeleteChild                    = 0x40
)

// writeRights are the rights that let a principal change the content, the location, the attributes or the security
// of a file, or replace or add an entry in a directory.
const writeRights = windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_EA |
	windows.FILE_WRITE_ATTRIBUTES | fileDeleteChild | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER |
	windows.GENERIC_WRITE | windows.GENERIC_ALL

// trustPolicy names the principals that may own the file and its directories and the principals that may write them.
type trustPolicy struct {
	owners  []*windows.SID
	writers []*windows.SID
}

func defaultTrustPolicy() (trustPolicy, error) {
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return trustPolicy{}, err
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return trustPolicy{}, err
	}
	installer, err := windows.StringToSid(trustedInstallerSID)
	if err != nil {
		return trustPolicy{}, err
	}
	return trustPolicy{
		owners:  []*windows.SID{system, admins},
		writers: []*windows.SID{system, admins, installer},
	}, nil
}

// readTrustedFile reads path only if SYSTEM or Administrators own it and every directory from its directory up to
// baseDir, and only SYSTEM, Administrators or TrustedInstaller may write any of them. A reparse point is rejected at
// path and at any directory within baseDir. The directories above baseDir are not checked. ownerUID and trustRoot
// apply only on Unix.
func readTrustedFile(path, baseDir string, _ uint32, _ string) ([]byte, error) {
	policy, err := defaultTrustPolicy()
	if err != nil {
		return nil, err
	}
	return readTrustedFileWithPolicy(path, baseDir, policy)
}

func readTrustedFileWithPolicy(path, baseDir string, policy trustPolicy) ([]byte, error) {
	// Ordinary users can create baseDir, so a missing file must be reported before the directories are checked.
	probe, err := openNoFollow(path, windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE)
	if err != nil {
		return nil, err
	}
	_ = os.NewFile(uintptr(probe), path).Close()
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		dirFile, dirErr := checkDirectory(dir, policy)
		if dirErr != nil {
			return nil, dirErr
		}
		// Held open without delete sharing until the file is read, so no directory can be renamed or replaced.
		defer func() { _ = dirFile.Close() }()
		if dir == baseDir || filepath.Dir(dir) == dir {
			break
		}
	}
	handle, err := openNoFollow(path, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_DELETE)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(handle), path)
	defer func() { _ = file.Close() }()
	info, err := fileInformation(path, handle)
	if err != nil {
		return nil, err
	}
	switch {
	case info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0:
		return nil, fmt.Errorf("%s is a reparse point", path)
	case info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_DEVICE) != 0:
		return nil, fmt.Errorf("%s is not a regular file", path)
	case info.FileSizeHigh != 0 || info.FileSizeLow > maxSystemFileSize:
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxSystemFileSize)
	}
	if err = checkSecurity(path, handle, policy); err != nil {
		return nil, err
	}
	content, err := io.ReadAll(io.LimitReader(file, maxSystemFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(content) > maxSystemFileSize {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxSystemFileSize)
	}
	return content, nil
}

func checkDirectory(dir string, policy trustPolicy) (*os.File, error) {
	handle, err := openNoFollow(dir, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE)
	if err != nil {
		return nil, err
	}
	dirFile := os.NewFile(uintptr(handle), dir)
	info, err := fileInformation(dir, handle)
	switch {
	case err != nil:
	case info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0:
		err = fmt.Errorf("%s is a reparse point", dir)
	case info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0:
		err = fmt.Errorf("%s is not a directory", dir)
	default:
		err = checkSecurity(dir, handle, policy)
	}
	if err != nil {
		_ = dirFile.Close()
		return nil, err
	}
	return dirFile, nil
}

// openNoFollow opens path itself, not the target of a reparse point at path. FILE_FLAG_BACKUP_SEMANTICS lets it open
// a directory, so that the caller can report it instead of failing with access denied.
func openNoFollow(path string, access, share uint32) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, err
	}
	handle, err := windows.CreateFile(name, access, share, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return windows.InvalidHandle, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	return handle, nil
}

func fileInformation(path string, handle windows.Handle) (windows.ByHandleFileInformation, error) {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return info, fmt.Errorf("the attributes of %s cannot be read: %w", path, err)
	}
	return info, nil
}

func checkSecurity(path string, handle windows.Handle, policy trustPolicy) error {
	sd, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("the security descriptor of %s cannot be read: %w", path, err)
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil {
		return fmt.Errorf("the owner of %s cannot be determined", path)
	}
	if !containsSID(policy.owners, owner) {
		return fmt.Errorf("%s is owned by %s, which is not a trusted owner", path, owner)
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return fmt.Errorf("%s has no DACL, which grants everyone full access", path)
	}
	return checkDACL(path, dacl, policy.writers)
}

func checkDACL(path string, dacl *windows.ACL, writers []*windows.SID) error {
	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("the DACL of %s cannot be read: %w", path, err)
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE, accessDeniedObjectACEType, accessDeniedCallbackACEType, accessDeniedCallbackObjectACEType:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE, accessAllowedCallbackACEType:
		case accessAllowedObjectACEType, accessAllowedCallbackObjectACEType:
			return fmt.Errorf("the DACL of %s has an object access entry, which is not supported", path)
		default:
			return fmt.Errorf("the DACL of %s has an access entry of unknown type %d", path, ace.Header.AceType)
		}
		if ace.Mask&writeRights == 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if !containsSID(writers, sid) {
			return fmt.Errorf("%s grants write access to %s", path, sid)
		}
	}
	return nil
}

func containsSID(sids []*windows.SID, sid *windows.SID) bool {
	for _, candidate := range sids {
		if candidate.Equals(sid) {
			return true
		}
	}
	return false
}
