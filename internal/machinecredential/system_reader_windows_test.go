//go:build windows

package machinecredential

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"
)

type windowsFixture struct {
	root    string
	baseDir string
	path    string
	user    *windows.SID
	policy  trustPolicy
}

func wellKnownSID(t *testing.T, sidType windows.WELL_KNOWN_SID_TYPE) *windows.SID {
	t.Helper()
	sid, err := windows.CreateWellKnownSid(sidType)
	require.NoError(t, err)
	return sid
}

// newWindowsFixture lays out <root>\snyk[\snyk_profiles]\<file> with protected DACLs that grant only the test user,
// and trusts the test user as owner and writer, since files owned by SYSTEM cannot be created without privileges.
func newWindowsFixture(t *testing.T, profileName string) *windowsFixture {
	t.Helper()
	root := t.TempDir()
	baseDir := filepath.Join(root, "snyk")
	path, err := SystemFilePath(baseDir, profileName)
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(storedValueWindows), 0o644))
	tokenUser, err := windows.GetCurrentProcessToken().GetTokenUser()
	require.NoError(t, err)
	user, err := tokenUser.User.Sid.Copy()
	require.NoError(t, err)
	admins := wellKnownSID(t, windows.WinBuiltinAdministratorsSid)
	f := &windowsFixture{
		root:    root,
		baseDir: baseDir,
		path:    path,
		user:    user,
		policy: trustPolicy{
			owners:  []*windows.SID{user, admins},
			writers: []*windows.SID{user, admins, wellKnownSID(t, windows.WinLocalSystemSid)},
		},
	}
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		f.setDACL(t, dir)
		if dir == baseDir {
			break
		}
	}
	f.setDACL(t, path)
	return f
}

const storedValueWindows = `{"client_id":"id"}`

func (f *windowsFixture) grant(sid *windows.SID, mode windows.ACCESS_MODE, rights windows.ACCESS_MASK, inheritance uint32) windows.EXPLICIT_ACCESS {
	return windows.EXPLICIT_ACCESS{
		AccessPermissions: rights,
		AccessMode:        mode,
		Inheritance:       inheritance,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
			TrusteeValue: windows.TrusteeValueFromSID(sid),
		},
	}
}

// setDACL replaces the DACL of path with a protected one granting the test user full control, plus extra.
func (f *windowsFixture) setDACL(t *testing.T, path string, extra ...windows.EXPLICIT_ACCESS) {
	t.Helper()
	entries := append([]windows.EXPLICIT_ACCESS{f.grant(f.user, windows.GRANT_ACCESS, windows.GENERIC_ALL, windows.NO_INHERITANCE)}, extra...)
	acl, err := windows.ACLFromEntries(entries, nil)
	require.NoError(t, err)
	require.NoError(t, windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil))
}

func (f *windowsFixture) replaceWithJunction(t *testing.T, dir string) {
	t.Helper()
	moved := filepath.Join(f.root, "moved")
	require.NoError(t, os.Rename(dir, moved))
	out, err := exec.Command("cmd", "/c", "mklink", "/J", dir, moved).CombinedOutput()
	require.NoError(t, err, string(out))
}

func TestReadTrustedFileWithPolicy(t *testing.T) {
	users := windows.WELL_KNOWN_SID_TYPE(windows.WinBuiltinUsersSid)
	everyone := windows.WELL_KNOWN_SID_TYPE(windows.WinWorldSid)
	for name, tc := range map[string]struct {
		profile  string
		arrange  func(t *testing.T, f *windowsFixture)
		rejected string
	}{
		"trusted file is read": {
			arrange: func(*testing.T, *windowsFixture) {},
		},
		"trusted profile file is read": {
			profile: "work",
			arrange: func(*testing.T, *windowsFixture) {},
		},
		"a deny entry for everyone is ignored": {
			arrange: func(t *testing.T, f *windowsFixture) {
				t.Helper()
				f.setDACL(t, f.path, f.grant(wellKnownSID(t, everyone), windows.DENY_ACCESS, windows.GENERIC_WRITE, windows.NO_INHERITANCE))
			},
		},
		"an inherit-only write entry for users on a directory is ignored": {
			arrange: func(t *testing.T, f *windowsFixture) {
				t.Helper()
				f.setDACL(t, f.baseDir, f.grant(wellKnownSID(t, users), windows.GRANT_ACCESS, windows.GENERIC_WRITE,
					windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT|windows.INHERIT_ONLY))
				f.setDACL(t, f.path)
			},
		},
		"read access for users is allowed": {
			arrange: func(t *testing.T, f *windowsFixture) {
				t.Helper()
				f.setDACL(t, f.path, f.grant(wellKnownSID(t, users), windows.GRANT_ACCESS, windows.GENERIC_READ, windows.NO_INHERITANCE))
			},
		},
		"owner is not trusted": {
			arrange: func(t *testing.T, f *windowsFixture) {
				t.Helper()
				f.policy.owners = []*windows.SID{wellKnownSID(t, windows.WinLocalSystemSid)}
			},
			rejected: "not a trusted owner",
		},
		"file grants write data to users": {
			arrange: func(t *testing.T, f *windowsFixture) {
				t.Helper()
				f.setDACL(t, f.path, f.grant(wellKnownSID(t, users), windows.GRANT_ACCESS, windows.FILE_WRITE_DATA, windows.NO_INHERITANCE))
			},
			rejected: "grants write access",
		},
		"file grants full control to everyone": {
			arrange: func(t *testing.T, f *windowsFixture) {
				t.Helper()
				f.setDACL(t, f.path, f.grant(wellKnownSID(t, everyone), windows.GRANT_ACCESS, windows.GENERIC_ALL, windows.NO_INHERITANCE))
			},
			rejected: "grants write access",
		},
		"file grants WRITE_DAC to users": {
			arrange: func(t *testing.T, f *windowsFixture) {
				t.Helper()
				f.setDACL(t, f.path, f.grant(wellKnownSID(t, users), windows.GRANT_ACCESS, windows.WRITE_DAC, windows.NO_INHERITANCE))
			},
			rejected: "grants write access",
		},
		"base directory lets users add files": {
			arrange: func(t *testing.T, f *windowsFixture) {
				t.Helper()
				f.setDACL(t, f.baseDir, f.grant(wellKnownSID(t, users), windows.GRANT_ACCESS, windows.FILE_WRITE_DATA, windows.NO_INHERITANCE))
			},
			rejected: "grants write access",
		},
		"profiles directory lets everyone delete children": {
			profile: "work",
			arrange: func(t *testing.T, f *windowsFixture) {
				t.Helper()
				f.setDACL(t, filepath.Dir(f.path), f.grant(wellKnownSID(t, everyone), windows.GRANT_ACCESS, fileDeleteChild, windows.NO_INHERITANCE))
			},
			rejected: "grants write access",
		},
		"file has a NULL DACL": {
			arrange: func(t *testing.T, f *windowsFixture) {
				t.Helper()
				require.NoError(t, windows.SetNamedSecurityInfo(f.path, windows.SE_FILE_OBJECT,
					windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, nil, nil))
			},
			rejected: "no DACL",
		},
		"base directory has a NULL DACL": {
			arrange: func(t *testing.T, f *windowsFixture) {
				t.Helper()
				require.NoError(t, windows.SetNamedSecurityInfo(f.baseDir, windows.SE_FILE_OBJECT,
					windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, nil, nil))
			},
			rejected: "no DACL",
		},
		"symbolic link at the file": {
			arrange: func(t *testing.T, f *windowsFixture) {
				t.Helper()
				target := filepath.Join(f.root, "elsewhere.json")
				require.NoError(t, os.Rename(f.path, target))
				if err := os.Symlink(target, f.path); err != nil {
					if isPrivilegeNotHeld(err) {
						t.Skipf("creating a symbolic link needs a privilege or developer mode: %v", err)
					}
					require.NoError(t, err)
				}
			},
			rejected: "reparse point",
		},
		"junction at the base directory": {
			arrange: func(t *testing.T, f *windowsFixture) {
				t.Helper()
				f.replaceWithJunction(t, f.baseDir)
			},
			rejected: "reparse point",
		},
		"junction at the base directory without a file inside is still rejected": {
			arrange: func(t *testing.T, f *windowsFixture) {
				t.Helper()
				require.NoError(t, os.Remove(f.path))
				f.replaceWithJunction(t, f.baseDir)
			},
			rejected: "reparse point",
		},
		"junction at the profiles directory": {
			profile: "work",
			arrange: func(t *testing.T, f *windowsFixture) {
				t.Helper()
				f.replaceWithJunction(t, filepath.Dir(f.path))
			},
			rejected: "reparse point",
		},
		"directory at the file": {
			arrange: func(t *testing.T, f *windowsFixture) {
				t.Helper()
				require.NoError(t, os.Remove(f.path))
				require.NoError(t, os.Mkdir(f.path, 0o755))
				f.setDACL(t, f.path)
			},
			rejected: "not a regular file",
		},
		"file over the size cap": {
			arrange: func(t *testing.T, f *windowsFixture) {
				t.Helper()
				require.NoError(t, os.WriteFile(f.path, []byte(strings.Repeat("a", maxSystemFileSize+1)), 0o644))
			},
			rejected: "larger than",
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newWindowsFixture(t, tc.profile)
			tc.arrange(t, f)

			content, err := readTrustedFileWithPolicy(f.path, f.baseDir, f.policy)

			if tc.rejected == "" {
				require.NoError(t, err)
				assert.Equal(t, storedValueWindows, string(content))
				return
			}
			require.Error(t, err)
			assert.NotErrorIs(t, err, fs.ErrNotExist)
			assert.Contains(t, err.Error(), tc.rejected)
			assert.Contains(t, err.Error(), f.root)
		})
	}
}

func TestReadTrustedFileWithPolicy_MissingIsNotExist(t *testing.T) {
	for name, arrange := range map[string]func(t *testing.T, f *windowsFixture){
		"missing file": func(t *testing.T, f *windowsFixture) {
			t.Helper()
			require.NoError(t, os.Remove(f.path))
		},
		"missing base directory": func(t *testing.T, f *windowsFixture) {
			t.Helper()
			require.NoError(t, os.RemoveAll(f.baseDir))
		},
		"missing file under a base directory users can write": func(t *testing.T, f *windowsFixture) {
			t.Helper()
			require.NoError(t, os.Remove(f.path))
			f.setDACL(t, f.baseDir, f.grant(wellKnownSID(t, windows.WinBuiltinUsersSid), windows.GRANT_ACCESS,
				windows.GENERIC_WRITE, windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT))
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newWindowsFixture(t, "work")
			arrange(t, f)

			_, err := readTrustedFileWithPolicy(f.path, f.baseDir, f.policy)

			assert.ErrorIs(t, err, fs.ErrNotExist)
		})
	}
}

func TestReadTrustedFile_RejectsAFileTheUserCanWrite(t *testing.T) {
	f := newWindowsFixture(t, "")
	f.setDACL(t, f.path, f.grant(wellKnownSID(t, windows.WinBuiltinUsersSid), windows.GRANT_ACCESS, windows.FILE_WRITE_DATA, windows.NO_INHERITANCE))

	_, err := readTrustedFile(f.path, f.baseDir, 0, "")

	require.Error(t, err)
	assert.NotErrorIs(t, err, fs.ErrNotExist)
	assert.Contains(t, err.Error(), f.root)
}

func TestCheckDACL_UnhandledAndCallbackACETypes(t *testing.T) {
	users := wellKnownSID(t, windows.WinBuiltinUsersSid)
	admins := wellKnownSID(t, windows.WinBuiltinAdministratorsSid)
	writers := []*windows.SID{admins}

	makeSingleACEACL := func(t *testing.T, aceType uint8, sid *windows.SID, mask uint32) *windows.ACL {
		t.Helper()
		entry := windows.EXPLICIT_ACCESS{
			AccessPermissions: windows.ACCESS_MASK(mask),
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.NO_INHERITANCE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
				TrusteeValue: windows.TrusteeValueFromSID(sid),
			},
		}
		acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{entry}, nil)
		require.NoError(t, err)
		var ace *windows.ACCESS_ALLOWED_ACE
		require.NoError(t, windows.GetAce(acl, 0, &ace))
		ace.Header.AceType = aceType
		_ = unsafe.Pointer(ace)
		return acl
	}

	t.Run("object allow ACE is rejected", func(t *testing.T) {
		acl := makeSingleACEACL(t, accessAllowedObjectACEType, admins, windows.GENERIC_READ)
		err := checkDACL("C:\\ProgramData\\Snyk\\snyk.json", acl, writers)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "object access entry")
	})

	t.Run("callback allow ACE granting write to users is rejected", func(t *testing.T) {
		acl := makeSingleACEACL(t, accessAllowedCallbackACEType, users, windows.FILE_WRITE_DATA)
		err := checkDACL("C:\\ProgramData\\Snyk\\snyk.json", acl, writers)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "grants write access")
	})

	t.Run("callback allow ACE granting read to users is allowed", func(t *testing.T) {
		acl := makeSingleACEACL(t, accessAllowedCallbackACEType, users, windows.GENERIC_READ)
		require.NoError(t, checkDACL("C:\\ProgramData\\Snyk\\snyk.json", acl, writers))
	})

	t.Run("deny callback ACE is ignored", func(t *testing.T) {
		acl := makeSingleACEACL(t, accessDeniedCallbackACEType, users, windows.GENERIC_ALL)
		require.NoError(t, checkDACL("C:\\ProgramData\\Snyk\\snyk.json", acl, writers))
	})

	t.Run("unknown ACE type is rejected", func(t *testing.T) {
		acl := makeSingleACEACL(t, 0x7F, admins, windows.GENERIC_READ)
		err := checkDACL("C:\\ProgramData\\Snyk\\snyk.json", acl, writers)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unknown type")
	})
}
