//go:build windows

package machinecredential

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/windows"

	"github.com/snyk/go-application-framework/pkg/configuration"
)

func newTestWindowsCredential(t *testing.T, clientID, origin string) Credential {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return Credential{
		ClientID: clientID,
		Key:      key,
		Origin:   origin,
	}
}

func testWindowsWritePolicy(t *testing.T) (trustPolicy, *windows.SID) {
	t.Helper()
	tokenUser, err := windows.GetCurrentProcessToken().GetTokenUser()
	require.NoError(t, err)
	user, err := tokenUser.User.Sid.Copy()
	require.NoError(t, err)
	admins := wellKnownSID(t, windows.WinBuiltinAdministratorsSid)
	system := wellKnownSID(t, windows.WinLocalSystemSid)
	installer, err := windows.StringToSid(trustedInstallerSID)
	require.NoError(t, err)
	return trustPolicy{
		owners:  []*windows.SID{user, admins, system},
		writers: []*windows.SID{user, admins, system, installer},
	}, user
}

func findACEForSID(t *testing.T, dacl *windows.ACL, target *windows.SID) *windows.ACCESS_ALLOWED_ACE {
	t.Helper()
	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		require.NoError(t, windows.GetAce(dacl, i, &ace))
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if sid.Equals(target) {
			return ace
		}
	}
	return nil
}

func TestCheckWindowsElevationWith(t *testing.T) {
	system := wellKnownSID(t, windows.WinLocalSystemSid)
	admins := wellKnownSID(t, windows.WinBuiltinAdministratorsSid)

	t.Run("system_user_allowed", func(t *testing.T) {
		err := checkWindowsElevationWith(func(sid *windows.SID) (bool, error) {
			return sid.Equals(system), nil
		})
		require.NoError(t, err)
	})

	t.Run("elevated_admin_allowed", func(t *testing.T) {
		err := checkWindowsElevationWith(func(sid *windows.SID) (bool, error) {
			return sid.Equals(admins), nil
		})
		require.NoError(t, err)
	})

	t.Run("standard_user_rejected", func(t *testing.T) {
		err := checkWindowsElevationWith(func(*windows.SID) (bool, error) {
			return false, nil
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "administrator privileges")
	})

	t.Run("membership_error_propagated", func(t *testing.T) {
		wantErr := errors.New("token check failed")
		err := checkWindowsElevationWith(func(*windows.SID) (bool, error) {
			return false, wantErr
		})
		require.ErrorIs(t, err, wantErr)
	})
}

func TestBuildProtectedSD_MatchesDefaultTrustPolicy(t *testing.T) {
	admins := wellKnownSID(t, windows.WinBuiltinAdministratorsSid)
	users := wellKnownSID(t, windows.WinBuiltinUsersSid)
	policy, err := defaultTrustPolicy()
	require.NoError(t, err)

	t.Run("directory_grants_users_read_execute", func(t *testing.T) {
		sd, err := buildProtectedSD("BA", nil, true)
		require.NoError(t, err)

		owner, _, err := sd.Owner()
		require.NoError(t, err)
		require.NotNil(t, owner)
		assert.True(t, owner.Equals(admins), "protected SD must set trusted owner")

		control, _, err := sd.Control()
		require.NoError(t, err)
		assert.NotZero(t, control&windows.SE_DACL_PROTECTED, "DACL must be protected from parent inheritance")

		dacl, _, err := sd.DACL()
		require.NoError(t, err)
		require.NotNil(t, dacl)
		require.NoError(t, checkDACL("protected-dir", dacl, policy.writers))

		ace := findACEForSID(t, dacl, users)
		require.NotNil(t, ace, "protected directory DACL must grant BUILTIN\\Users read/execute")
		assert.Equal(t, uint8(windows.ACCESS_ALLOWED_ACE_TYPE), ace.Header.AceType)
		assert.Equal(t, uint32(windows.FILE_GENERIC_READ|windows.FILE_GENERIC_EXECUTE), uint32(ace.Mask))
		assert.Zero(t, ace.Mask&writeRights, "Users must not receive any write rights")
		assert.Equal(t, uint8(windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT), ace.Header.AceFlags&windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT)
	})

	t.Run("lock_file_denies_users_access", func(t *testing.T) {
		sd, err := buildProtectedSD("BA", nil, false)
		require.NoError(t, err)

		control, _, err := sd.Control()
		require.NoError(t, err)
		assert.NotZero(t, control&windows.SE_DACL_PROTECTED)

		dacl, _, err := sd.DACL()
		require.NoError(t, err)
		require.NotNil(t, dacl)
		require.NoError(t, checkDACL("protected-lock", dacl, policy.writers))
		assert.Nil(t, findACEForSID(t, dacl, users), "lock file DACL must not grant BUILTIN\\Users any access")
	})
}

func TestPromoteFileOwnerIfCurrentUser(t *testing.T) {
	system := wellKnownSID(t, windows.WinLocalSystemSid)
	users := wellKnownSID(t, windows.WinBuiltinUsersSid)

	t.Run("missing_file_is_noop", func(t *testing.T) {
		_, user := testWindowsWritePolicy(t)
		err := promoteFileOwnerIfCurrentUser(filepath.Join(t.TempDir(), "missing.json"), []*windows.SID{system}, user, user)
		require.NoError(t, err)
	})

	t.Run("already_trusted_owner_is_noop", func(t *testing.T) {
		f := newWindowsFixture(t, "")
		err := promoteFileOwnerIfCurrentUser(f.path, []*windows.SID{f.user}, f.user, system)
		require.NoError(t, err)
	})

	t.Run("untrusted_other_owner_is_left_untouched", func(t *testing.T) {
		f := newWindowsFixture(t, "")
		// File is owned by f.user; pretend currentUser is BUILTIN\Users so owner != currentUser.
		err := promoteFileOwnerIfCurrentUser(f.path, []*windows.SID{system}, users, system)
		require.NoError(t, err)
	})

	t.Run("directory_is_left_untouched", func(t *testing.T) {
		f := newWindowsFixture(t, "")
		err := promoteFileOwnerIfCurrentUser(f.baseDir, []*windows.SID{system}, f.user, system)
		require.NoError(t, err)
	})

	t.Run("current_user_owner_updates_security_info", func(t *testing.T) {
		f := newWindowsFixture(t, "")
		// Setting owner to f.user exercises the real SetSecurityInfo path even when unprivileged.
		err := promoteFileOwnerIfCurrentUser(f.path, []*windows.SID{system}, f.user, f.user)
		require.NoError(t, err)
	})
}

func TestOpenSystemConfig_WindowsRoundTripTrustedByReader(t *testing.T) {
	policy, user := testWindowsWritePolicy(t)
	users := wellKnownSID(t, windows.WinBuiltinUsersSid)

	for _, profileName := range []string{"", "work"} {
		name := profileName
		if name == "" {
			name = "default"
		}
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			baseDir := filepath.Join(root, "snyk")
			path, err := SystemFilePath(baseDir, profileName)
			require.NoError(t, err)

			cfg, err := OpenSystemConfig(t.Context(), baseDir, profileName, "", withWriteWindowsPolicy(policy, user))
			require.NoError(t, err)
			assert.NoFileExists(t, path)

			lockSD, err := windows.GetNamedSecurityInfo(path+".lock", windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
			require.NoError(t, err)
			lockDACL, _, err := lockSD.DACL()
			require.NoError(t, err)
			assert.Nil(t, findACEForSID(t, lockDACL, users), "lock file must not grant BUILTIN\\Users read/lock access")

			cred1 := newTestWindowsCredential(t, "client-win-1", "https://api.snyk.io")
			require.NoError(t, SaveSystem(t.Context(), cfg, cred1))

			content, err := readTrustedFileWithPolicy(path, baseDir, policy)
			require.NoError(t, err)
			var doc map[string]string
			require.NoError(t, json.Unmarshal(content, &doc))
			assert.Contains(t, doc[CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE], cred1.ClientID)

			prev, err := ReadPreviousSystemIdentity(t.Context(), cfg)
			require.NoError(t, err)
			assert.Equal(t, cred1.ClientID, prev.ClientID)
			assert.Equal(t, cred1.Origin, prev.Origin)

			// Re-enrolment replaces the credential and stays trusted by the reader.
			cfg2, err := OpenSystemConfig(t.Context(), baseDir, profileName, "", withWriteWindowsPolicy(policy, user))
			require.NoError(t, err)
			cred2 := newTestWindowsCredential(t, "client-win-2", "https://api.eu.snyk.io")
			require.NoError(t, SaveSystem(t.Context(), cfg2, cred2))

			content2, err := readTrustedFileWithPolicy(path, baseDir, policy)
			require.NoError(t, err)
			assert.Contains(t, string(content2), cred2.ClientID)
		})
	}
}

func TestOpenSystemConfig_WindowsProductionElevationCheck(t *testing.T) {
	baseDir := filepath.Join(t.TempDir(), "snyk")
	if err := checkWindowsElevation(); err != nil {
		_, openErr := OpenSystemConfig(t.Context(), baseDir, "", "")
		require.Error(t, openErr)
		assert.Contains(t, openErr.Error(), "administrator privileges")
		assert.NoDirExists(t, baseDir)
		return
	}

	path, err := SystemFilePath(baseDir, "")
	require.NoError(t, err)

	cfg, err := OpenSystemConfig(t.Context(), baseDir, "", "")
	require.NoError(t, err)

	cred := newTestWindowsCredential(t, "client-elevated", "https://api.snyk.io")
	require.NoError(t, SaveSystem(t.Context(), cfg, cred))

	content, err := readTrustedFile(path, baseDir, 0, "")
	require.NoError(t, err)
	assert.Contains(t, string(content), cred.ClientID)
}

func TestOpenSystemConfig_WindowsRejectsGroupFlag(t *testing.T) {
	policy, user := testWindowsWritePolicy(t)
	baseDir := filepath.Join(t.TempDir(), "snyk")

	_, err := OpenSystemConfig(t.Context(), baseDir, "", "Administrators", withWriteWindowsPolicy(policy, user))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "Unix")
	assert.NoDirExists(t, baseDir)
}

func TestEnsureSystemDirs_RejectsExistingJunctionBeforeCreatingChild(t *testing.T) {
	f := newWindowsFixture(t, "")
	require.NoError(t, os.Remove(f.path))
	f.replaceWithJunction(t, f.baseDir)

	childDir := filepath.Join(f.baseDir, "snyk_profiles")
	trust := newSystemWriteConfig(withWriteWindowsPolicy(f.policy, f.user))
	_, err := ensureSystemDirs(f.baseDir, []string{f.baseDir, childDir}, trust)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "reparse point")
	assert.NoDirExists(t, childDir)
}

func TestOpenSystemConfig_WindowsRejectsUntrustedPathsAndReparsePoints(t *testing.T) {
	users := wellKnownSID(t, windows.WinBuiltinUsersSid)
	everyone := wellKnownSID(t, windows.WinWorldSid)

	t.Run("existing_base_dir_writable_by_users", func(t *testing.T) {
		f := newWindowsFixture(t, "")
		require.NoError(t, os.Remove(f.path))
		f.setDACL(t, f.baseDir, f.grant(users, windows.GRANT_ACCESS, windows.FILE_WRITE_DATA, windows.NO_INHERITANCE))

		_, err := OpenSystemConfig(t.Context(), f.baseDir, "", "", withWriteWindowsPolicy(f.policy, f.user))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "grants write access")
	})

	t.Run("existing_dir_inherit_only_users_write_caught_by_probe", func(t *testing.T) {
		f := newWindowsFixture(t, "")
		require.NoError(t, os.Remove(f.path))
		f.setDACL(t, f.baseDir,
			f.grant(f.user, windows.GRANT_ACCESS, windows.GENERIC_ALL, windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT),
			f.grant(users, windows.GRANT_ACCESS, windows.GENERIC_WRITE, windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT|windows.INHERIT_ONLY),
		)

		_, err := OpenSystemConfig(t.Context(), f.baseDir, "", "", withWriteWindowsPolicy(f.policy, f.user))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "do not inherit a trusted security descriptor")
		assert.NoFileExists(t, f.path)
	})

	t.Run("existing_file_writable_by_everyone", func(t *testing.T) {
		f := newWindowsFixture(t, "")
		f.setDACL(t, f.baseDir, f.grant(f.user, windows.GRANT_ACCESS, windows.GENERIC_ALL, windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT))
		f.setDACL(t, f.path, f.grant(everyone, windows.GRANT_ACCESS, windows.GENERIC_WRITE, windows.NO_INHERITANCE))

		_, err := OpenSystemConfig(t.Context(), f.baseDir, "", "", withWriteWindowsPolicy(f.policy, f.user))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "grants write access")
	})

	t.Run("existing_base_dir_untrusted_owner", func(t *testing.T) {
		f := newWindowsFixture(t, "")
		require.NoError(t, os.Remove(f.path))
		strictPolicy := trustPolicy{
			owners:  []*windows.SID{wellKnownSID(t, windows.WinLocalSystemSid)},
			writers: f.policy.writers,
		}

		_, err := OpenSystemConfig(t.Context(), f.baseDir, "", "", withWriteWindowsPolicy(strictPolicy, f.user))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not a trusted owner")
	})

	t.Run("junction_at_base_dir", func(t *testing.T) {
		f := newWindowsFixture(t, "")
		require.NoError(t, os.Remove(f.path))
		f.replaceWithJunction(t, f.baseDir)

		_, err := OpenSystemConfig(t.Context(), f.baseDir, "", "", withWriteWindowsPolicy(f.policy, f.user))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "reparse point")
	})

	t.Run("junction_at_profiles_dir", func(t *testing.T) {
		f := newWindowsFixture(t, "work")
		require.NoError(t, os.Remove(f.path))
		f.replaceWithJunction(t, filepath.Dir(f.path))

		_, err := OpenSystemConfig(t.Context(), f.baseDir, "work", "", withWriteWindowsPolicy(f.policy, f.user))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "reparse point")
	})

	t.Run("regular_file_at_base_dir", func(t *testing.T) {
		policy, user := testWindowsWritePolicy(t)
		baseDir := filepath.Join(t.TempDir(), "snyk-file")
		require.NoError(t, os.WriteFile(baseDir, []byte("not a dir"), 0o644))

		_, err := OpenSystemConfig(t.Context(), baseDir, "", "", withWriteWindowsPolicy(policy, user))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not a directory")
	})

	t.Run("directory_at_lock_file", func(t *testing.T) {
		f := newWindowsFixture(t, "")
		require.NoError(t, os.Remove(f.path))
		f.setDACL(t, f.baseDir, f.grant(f.user, windows.GRANT_ACCESS, windows.GENERIC_ALL, windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT))
		lockPath := f.path + ".lock"
		require.NoError(t, os.Mkdir(lockPath, 0o755))
		f.setDACL(t, lockPath)

		_, err := OpenSystemConfig(t.Context(), f.baseDir, "", "", withWriteWindowsPolicy(f.policy, f.user))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "not a regular file")
	})

	t.Run("junction_created_before_save_caught_under_lock", func(t *testing.T) {
		policy, user := testWindowsWritePolicy(t)
		root := t.TempDir()
		baseDir := filepath.Join(root, "snyk")
		cfg, err := OpenSystemConfig(t.Context(), baseDir, "work", "", withWriteWindowsPolicy(policy, user))
		require.NoError(t, err)

		profilesDir := filepath.Join(baseDir, "snyk_profiles")
		moved := filepath.Join(root, "moved_profiles")
		require.NoError(t, os.Rename(profilesDir, moved))
		out, err := exec.Command("cmd", "/c", "mklink", "/J", profilesDir, moved).CombinedOutput()
		require.NoError(t, err, string(out))

		cred := newTestWindowsCredential(t, "client-junc", "https://api.snyk.io")
		err = SaveSystem(t.Context(), cfg, cred)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "reparse point")
	})
}

func TestOpenSystemConfig_WindowsLockTimeoutDoesNotWrapDeadlineExceeded(t *testing.T) {
	policy, user := testWindowsWritePolicy(t)
	baseDir := filepath.Join(t.TempDir(), "snyk")
	cfg, err := OpenSystemConfig(t.Context(), baseDir, "", "", withWriteWindowsPolicy(policy, user))
	require.NoError(t, err)

	holder, err := configuration.NewWithError(configuration.WithPinnedFile(filepath.Join(baseDir, "snyk.json")))
	require.NoError(t, err)
	require.NoError(t, holder.GetStorage().Lock(t.Context(), time.Millisecond))
	t.Cleanup(func() { assert.NoError(t, holder.GetStorage().Unlock()) })
	_ = cfg

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()

	_, err = OpenSystemConfig(ctx, baseDir, "", "", withWriteWindowsPolicy(policy, user))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cannot be locked")
	assert.NotErrorIs(t, err, context.DeadlineExceeded)
}
