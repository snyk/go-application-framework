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

func TestCheckWindowsElevationWith(t *testing.T) {
	system := wellKnownSID(t, windows.WinLocalSystemSid)
	admins := wellKnownSID(t, windows.WinBuiltinAdministratorsSid)
	users := wellKnownSID(t, windows.WinBuiltinUsersSid)

	t.Run("system_user_allowed", func(t *testing.T) {
		err := checkWindowsElevationWith(system, system, admins, func(*windows.SID) (bool, error) {
			t.Fatal("isMember should not be called for SYSTEM")
			return false, nil
		})
		require.NoError(t, err)
	})

	t.Run("elevated_admin_allowed", func(t *testing.T) {
		err := checkWindowsElevationWith(users, system, admins, func(sid *windows.SID) (bool, error) {
			assert.True(t, sid.Equals(admins))
			return true, nil
		})
		require.NoError(t, err)
	})

	t.Run("standard_user_rejected", func(t *testing.T) {
		err := checkWindowsElevationWith(users, system, admins, func(*windows.SID) (bool, error) {
			return false, nil
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "administrator privileges")
	})

	t.Run("membership_error_propagated", func(t *testing.T) {
		wantErr := errors.New("token check failed")
		err := checkWindowsElevationWith(users, system, admins, func(*windows.SID) (bool, error) {
			return false, wantErr
		})
		require.ErrorIs(t, err, wantErr)
	})
}

func TestBuildProtectedDirSD_MatchesDefaultTrustPolicyAndGrantsUsersReadOnly(t *testing.T) {
	sd, err := buildProtectedDirSD(nil)
	require.NoError(t, err)

	control, _, err := sd.Control()
	require.NoError(t, err)
	assert.NotZero(t, control&windows.SE_DACL_PROTECTED, "DACL must be protected from parent inheritance")

	dacl, _, err := sd.DACL()
	require.NoError(t, err)
	require.NotNil(t, dacl)

	policy, err := defaultTrustPolicy()
	require.NoError(t, err)
	require.NoError(t, checkDACL("protected-dir", dacl, policy.writers))

	users := wellKnownSID(t, windows.WinBuiltinUsersSid)
	foundUsersRead := false
	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		require.NoError(t, windows.GetAce(dacl, i, &ace))
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if sid.Equals(users) {
			foundUsersRead = true
			assert.Equal(t, uint8(windows.ACCESS_ALLOWED_ACE_TYPE), ace.Header.AceType)
			assert.Equal(t, uint32(windows.FILE_GENERIC_READ|windows.FILE_GENERIC_EXECUTE), uint32(ace.Mask))
			assert.Zero(t, ace.Mask&writeRights, "Users must not receive any write rights")
			assert.Equal(t, uint8(windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT), ace.Header.AceFlags&windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT)
		}
	}
	assert.True(t, foundUsersRead, "protected DACL must grant BUILTIN\\Users read/execute")
}

func TestOpenSystemConfig_WindowsRoundTripTrustedByReader(t *testing.T) {
	policy, user := testWindowsWritePolicy(t)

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

func TestOpenSystemConfig_WindowsProductionRoundTripWhenElevated(t *testing.T) {
	if err := checkWindowsElevation(); err != nil {
		t.Skipf("requires elevated administrator privileges: %v", err)
	}
	baseDir := filepath.Join(t.TempDir(), "snyk")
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
