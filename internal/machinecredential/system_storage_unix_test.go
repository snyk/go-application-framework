//go:build unix

package machinecredential_test

import (
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

func testWriteOpts(trustRoot string) []machinecredential.SystemReaderOption {
	return []machinecredential.SystemReaderOption{
		machinecredential.WithTrustedOwner(uint32(os.Geteuid())), //nolint:gosec // uid fits in uint32
		machinecredential.WithTrustRoot(trustRoot),
	}
}

func currentUserGroup(t *testing.T) (name string, gid int) {
	t.Helper()
	u, err := user.Current()
	require.NoError(t, err)
	g, err := user.LookupGroupId(u.Gid)
	require.NoError(t, err)
	parsed, err := strconv.Atoi(g.Gid)
	require.NoError(t, err)
	return g.Name, parsed
}

func newSystemCred(t *testing.T) machinecredential.Credential {
	t.Helper()
	cred := newCredential(t)
	cred.Origin = "https://api.snyk.io"
	return cred
}

func TestOpenSystemWriteStorage_UnixRequiresRootByDefault(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root")
	}
	baseDir := filepath.Join(t.TempDir(), "snyk-system")
	_, err := machinecredential.OpenSystemWriteStorage(t.Context(), baseDir, "", "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "root privileges")
	assert.NoDirExists(t, baseDir)
}

func TestOpenSystemWriteStorage_UnixPermissionsGroupAndNonWideningPreflight(t *testing.T) {
	root := t.TempDir()
	baseDir := filepath.Join(root, "snyk-system")
	systemFile := filepath.Join(baseDir, "snyk.json")

	storage, err := machinecredential.OpenSystemWriteStorage(t.Context(), baseDir, "", "", testWriteOpts(root)...)
	require.NoError(t, err)
	require.NoError(t, machinecredential.SaveSystem(t.Context(), storage, newSystemCred(t)))
	info, err := os.Stat(systemFile)
	require.NoError(t, err)
	assert.Equal(t, fs.FileMode(0o644), info.Mode().Perm())

	groupName, wantGID := currentUserGroup(t)
	for _, groupArg := range []string{groupName, strconv.Itoa(wantGID)} {
		storage, err = machinecredential.OpenSystemWriteStorage(t.Context(), baseDir, "", groupArg, testWriteOpts(root)...)
		require.NoError(t, err, groupArg)
		require.NoError(t, machinecredential.SaveSystem(t.Context(), storage, newSystemCred(t)))
		info, err = os.Stat(systemFile)
		require.NoError(t, err)
		assert.Equal(t, fs.FileMode(0o640), info.Mode().Perm(), groupArg)
		stat, ok := info.Sys().(*syscall.Stat_t)
		require.True(t, ok)
		assert.Equal(t, uint32(wantGID), stat.Gid, groupArg)
	}

	// Opening without --group does not widen an existing 0640 file before SaveSystem.
	_, err = machinecredential.OpenSystemWriteStorage(t.Context(), baseDir, "", "", testWriteOpts(root)...)
	require.NoError(t, err)
	info, err = os.Stat(systemFile)
	require.NoError(t, err)
	assert.Equal(t, fs.FileMode(0o640), info.Mode().Perm())

	storage, err = machinecredential.OpenSystemWriteStorage(t.Context(), baseDir, "", "", testWriteOpts(root)...)
	require.NoError(t, err)
	require.NoError(t, machinecredential.SaveSystem(t.Context(), storage, newSystemCred(t)))
	info, err = os.Stat(systemFile)
	require.NoError(t, err)
	assert.Equal(t, fs.FileMode(0o644), info.Mode().Perm())
}

func TestOpenSystemWriteStorage_UnixDirectoryModes(t *testing.T) {
	t.Run("creates_0755_despite_restrictive_umask", func(t *testing.T) {
		oldUmask := syscall.Umask(0o077)
		t.Cleanup(func() { syscall.Umask(oldUmask) })

		root := t.TempDir()
		baseDir := filepath.Join(root, "snyk-system")
		_, err := machinecredential.OpenSystemWriteStorage(t.Context(), baseDir, "work", "", testWriteOpts(root)...)
		require.NoError(t, err)

		for _, dir := range []string{baseDir, filepath.Join(baseDir, "snyk_profiles")} {
			info, statErr := os.Stat(dir)
			require.NoError(t, statErr)
			assert.Equal(t, fs.FileMode(0o755), info.Mode().Perm(), dir)
		}
	})

	t.Run("preserves_existing_base_dir_mode", func(t *testing.T) {
		root := t.TempDir()
		baseDir := filepath.Join(root, "snyk-system")
		require.NoError(t, os.MkdirAll(baseDir, 0o750))
		require.NoError(t, os.Chmod(baseDir, 0o750))

		_, err := machinecredential.OpenSystemWriteStorage(t.Context(), baseDir, "", "", testWriteOpts(root)...)
		require.NoError(t, err)

		info, err := os.Stat(baseDir)
		require.NoError(t, err)
		assert.Equal(t, fs.FileMode(0o750), info.Mode().Perm())
	})
}

func TestOpenSystemWriteStorage_UnixRejectsUntrustedTarget(t *testing.T) {
	tests := []struct {
		name    string
		setup   func(t *testing.T, baseDir string)
		wantErr string
	}{
		{
			name: "group_writable_dir",
			setup: func(t *testing.T, baseDir string) {
				t.Helper()
				require.NoError(t, os.MkdirAll(baseDir, 0o775))
				require.NoError(t, os.Chmod(baseDir, 0o775))
			},
			wantErr: "writable by group or others",
		},
		{
			name: "symlink_at_file",
			setup: func(t *testing.T, baseDir string) {
				t.Helper()
				require.NoError(t, os.MkdirAll(baseDir, 0o755))
				target := filepath.Join(t.TempDir(), "target.json")
				require.NoError(t, os.WriteFile(target, []byte("{}"), 0o600))
				require.NoError(t, os.Symlink(target, filepath.Join(baseDir, "snyk.json")))
			},
			wantErr: "not a regular file",
		},
		{
			name: "symlink_at_lock",
			setup: func(t *testing.T, baseDir string) {
				t.Helper()
				require.NoError(t, os.MkdirAll(baseDir, 0o755))
				target := filepath.Join(t.TempDir(), "target.lock")
				require.NoError(t, os.WriteFile(target, nil, 0o600))
				require.NoError(t, os.Symlink(target, filepath.Join(baseDir, "snyk.json.lock")))
			},
			wantErr: "not a regular file",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			baseDir := filepath.Join(root, "snyk-system")
			tc.setup(t, baseDir)

			_, err := machinecredential.OpenSystemWriteStorage(t.Context(), baseDir, "", "", testWriteOpts(root)...)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func TestOpenSystemWriteStorage_UnixChecksTrustBeforeCreating(t *testing.T) {
	// A create and rollback still changes the parent's mtime, so an unchanged mtime proves nothing was created.
	assertUntouched := func(t *testing.T, dir string, open func() error) {
		t.Helper()
		past := time.Now().Add(-time.Hour).Truncate(time.Second)
		require.NoError(t, os.Chtimes(dir, past, past))
		require.Error(t, open())
		info, err := os.Stat(dir)
		require.NoError(t, err)
		assert.True(t, info.ModTime().Equal(past), "%s was modified", dir)
	}

	t.Run("given a symlinked base dir, when opening a named profile, then it is refused and nothing is created at the target", func(t *testing.T) {
		root := t.TempDir()
		target := filepath.Join(root, "target")
		require.NoError(t, os.Mkdir(target, 0o755))
		baseDir := filepath.Join(root, "snyk-system")
		require.NoError(t, os.Symlink(target, baseDir))

		assertUntouched(t, target, func() error {
			_, err := machinecredential.OpenSystemWriteStorage(t.Context(), baseDir, "work", "", testWriteOpts(root)...)
			return err
		})
		assert.NoDirExists(t, filepath.Join(target, "snyk_profiles"))
	})

	t.Run("given a group writable parent, when opening, then it is refused and nothing is created", func(t *testing.T) {
		root := t.TempDir()
		parent := filepath.Join(root, "parent")
		require.NoError(t, os.Mkdir(parent, 0o775))
		require.NoError(t, os.Chmod(parent, 0o775))
		baseDir := filepath.Join(parent, "snyk-system")

		assertUntouched(t, parent, func() error {
			_, err := machinecredential.OpenSystemWriteStorage(t.Context(), baseDir, "", "", testWriteOpts(root)...)
			return err
		})
		assert.NoDirExists(t, baseDir)
	})

	t.Run("given a symlink in a group writable directory above the base dir, when opening, then it is refused and nothing is created at the target", func(t *testing.T) {
		root := t.TempDir()
		target := filepath.Join(root, "target")
		require.NoError(t, os.Mkdir(target, 0o755))
		holder := filepath.Join(root, "holder")
		require.NoError(t, os.Mkdir(holder, 0o775))
		require.NoError(t, os.Chmod(holder, 0o775))
		link := filepath.Join(holder, "link")
		require.NoError(t, os.Symlink(target, link))
		baseDir := filepath.Join(link, "snyk-system")

		assertUntouched(t, target, func() error {
			_, err := machinecredential.OpenSystemWriteStorage(t.Context(), baseDir, "", "", testWriteOpts(root)...)
			return err
		})
		assert.NoDirExists(t, filepath.Join(target, "snyk-system"))
	})

	t.Run("given a group writable base dir, when opening a named profile, then it is refused and nothing is created", func(t *testing.T) {
		root := t.TempDir()
		baseDir := filepath.Join(root, "snyk-system")
		require.NoError(t, os.Mkdir(baseDir, 0o775))
		require.NoError(t, os.Chmod(baseDir, 0o775))

		assertUntouched(t, baseDir, func() error {
			_, err := machinecredential.OpenSystemWriteStorage(t.Context(), baseDir, "work", "", testWriteOpts(root)...)
			return err
		})
		assert.NoDirExists(t, filepath.Join(baseDir, "snyk_profiles"))
	})

	t.Run("given a missing parent, when opening, then it is refused and the parent is not created", func(t *testing.T) {
		root := t.TempDir()
		parent := filepath.Join(root, "missing")

		_, err := machinecredential.OpenSystemWriteStorage(t.Context(), filepath.Join(parent, "snyk-system"), "", "", testWriteOpts(root)...)
		require.Error(t, err)
		assert.NoDirExists(t, parent)
	})
}

func TestOpenSystemWriteStorage_UnixUnknownGroupAndUnwritableDirFail(t *testing.T) {
	for _, badGroup := range []string{"no-such-snyk-group-for-test", "999999999", "-1"} {
		t.Run("unknown_group_"+badGroup, func(t *testing.T) {
			root := t.TempDir()
			baseDir := filepath.Join(root, "snyk")
			_, err := machinecredential.OpenSystemWriteStorage(t.Context(), baseDir, "", badGroup, testWriteOpts(root)...)
			require.Error(t, err)
			assert.NoDirExists(t, baseDir, "failed group resolution must not create baseDir")
		})
	}

	t.Run("unwritable_parent_dir", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root ignores directory permission bits")
		}
		root := t.TempDir()
		parent := filepath.Join(root, "parent")
		require.NoError(t, os.MkdirAll(parent, 0o500))
		require.NoError(t, os.Chmod(parent, 0o500))
		t.Cleanup(func() { assert.NoError(t, os.Chmod(parent, 0o700)) })

		_, err := machinecredential.OpenSystemWriteStorage(t.Context(), filepath.Join(parent, "snyk"), "", "", testWriteOpts(root)...)
		require.Error(t, err)
	})

	t.Run("rolls_back_created_dir_on_probe_failure", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root ignores directory permission bits")
		}
		root := t.TempDir()
		baseDir := filepath.Join(root, "snyk-system")
		require.NoError(t, os.MkdirAll(baseDir, 0o500))
		require.NoError(t, os.Chmod(baseDir, 0o500))
		t.Cleanup(func() { assert.NoError(t, os.Chmod(baseDir, 0o700)) })

		_, err := machinecredential.OpenSystemWriteStorage(t.Context(), baseDir, "work", "", testWriteOpts(root)...)
		require.Error(t, err)
		assert.NoDirExists(t, filepath.Join(baseDir, "snyk_profiles"))
	})
}

func TestOpenSystemWriteStorage_OpensWithoutCreatingCredentialFile(t *testing.T) {
	root := t.TempDir()
	baseDir := filepath.Join(root, "snyk-system")
	systemFile := filepath.Join(baseDir, "snyk.json")

	storage, err := machinecredential.OpenSystemWriteStorage(t.Context(), baseDir, "", "", testWriteOpts(root)...)
	require.NoError(t, err)
	assert.NoFileExists(t, systemFile)

	require.NoError(t, machinecredential.SaveSystem(t.Context(), storage, newSystemCred(t)))
	rawBytes, err := os.ReadFile(systemFile)
	require.NoError(t, err)
	var rawMap map[string]any
	require.NoError(t, json.Unmarshal(rawBytes, &rawMap))
	assert.Len(t, rawMap, 1)
	assert.Contains(t, rawMap, machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
}

func TestSaveSystem_RejectsEmptyOrigin(t *testing.T) {
	root := t.TempDir()
	baseDir := filepath.Join(root, "snyk-system")
	storage, err := machinecredential.OpenSystemWriteStorage(t.Context(), baseDir, "", "", testWriteOpts(root)...)
	require.NoError(t, err)

	cred := newCredential(t)
	cred.Origin = ""
	err = machinecredential.SaveSystem(t.Context(), storage, cred)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "origin")
	assert.NoFileExists(t, filepath.Join(baseDir, "snyk.json"))
}

func TestOpenSystemWriteStorage_LockTimeoutDoesNotWrapDeadlineExceeded(t *testing.T) {
	root := t.TempDir()
	baseDir := filepath.Join(root, "snyk-system")
	require.NoError(t, os.MkdirAll(baseDir, 0o755))
	holder, err := configuration.NewWithError(configuration.WithPinnedFile(filepath.Join(baseDir, "snyk.json")))
	require.NoError(t, err)
	require.NoError(t, holder.GetStorage().Lock(t.Context(), time.Millisecond))
	t.Cleanup(func() { assert.NoError(t, holder.GetStorage().Unlock()) })

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()

	_, err = machinecredential.OpenSystemWriteStorage(ctx, baseDir, "", "", testWriteOpts(root)...)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cannot be locked")
	assert.NotErrorIs(t, err, context.DeadlineExceeded)
}

func TestSaveSystem_LockTimeoutDoesNotWrapDeadlineExceeded(t *testing.T) {
	root := t.TempDir()
	baseDir := filepath.Join(root, "snyk-system")
	require.NoError(t, os.MkdirAll(baseDir, 0o755))
	storage, err := machinecredential.OpenSystemWriteStorage(t.Context(), baseDir, "", "", testWriteOpts(root)...)
	require.NoError(t, err)
	holder, err := configuration.NewWithError(configuration.WithPinnedFile(filepath.Join(baseDir, "snyk.json")))
	require.NoError(t, err)
	require.NoError(t, holder.GetStorage().Lock(t.Context(), time.Millisecond))
	t.Cleanup(func() { assert.NoError(t, holder.GetStorage().Unlock()) })
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()

	err = machinecredential.SaveSystem(ctx, storage, newSystemCred(t))

	require.Error(t, err)
	assert.Contains(t, err.Error(), "cannot be locked")
	assert.NotErrorIs(t, err, context.DeadlineExceeded)
}
func TestOpenSystemWriteStorage_RejectsAnExistingFileThatIsNotJSON(t *testing.T) {
	root := t.TempDir()
	baseDir := filepath.Join(root, "snyk-system")
	require.NoError(t, os.MkdirAll(baseDir, 0o755))
	systemFile := filepath.Join(baseDir, "snyk.json")
	require.NoError(t, os.WriteFile(systemFile, []byte(`{"half":`), 0o644))

	_, err := machinecredential.OpenSystemWriteStorage(t.Context(), baseDir, "", "", testWriteOpts(root)...)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "system configuration file cannot be used")
	content, readErr := os.ReadFile(systemFile)
	require.NoError(t, readErr)
	assert.Equal(t, `{"half":`, string(content))
}

func TestOpenSystemWriteStorage_AcceptsAWhitespaceOnlyFileAndSavesOverIt(t *testing.T) {
	root := t.TempDir()
	baseDir := filepath.Join(root, "snyk-system")
	require.NoError(t, os.MkdirAll(baseDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(baseDir, "snyk.json"), []byte(" \n"), 0o644))
	storage, err := machinecredential.OpenSystemWriteStorage(t.Context(), baseDir, "", "", testWriteOpts(root)...)
	require.NoError(t, err)
	content, err := os.ReadFile(filepath.Join(baseDir, "snyk.json"))
	require.NoError(t, err)
	assert.Empty(t, content)
	cred := newSystemCred(t)

	require.NoError(t, machinecredential.SaveSystem(t.Context(), storage, cred))

	assert.Equal(t, cred.ClientID, readSystemIdentity(t, filepath.Join(baseDir, "snyk.json")).ClientID)
}

func readSystemIdentity(t *testing.T, path string) machinecredential.Identity {
	t.Helper()
	config, err := configuration.NewWithError(configuration.WithPinnedFile(path))
	require.NoError(t, err)
	identity, err := machinecredential.LoadIdentity(config)
	require.NoError(t, err)
	return identity
}
