//go:build !windows

package machinecredential_test

import (
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/configuration/profile"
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

func readSystemIdentity(t *testing.T, path string) machinecredential.Identity {
	t.Helper()
	config, err := configuration.NewWithError(configuration.WithPinnedFile(path))
	require.NoError(t, err)
	identity, err := machinecredential.LoadIdentity(config)
	require.NoError(t, err)
	return identity
}

// useTrustedSystemDir makes system scope writes go to a directory below a fresh trust root and returns it.
func useTrustedSystemDir(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	baseDir := filepath.Join(root, "snyk-system")
	useSystemEnrollDir(t, func() (string, error) { return baseDir, nil }, testWriteOpts(root)...)
	return baseDir
}

func writeSystemCredential(t *testing.T, config configuration.Configuration, clientID string) error {
	t.Helper()
	return config.SetWithError(t.Context(), machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, encodedCredential(t, clientID))
}

func fileMode(t *testing.T, path string) fs.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	require.NoError(t, err)
	return info.Mode().Perm()
}

func TestRouter_GivenSystemScopeAndAGroup_WhenSetWithError_ThenTheDirectoriesAndAGroupReadableFileAreCreated(t *testing.T) {
	baseDir := useTrustedSystemDir(t)
	groupName, gid := currentUserGroup(t)
	config := systemWriter(t)
	profile.SetMarker(config, "work")
	config.Set(machinecredential.CONFIG_KEY_GROUP, groupName)

	require.NoError(t, writeSystemCredential(t, config, "system-client"))

	path := filepath.Join(baseDir, "snyk_profiles", "work.json")
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o640), info.Mode().Perm())
	stat, ok := info.Sys().(*syscall.Stat_t)
	require.True(t, ok)
	assert.Equal(t, uint32(gid), stat.Gid) //nolint:gosec // a gid fits in uint32
	assert.Equal(t, "system-client", readSystemIdentity(t, path).ClientID)
	identity, err := machinecredential.ReplacedIdentity(config)
	require.NoError(t, err)
	assert.Equal(t, "system-client", identity.ClientID)
}

func TestRouter_GivenSystemScope_WhenTheGroupChangesBetweenWrites_ThenEachWriteGivesTheFileItsMode(t *testing.T) {
	baseDir := useTrustedSystemDir(t)
	path := filepath.Join(baseDir, "snyk.json")
	groupName, gid := currentUserGroup(t)
	config := systemWriter(t)

	require.NoError(t, writeSystemCredential(t, config, "system-client"))
	assert.Equal(t, fs.FileMode(0o644), fileMode(t, path))

	for _, group := range []string{groupName, strconv.Itoa(gid)} {
		grouped := config.Clone()
		grouped.PersistInStorage(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
		grouped.Set(machinecredential.CONFIG_KEY_GROUP, group)
		require.NoError(t, writeSystemCredential(t, grouped, "system-client"), group)
		assert.Equal(t, fs.FileMode(0o640), fileMode(t, path), group)
	}

	require.NoError(t, machinecredential.CheckStorage(t.Context(), config))
	assert.Equal(t, fs.FileMode(0o640), fileMode(t, path), "checking the storage does not widen the file")

	require.NoError(t, writeSystemCredential(t, config, "system-client"))
	assert.Equal(t, fs.FileMode(0o644), fileMode(t, path))
}

func TestRouter_GivenSystemScope_WhenUnsetWithError_ThenTheValueLeavesTheSystemFile(t *testing.T) {
	baseDir := useTrustedSystemDir(t)
	config := systemWriter(t)
	require.NoError(t, writeSystemCredential(t, config, "system-client"))

	require.NoError(t, config.UnsetWithError(t.Context(), machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE))

	path := filepath.Join(baseDir, "snyk.json")
	assert.FileExists(t, path)
	assert.Empty(t, configuration.NewWithOpts(configuration.WithPinnedFile(path)).GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE))
	_, err := machinecredential.ReplacedIdentity(config)
	assert.ErrorIs(t, err, machinecredential.ErrNotEnrolled)
}

func TestRouter_GivenASystemScopeWriteOnAClone_WhenTheParentWrites_ThenTheUserFileIsWritten(t *testing.T) {
	open := fileBackedConfig(t)
	baseDir := useTrustedSystemDir(t)
	parent := routed(open())
	parent.Set(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, true)
	clone := parent.Clone()
	clone.PersistInStorage(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
	clone.Set(machinecredential.CONFIG_KEY_SCOPE, machinecredential.ScopeSystem)
	require.NoError(t, writeSystemCredential(t, clone, "system-client"))

	require.NoError(t, writeSystemCredential(t, parent, "user-client"))

	assert.Equal(t, "system-client", readSystemIdentity(t, filepath.Join(baseDir, "snyk.json")).ClientID)
	assert.Equal(t, "user-client", machinecredential.StoredClientID(open().GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)))
}

func TestRouter_GivenAUserCredential_WhenASystemScopeCheckIsFollowedByAWrite_ThenTheUserCredentialStaysInTheUserFile(t *testing.T) {
	open := fileBackedConfig(t)
	baseDir := useTrustedSystemDir(t)
	systemFile := filepath.Join(baseDir, "snyk.json")
	require.NoError(t, writeSystemCredential(t, routed(open()), "user-client"))
	config := routed(open())
	config.Set(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, true)
	config.Set(machinecredential.CONFIG_KEY_SCOPE, machinecredential.ScopeSystem)

	require.NoError(t, machinecredential.CheckStorage(t.Context(), config))
	assert.NoFileExists(t, systemFile)

	require.NoError(t, writeSystemCredential(t, config, "system-client"))

	assert.Equal(t, "system-client", readSystemIdentity(t, systemFile).ClientID)
	assert.Equal(t, "user-client", machinecredential.StoredClientID(open().GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)))
}

func TestRouter_GivenSystemScope_WhenCheckedAndWritten_ThenTheUserFileIsNotTouched(t *testing.T) {
	open := fileBackedConfig(t)
	baseDir := useTrustedSystemDir(t)
	config := routed(open())
	config.Set(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, true)
	config.Set(machinecredential.CONFIG_KEY_SCOPE, machinecredential.ScopeSystem)
	userFile := configuration.StorageLocation(config)
	require.NotEmpty(t, userFile)

	require.NoError(t, machinecredential.CheckStorage(t.Context(), config))
	require.NoError(t, writeSystemCredential(t, config, "system-client"))
	config.PersistInStorage("other")
	require.NoError(t, config.SetWithError(t.Context(), "other", "value"))

	assert.NoFileExists(t, userFile)
	assert.NoFileExists(t, userFile+".lock")
	assert.Equal(t, "system-client", readSystemIdentity(t, filepath.Join(baseDir, "snyk.json")).ClientID)
}

func TestRouter_GivenSystemScope_WhenTheValueCannotBeASystemCredential_ThenNothingIsWritten(t *testing.T) {
	withoutOrigin := newCredential(t)
	scratch := configuration.NewWithOpts()
	require.NoError(t, machinecredential.Publish(scratch, withoutOrigin))
	for name, tc := range map[string]struct {
		value any
		want  string
	}{
		"not a string":   {value: 42, want: "not a string"},
		"without origin": {value: scratch.GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE), want: "no origin"},
	} {
		t.Run(name, func(t *testing.T) {
			baseDir := useTrustedSystemDir(t)
			config := systemWriter(t)

			err := config.SetWithError(t.Context(), machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, tc.value)

			require.ErrorContains(t, err, tc.want)
			assert.NoFileExists(t, filepath.Join(baseDir, "snyk.json"))
			assert.Empty(t, config.GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE))
		})
	}
}

func TestRouter_GivenSystemScope_WhenWrittenConcurrently_ThenEveryWriteSucceeds(t *testing.T) {
	open := fileBackedConfig(t)
	baseDir := useTrustedSystemDir(t)
	config := routed(open())
	config.Set(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, true)
	config.Set(machinecredential.CONFIG_KEY_SCOPE, machinecredential.ScopeSystem)
	value := encodedCredential(t, "system-client")

	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Go(func() {
			errs <- config.SetWithError(t.Context(), machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, value)
			config.Set(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, value)
		})
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		require.NoError(t, err)
	}
	assert.Equal(t, "system-client", readSystemIdentity(t, filepath.Join(baseDir, "snyk.json")).ClientID)
	assert.Empty(t, open().GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE))
}

func TestRouter_GivenSystemScope_WhenTheStorageIsChecked_ThenTheSystemFileIsNotCreated(t *testing.T) {
	baseDir := useTrustedSystemDir(t)
	systemFile := filepath.Join(baseDir, "snyk.json")
	config := systemWriter(t)

	require.NoError(t, machinecredential.CheckStorage(t.Context(), config))
	assert.NoFileExists(t, systemFile)

	require.NoError(t, writeSystemCredential(t, config, "system-client"))
	rawBytes, err := os.ReadFile(systemFile)
	require.NoError(t, err)
	var rawMap map[string]any
	require.NoError(t, json.Unmarshal(rawBytes, &rawMap))
	assert.Len(t, rawMap, 1)
	assert.Contains(t, rawMap, machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
}

func TestRouter_GivenSystemScopeWithoutTrustOptions_WhenNotRoot_ThenItRequiresRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root")
	}
	baseDir := filepath.Join(t.TempDir(), "snyk-system")
	useSystemEnrollDir(t, func() (string, error) { return baseDir, nil })

	err := machinecredential.CheckStorage(t.Context(), systemWriter(t))

	require.ErrorContains(t, err, "root privileges")
	assert.NoDirExists(t, baseDir)
}

func TestRouter_GivenSystemScope_WhenDirectoriesAreCreated_ThenTheyAreTraversable(t *testing.T) {
	t.Run("creates 0755 despite a restrictive umask", func(t *testing.T) {
		oldUmask := syscall.Umask(0o077)
		t.Cleanup(func() { syscall.Umask(oldUmask) })
		baseDir := useTrustedSystemDir(t)
		config := systemWriter(t)
		profile.SetMarker(config, "work")

		require.NoError(t, machinecredential.CheckStorage(t.Context(), config))

		for _, dir := range []string{baseDir, filepath.Join(baseDir, "snyk_profiles")} {
			assert.Equal(t, fs.FileMode(0o755), fileMode(t, dir), dir)
		}
	})

	t.Run("keeps the mode of an existing base directory", func(t *testing.T) {
		baseDir := useTrustedSystemDir(t)
		require.NoError(t, os.MkdirAll(baseDir, 0o750))
		require.NoError(t, os.Chmod(baseDir, 0o750))

		require.NoError(t, machinecredential.CheckStorage(t.Context(), systemWriter(t)))

		assert.Equal(t, fs.FileMode(0o750), fileMode(t, baseDir))
	})
}

func TestRouter_GivenAnUntrustedSystemTarget_WhenTheStorageIsChecked_ThenItIsRefused(t *testing.T) {
	tests := []struct {
		name    string
		setup   func(t *testing.T, baseDir string)
		wantErr string
	}{
		{
			name: "group writable directory",
			setup: func(t *testing.T, baseDir string) {
				t.Helper()
				require.NoError(t, os.MkdirAll(baseDir, 0o775))
				require.NoError(t, os.Chmod(baseDir, 0o775))
			},
			wantErr: "writable by group or others",
		},
		{
			name: "symlink at the file",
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
			name: "symlink at the lock",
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
			baseDir := useTrustedSystemDir(t)
			tc.setup(t, baseDir)

			err := machinecredential.CheckStorage(t.Context(), systemWriter(t))

			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}

func TestRouter_GivenAnUntrustedSystemPath_WhenTheStorageIsChecked_ThenNothingIsCreated(t *testing.T) {
	// A create and rollback still changes the parent's mtime, so an unchanged mtime proves nothing was created.
	assertUntouched := func(t *testing.T, dir string, check func() error) {
		t.Helper()
		past := time.Now().Add(-time.Hour).Truncate(time.Second)
		require.NoError(t, os.Chtimes(dir, past, past))
		require.Error(t, check())
		info, err := os.Stat(dir)
		require.NoError(t, err)
		assert.True(t, info.ModTime().Equal(past), "%s was modified", dir)
	}
	checkAt := func(t *testing.T, root, baseDir, profileName string) func() error {
		t.Helper()
		useSystemEnrollDir(t, func() (string, error) { return baseDir, nil }, testWriteOpts(root)...)
		config := systemWriter(t)
		if profileName != "" {
			profile.SetMarker(config, profileName)
		}
		return func() error { return machinecredential.CheckStorage(t.Context(), config) }
	}

	t.Run("given a symlinked base dir, when checking a named profile, then it is refused and nothing is created at the target", func(t *testing.T) {
		root := t.TempDir()
		target := filepath.Join(root, "target")
		require.NoError(t, os.Mkdir(target, 0o755))
		baseDir := filepath.Join(root, "snyk-system")
		require.NoError(t, os.Symlink(target, baseDir))

		assertUntouched(t, target, checkAt(t, root, baseDir, "work"))
		assert.NoDirExists(t, filepath.Join(target, "snyk_profiles"))
	})

	t.Run("given a group writable parent, when checking, then it is refused and nothing is created", func(t *testing.T) {
		root := t.TempDir()
		parent := filepath.Join(root, "parent")
		require.NoError(t, os.Mkdir(parent, 0o775))
		require.NoError(t, os.Chmod(parent, 0o775))
		baseDir := filepath.Join(parent, "snyk-system")

		assertUntouched(t, parent, checkAt(t, root, baseDir, ""))
		assert.NoDirExists(t, baseDir)
	})

	t.Run("given a symlink in a group writable directory above the base dir, when checking, then it is refused and nothing is created at the target", func(t *testing.T) {
		root := t.TempDir()
		target := filepath.Join(root, "target")
		require.NoError(t, os.Mkdir(target, 0o755))
		holder := filepath.Join(root, "holder")
		require.NoError(t, os.Mkdir(holder, 0o775))
		require.NoError(t, os.Chmod(holder, 0o775))
		link := filepath.Join(holder, "link")
		require.NoError(t, os.Symlink(target, link))

		assertUntouched(t, target, checkAt(t, root, filepath.Join(link, "snyk-system"), ""))
		assert.NoDirExists(t, filepath.Join(target, "snyk-system"))
	})

	t.Run("given a group writable base dir, when checking a named profile, then it is refused and nothing is created", func(t *testing.T) {
		root := t.TempDir()
		baseDir := filepath.Join(root, "snyk-system")
		require.NoError(t, os.Mkdir(baseDir, 0o775))
		require.NoError(t, os.Chmod(baseDir, 0o775))

		assertUntouched(t, baseDir, checkAt(t, root, baseDir, "work"))
		assert.NoDirExists(t, filepath.Join(baseDir, "snyk_profiles"))
	})

	t.Run("given a missing parent, when checking, then it is refused and the parent is not created", func(t *testing.T) {
		root := t.TempDir()
		parent := filepath.Join(root, "missing")

		require.Error(t, checkAt(t, root, filepath.Join(parent, "snyk-system"), "")())
		assert.NoDirExists(t, parent)
	})
}

func TestRouter_GivenAnUnusableGroupOrDirectory_WhenTheStorageIsChecked_ThenItFails(t *testing.T) {
	for _, badGroup := range []string{"no-such-snyk-group-for-test", "999999999", "-1"} {
		t.Run("unknown group "+badGroup, func(t *testing.T) {
			baseDir := useTrustedSystemDir(t)
			config := systemWriter(t)
			config.Set(machinecredential.CONFIG_KEY_GROUP, badGroup)

			require.Error(t, machinecredential.CheckStorage(t.Context(), config))
			assert.NoDirExists(t, baseDir, "a group that cannot be resolved creates nothing")
		})
	}

	t.Run("unwritable directory", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root ignores directory permission bits")
		}
		baseDir := useTrustedSystemDir(t)
		require.NoError(t, os.MkdirAll(baseDir, 0o500))
		require.NoError(t, os.Chmod(baseDir, 0o500))
		t.Cleanup(func() { assert.NoError(t, os.Chmod(baseDir, 0o700)) })
		config := systemWriter(t)
		profile.SetMarker(config, "work")

		require.Error(t, machinecredential.CheckStorage(t.Context(), config))
		assert.NoDirExists(t, filepath.Join(baseDir, "snyk_profiles"))
	})
}

func TestRouter_GivenTheSystemFileLockIsHeld_WhenTheDeadlinePasses_ThenTheDeadlineIsNotWrapped(t *testing.T) {
	for name, write := range map[string]func(ctx context.Context, config configuration.Configuration) error{
		"CheckStorage": machinecredential.CheckStorage,
		"SetWithError": func(ctx context.Context, config configuration.Configuration) error {
			return config.SetWithError(ctx, machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, encodedCredential(t, "system-client"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			baseDir := useTrustedSystemDir(t)
			require.NoError(t, os.MkdirAll(baseDir, 0o755))
			holder := configuration.NewJsonStorage(filepath.Join(baseDir, "snyk.json"))
			require.NoError(t, holder.Lock(t.Context(), time.Millisecond))
			t.Cleanup(func() { assert.NoError(t, holder.Unlock()) })
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
			defer cancel()

			err := write(ctx, systemWriter(t))

			require.ErrorContains(t, err, "cannot be locked")
			assert.NotErrorIs(t, err, context.DeadlineExceeded)
		})
	}
}

func TestRouter_GivenASystemFileThatIsNotJSON_WhenTheStorageIsChecked_ThenItIsRefusedAndLeftAlone(t *testing.T) {
	baseDir := useTrustedSystemDir(t)
	require.NoError(t, os.MkdirAll(baseDir, 0o755))
	systemFile := filepath.Join(baseDir, "snyk.json")
	require.NoError(t, os.WriteFile(systemFile, []byte(`{"half":`), 0o644))

	err := machinecredential.CheckStorage(t.Context(), systemWriter(t))

	require.ErrorContains(t, err, "system configuration file cannot be used")
	content, readErr := os.ReadFile(systemFile)
	require.NoError(t, readErr)
	assert.Equal(t, `{"half":`, string(content))
}

func TestRouter_GivenAWhitespaceOnlySystemFile_WhenSetWithError_ThenTheCredentialIsSavedOverIt(t *testing.T) {
	baseDir := useTrustedSystemDir(t)
	require.NoError(t, os.MkdirAll(baseDir, 0o755))
	systemFile := filepath.Join(baseDir, "snyk.json")
	require.NoError(t, os.WriteFile(systemFile, []byte(" \n"), 0o644))

	require.NoError(t, writeSystemCredential(t, systemWriter(t), "system-client"))

	assert.Equal(t, "system-client", readSystemIdentity(t, systemFile).ClientID)
}

func TestReplacedIdentity_GivenSystemScope_WhenTheSystemFileCannotBeRead_ThenItReportsAnError(t *testing.T) {
	baseDir := useTrustedSystemDir(t)
	require.NoError(t, os.MkdirAll(baseDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(baseDir, "snyk.json"), []byte("{not json"), 0o644))

	_, err := machinecredential.ReplacedIdentity(systemWriter(t))

	require.Error(t, err)
	assert.NotErrorIs(t, err, machinecredential.ErrNotEnrolled)
}
