package machinecredential_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

func testWriteOpts(trustRoot string) []machinecredential.SystemWriteOption {
	if runtime.GOOS == "windows" {
		return nil
	}
	return []machinecredential.SystemWriteOption{
		machinecredential.WithWriteTrustedOwner(uint32(os.Geteuid())), //nolint:gosec // uid fits in uint32
		machinecredential.WithWriteTrustRoot(trustRoot),
	}
}

func mustSymlink(t *testing.T, target, link string) {
	t.Helper()
	err := os.Symlink(target, link)
	if runtime.GOOS == "windows" && err != nil {
		t.Skipf("cannot create symlink on Windows without developer mode: %v", err)
	}
	require.NoError(t, err)
}

func TestOpenSystemConfig_RejectsWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows-only fail-closed check")
	}
	baseDir := filepath.Join(t.TempDir(), "snyk-system")
	_, err := machinecredential.OpenSystemConfig(t.Context(), baseDir, "", "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not supported")
	assert.NoDirExists(t, baseDir)
}

func TestOpenSystemConfig_OpensWithoutCreatingCredentialFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows system-scope enrollment fails closed until Windows ACL support lands")
	}
	root := t.TempDir()
	baseDir := filepath.Join(root, "snyk-system")

	cfg, err := machinecredential.OpenSystemConfig(t.Context(), baseDir, "", "", testWriteOpts(root)...)
	require.NoError(t, err)
	assert.NoFileExists(t, filepath.Join(baseDir, "snyk.json"))

	cred := newCredential(t)
	cred.Origin = "https://api.snyk.io"
	require.NoError(t, machinecredential.SaveSystem(t.Context(), cfg, cred))

	rawBytes, err := os.ReadFile(filepath.Join(baseDir, "snyk.json"))
	require.NoError(t, err)
	var rawMap map[string]any
	require.NoError(t, json.Unmarshal(rawBytes, &rawMap))
	assert.Len(t, rawMap, 1)
	assert.Contains(t, rawMap, machinecredential.CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE)

	reopened, err := configuration.NewWithError(configuration.WithPinnedFile(filepath.Join(baseDir, "snyk.json")))
	require.NoError(t, err)
	loaded, err := machinecredential.ReadPreviousSystemIdentity(t.Context(), reopened)
	require.NoError(t, err)
	assert.Equal(t, cred.ClientID, loaded.ClientID)
	assert.Equal(t, cred.Origin, loaded.Origin)

	_, userErr := machinecredential.Load(reopened)
	assert.ErrorIs(t, userErr, machinecredential.ErrNotEnrolled)
}

func TestSaveSystem_RejectsEmptyOrigin(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows system-scope enrollment fails closed until Windows ACL support lands")
	}
	root := t.TempDir()
	baseDir := filepath.Join(root, "snyk-system")
	cfg, err := machinecredential.OpenSystemConfig(t.Context(), baseDir, "", "", testWriteOpts(root)...)
	require.NoError(t, err)

	cred := newCredential(t)
	cred.Origin = ""
	err = machinecredential.SaveSystem(t.Context(), cfg, cred)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "origin")
	assert.NoFileExists(t, filepath.Join(baseDir, "snyk.json"))
}

func TestOpenSystemConfig_RejectsUnsafeAndCorruptPaths(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows system-scope enrollment fails closed until Windows ACL support lands")
	}
	tests := []struct {
		name    string
		profile string
		setup   func(t *testing.T, baseDir string) string
	}{
		{
			name: "corrupt_json",
			setup: func(t *testing.T, baseDir string) string {
				t.Helper()
				require.NoError(t, os.MkdirAll(baseDir, 0o755))
				require.NoError(t, os.WriteFile(filepath.Join(baseDir, "snyk.json"), []byte("{corrupt"), 0o644))
				return baseDir
			},
		},
		{
			name: "regular_file_at_base_dir",
			setup: func(t *testing.T, baseDir string) string {
				t.Helper()
				require.NoError(t, os.WriteFile(baseDir, []byte("not a dir"), 0o644))
				return baseDir
			},
		},
		{
			name: "symlink_at_base_dir",
			setup: func(t *testing.T, baseDir string) string {
				t.Helper()
				mustSymlink(t, t.TempDir(), baseDir)
				return baseDir
			},
		},
		{
			name:    "trailing_slash_symlink_at_base_dir",
			profile: "work",
			setup: func(t *testing.T, baseDir string) string {
				t.Helper()
				mustSymlink(t, t.TempDir(), baseDir)
				return baseDir + string(os.PathSeparator)
			},
		},
		{
			name:    "symlink_at_profiles_dir",
			profile: "work",
			setup: func(t *testing.T, baseDir string) string {
				t.Helper()
				require.NoError(t, os.MkdirAll(baseDir, 0o755))
				mustSymlink(t, t.TempDir(), filepath.Join(baseDir, "snyk_profiles"))
				return baseDir
			},
		},
		{
			name: "symlink_at_system_file",
			setup: func(t *testing.T, baseDir string) string {
				t.Helper()
				require.NoError(t, os.MkdirAll(baseDir, 0o755))
				target := filepath.Join(t.TempDir(), "target.json")
				require.NoError(t, os.WriteFile(target, []byte("{}"), 0o600))
				mustSymlink(t, target, filepath.Join(baseDir, "snyk.json"))
				return baseDir
			},
		},
		{
			name: "symlink_at_lock_file",
			setup: func(t *testing.T, baseDir string) string {
				t.Helper()
				require.NoError(t, os.MkdirAll(baseDir, 0o755))
				target := filepath.Join(t.TempDir(), "target.lock")
				require.NoError(t, os.WriteFile(target, nil, 0o600))
				mustSymlink(t, target, filepath.Join(baseDir, "snyk.json.lock"))
				return baseDir
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			baseDir := filepath.Join(root, "snyk-system")
			if tc.setup != nil {
				baseDir = tc.setup(t, baseDir)
			}
			_, err := machinecredential.OpenSystemConfig(t.Context(), baseDir, tc.profile, "", testWriteOpts(root)...)
			require.Error(t, err)
		})
	}
}

func TestOpenSystemConfig_SaveSystemRechecksSymlinkUnderLock(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows system-scope enrollment fails closed until Windows ACL support lands")
	}
	root := t.TempDir()
	baseDir := filepath.Join(root, "snyk-system")
	cfg, err := machinecredential.OpenSystemConfig(t.Context(), baseDir, "", "", testWriteOpts(root)...)
	require.NoError(t, err)

	victim := filepath.Join(t.TempDir(), "victim.json")
	require.NoError(t, os.WriteFile(victim, []byte(`{"untouched":true}`), 0o600))
	mustSymlink(t, victim, filepath.Join(baseDir, "snyk.json"))

	cred := newCredential(t)
	cred.Origin = "https://api.snyk.io"
	err = machinecredential.SaveSystem(t.Context(), cfg, cred)
	require.Error(t, err)

	got, readErr := os.ReadFile(victim)
	require.NoError(t, readErr)
	assert.Equal(t, `{"untouched":true}`, string(got))
}

func TestOpenSystemConfig_LockTimeoutDoesNotWrapDeadlineExceeded(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows system-scope enrollment fails closed until Windows ACL support lands")
	}
	root := t.TempDir()
	baseDir := filepath.Join(root, "snyk-system")
	require.NoError(t, os.MkdirAll(baseDir, 0o755))
	holder, err := configuration.NewWithError(configuration.WithPinnedFile(filepath.Join(baseDir, "snyk.json")))
	require.NoError(t, err)
	require.NoError(t, holder.GetStorage().Lock(t.Context(), time.Millisecond))
	t.Cleanup(func() { assert.NoError(t, holder.GetStorage().Unlock()) })

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()

	_, err = machinecredential.OpenSystemConfig(ctx, baseDir, "", "", testWriteOpts(root)...)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cannot be locked")
	assert.NotErrorIs(t, err, context.DeadlineExceeded)
}
