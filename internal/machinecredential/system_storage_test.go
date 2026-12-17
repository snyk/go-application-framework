package machinecredential_test

import (
	"context"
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

func mustSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("cannot create symlink: %v", err)
	}
}

func TestOpenSystemConfig_OpensWithoutCreatingCredentialFile(t *testing.T) {
	baseDir := filepath.Join(t.TempDir(), "snyk-system")

	cfg, err := machinecredential.OpenSystemConfig(t.Context(), baseDir, "", "")
	require.NoError(t, err)
	assert.NoFileExists(t, filepath.Join(baseDir, "snyk.json"))

	cred := newCredential(t)
	cred.Origin = "https://api.snyk.io"
	require.NoError(t, machinecredential.Save(t.Context(), cfg, cred))

	reopened, err := configuration.NewWithError(configuration.WithPinnedFile(filepath.Join(baseDir, "snyk.json")))
	require.NoError(t, err)
	loaded, err := machinecredential.Load(reopened)
	require.NoError(t, err)
	assert.Equal(t, cred.ClientID, loaded.ClientID)
	assert.Equal(t, cred.Origin, loaded.Origin)
}

func TestOpenSystemConfig_RejectsUnsafeAndCorruptPaths(t *testing.T) {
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
			baseDir := filepath.Join(t.TempDir(), "snyk-system")
			if tc.setup != nil {
				baseDir = tc.setup(t, baseDir)
			}
			_, err := machinecredential.OpenSystemConfig(t.Context(), baseDir, tc.profile, "")
			require.Error(t, err)
		})
	}
}

func TestOpenSystemConfig_LockTimeoutDoesNotWrapDeadlineExceeded(t *testing.T) {
	baseDir := t.TempDir()
	holder, err := configuration.NewWithError(configuration.WithPinnedFile(filepath.Join(baseDir, "snyk.json")))
	require.NoError(t, err)
	require.NoError(t, holder.GetStorage().Lock(t.Context(), time.Millisecond))
	t.Cleanup(func() { assert.NoError(t, holder.GetStorage().Unlock()) })

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()

	_, err = machinecredential.OpenSystemConfig(ctx, baseDir, "", "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cannot be locked")
	assert.NotErrorIs(t, err, context.DeadlineExceeded)
}

func TestOpenSystemConfig_RejectsGroupOnWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows-only group rejection")
	}
	_, err := machinecredential.OpenSystemConfig(t.Context(), filepath.Join(t.TempDir(), "snyk"), "", "staff")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "Unix")
}
