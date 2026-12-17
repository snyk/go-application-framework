//go:build unix

package machinecredential_test

import (
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/machinecredential"
)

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

func TestOpenSystemConfig_UnixPermissionsGroupAndNonWideningPreflight(t *testing.T) {
	baseDir := filepath.Join(t.TempDir(), "snyk-system")
	systemFile := filepath.Join(baseDir, "snyk.json")

	// Default system config writes 0644.
	cfg, err := machinecredential.OpenSystemConfig(t.Context(), baseDir, "", "")
	require.NoError(t, err)
	require.NoError(t, machinecredential.Save(t.Context(), cfg, newCredential(t)))
	info, err := os.Stat(systemFile)
	require.NoError(t, err)
	assert.Equal(t, fs.FileMode(0o644), info.Mode().Perm())

	// Group by name or canonical numeric GID writes 0640 with that group.
	groupName, wantGID := currentUserGroup(t)
	for _, groupArg := range []string{groupName, strconv.Itoa(wantGID)} {
		cfg, err = machinecredential.OpenSystemConfig(t.Context(), baseDir, "", groupArg)
		require.NoError(t, err, groupArg)
		require.NoError(t, machinecredential.Save(t.Context(), cfg, newCredential(t)))
		info, err = os.Stat(systemFile)
		require.NoError(t, err)
		assert.Equal(t, fs.FileMode(0o640), info.Mode().Perm(), groupArg)
		stat, ok := info.Sys().(*syscall.Stat_t)
		require.True(t, ok)
		assert.Equal(t, uint32(wantGID), stat.Gid, groupArg)
	}

	// Opening without --group does not widen an existing 0640 file before Save.
	_, err = machinecredential.OpenSystemConfig(t.Context(), baseDir, "", "")
	require.NoError(t, err)
	info, err = os.Stat(systemFile)
	require.NoError(t, err)
	assert.Equal(t, fs.FileMode(0o640), info.Mode().Perm())
}

func TestOpenSystemConfig_UnixDirectoryModes(t *testing.T) {
	t.Run("creates_0755_despite_restrictive_umask", func(t *testing.T) {
		oldUmask := syscall.Umask(0o077)
		t.Cleanup(func() { syscall.Umask(oldUmask) })

		baseDir := filepath.Join(t.TempDir(), "snyk-system")
		_, err := machinecredential.OpenSystemConfig(t.Context(), baseDir, "work", "")
		require.NoError(t, err)

		for _, dir := range []string{baseDir, filepath.Join(baseDir, "snyk_profiles")} {
			info, statErr := os.Stat(dir)
			require.NoError(t, statErr)
			assert.Equal(t, fs.FileMode(0o755), info.Mode().Perm(), dir)
		}
	})

	t.Run("preserves_existing_base_dir_mode", func(t *testing.T) {
		baseDir := filepath.Join(t.TempDir(), "snyk-system")
		require.NoError(t, os.MkdirAll(baseDir, 0o750))
		require.NoError(t, os.Chmod(baseDir, 0o750))

		_, err := machinecredential.OpenSystemConfig(t.Context(), baseDir, "", "")
		require.NoError(t, err)

		info, err := os.Stat(baseDir)
		require.NoError(t, err)
		assert.Equal(t, fs.FileMode(0o750), info.Mode().Perm())
	})
}

func TestOpenSystemConfig_UnixUnknownGroupAndUnwritableDirFail(t *testing.T) {
	for _, badGroup := range []string{"no-such-snyk-group-for-test", "999999999", "-1"} {
		t.Run("unknown_group_"+badGroup, func(t *testing.T) {
			_, err := machinecredential.OpenSystemConfig(t.Context(), filepath.Join(t.TempDir(), "snyk"), "", badGroup)
			require.Error(t, err)
		})
	}

	t.Run("unwritable_parent_dir", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root ignores directory permission bits")
		}
		parent := t.TempDir()
		require.NoError(t, os.Chmod(parent, 0o500))
		t.Cleanup(func() { assert.NoError(t, os.Chmod(parent, 0o700)) })

		_, err := machinecredential.OpenSystemConfig(t.Context(), filepath.Join(parent, "snyk"), "", "")
		require.Error(t, err)
	})
}
