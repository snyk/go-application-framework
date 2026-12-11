//go:build unix

package configuration

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_JsonStorage_FileMode_Set(t *testing.T) {
	t.Run("new file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "config.json")

		require.NoError(t, NewJsonStorage(path, withFileMode(0o640)).Set("key", "value"))

		assert.Equal(t, fs.FileMode(0o640), modeOf(t, path))
	})

	t.Run("written in place", func(t *testing.T) {
		refuseRename(t)
		path := filepath.Join(t.TempDir(), "config.json")
		require.NoError(t, os.WriteFile(path, []byte("{}"), 0o600))

		require.NoError(t, NewJsonStorage(path, withFileMode(0o644)).Set("key", "value"))

		assert.Equal(t, fs.FileMode(0o644), modeOf(t, path))
	})
}

func Test_JsonStorage_FileMode_Refresh(t *testing.T) {
	tests := []struct {
		name     string
		existing fs.FileMode
		expected fs.FileMode
	}{
		{name: "permissions outside the mode are removed", existing: 0o666, expected: 0o644},
		{name: "a narrower mode is kept", existing: 0o640, expected: 0o640},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			require.NoError(t, os.WriteFile(path, []byte("{}"), 0o600))
			require.NoError(t, os.Chmod(path, tt.existing))

			require.NoError(t, NewJsonStorage(path, withFileMode(0o644)).Refresh(NewWithOpts(), "key"))

			assert.Equal(t, tt.expected, modeOf(t, path))
		})
	}
}

func Test_JsonStorage_Group(t *testing.T) {
	gid := groupToSet(t)

	t.Run("new file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "config.json")

		require.NoError(t, NewJsonStorage(path, withGroup(gid)).Set("key", "value"))

		assert.Equal(t, gid, groupOf(t, path))
	})

	t.Run("written in place", func(t *testing.T) {
		refuseRename(t)
		path := filepath.Join(t.TempDir(), "config.json")
		require.NoError(t, os.WriteFile(path, []byte("{}"), 0o600))

		require.NoError(t, NewJsonStorage(path, withGroup(gid)).Set("key", "value"))

		assert.Equal(t, gid, groupOf(t, path))
	})
}

func Test_JsonStorage_Group_NotAllowed(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can set any group")
	}
	const contents = `{"existing":"value"}`

	t.Run("replaced", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "config.json")
		require.NoError(t, os.WriteFile(path, []byte(contents), 0o600))

		err := NewJsonStorage(path, withGroup(foreignGroup(t))).Set("key", "value")

		require.ErrorIs(t, err, fs.ErrPermission)
		assert.Equal(t, contents, readFileString(t, path))
	})

	t.Run("written in place", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "config.json")
		require.NoError(t, os.WriteFile(path, []byte(contents), 0o600))
		require.NoError(t, os.Chmod(dir, 0o555))
		t.Cleanup(func() { assert.NoError(t, os.Chmod(dir, 0o755)) })

		err := NewJsonStorage(path, withGroup(foreignGroup(t))).Set("key", "value")

		require.ErrorIs(t, err, fs.ErrPermission)
		assert.Equal(t, contents, readFileString(t, path))
	})
}

func refuseRename(t *testing.T) {
	t.Helper()
	renameConfigFile = func(string, string) error { return errRefusedRename }
	t.Cleanup(func() { renameConfigFile = os.Rename })
}

func modeOf(t *testing.T, path string) fs.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	require.NoError(t, err)
	return info.Mode().Perm()
}

func groupOf(t *testing.T, path string) int {
	t.Helper()
	info, err := os.Stat(path)
	require.NoError(t, err)
	stat, ok := info.Sys().(*syscall.Stat_t)
	require.True(t, ok)
	return int(stat.Gid)
}

// groupToSet returns a group of the user, preferring one other than its primary group so that the change is visible.
func groupToSet(t *testing.T) int {
	t.Helper()
	groups, err := os.Getgroups()
	require.NoError(t, err)
	for _, gid := range groups {
		if gid != os.Getgid() {
			return gid
		}
	}
	return os.Getgid()
}

// foreignGroup returns a group the user does not belong to.
func foreignGroup(t *testing.T) int {
	t.Helper()
	groups, err := os.Getgroups()
	require.NoError(t, err)
	gid := 0
	for gid == os.Getgid() || slices.Contains(groups, gid) {
		gid++
	}
	return gid
}
