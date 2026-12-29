//go:build unix

package configuration

import (
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_JsonStorage_FileMode_Set(t *testing.T) {
	t.Run("new file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "config.json")

		require.NoError(t, NewJsonStorage(path, WithFileMode(0o640)).Set("key", "value"))

		assert.Equal(t, fs.FileMode(0o640), modeOf(t, path))
	})

	t.Run("written in place", func(t *testing.T) {
		refuseRename(t)
		path := filepath.Join(t.TempDir(), "config.json")
		require.NoError(t, os.WriteFile(path, []byte("{}"), 0o600))

		require.NoError(t, NewJsonStorage(path, WithFileMode(0o644)).Set("key", "value"))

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

			require.NoError(t, NewJsonStorage(path, WithFileMode(0o644)).Refresh(NewWithOpts(), "key"))

			assert.Equal(t, tt.expected, modeOf(t, path))
		})
	}
}

func Test_JsonStorage_InvalidFileMode_WhenRefresh_ThenTheFileModeIsUnchanged(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	require.NoError(t, os.WriteFile(path, []byte("{}"), 0o600))
	require.NoError(t, os.Chmod(path, 0o666))

	err := NewJsonStorage(path, WithFileMode(0o660)).Refresh(NewWithOpts(), "key")

	require.Error(t, err)
	assert.Equal(t, fs.FileMode(0o666), modeOf(t, path))
}

func Test_JsonStorage_Group(t *testing.T) {
	t.Run("new file", func(t *testing.T) {
		calls := recordChown(t)
		path := filepath.Join(t.TempDir(), "config.json")

		require.NoError(t, NewJsonStorage(path, WithFileGroup(42)).Set("key", "value"))

		require.Len(t, *calls, 1)
		assert.Equal(t, -1, (*calls)[0].uid)
		assert.Equal(t, 42, (*calls)[0].gid)
	})

	t.Run("written in place", func(t *testing.T) {
		refuseRename(t)
		calls := recordChown(t)
		path := filepath.Join(t.TempDir(), "config.json")
		require.NoError(t, os.WriteFile(path, []byte("{}"), 0o600))

		require.NoError(t, NewJsonStorage(path, WithFileGroup(42)).Set("key", "value"))

		assert.Contains(t, *calls, chownCall{path: path, uid: -1, gid: 42})
	})

	t.Run("default does not change group", func(t *testing.T) {
		calls := recordChown(t)
		path := filepath.Join(t.TempDir(), "config.json")

		require.NoError(t, NewJsonStorage(path).Set("key", "value"))

		assert.Empty(t, *calls)
	})

	t.Run("real chown changes file group", func(t *testing.T) {
		gid, ok := otherGroup(t)
		if !ok {
			t.Skip("the user belongs to no other group")
		}
		path := filepath.Join(t.TempDir(), "config.json")

		require.NoError(t, NewJsonStorage(path, WithFileGroup(gid)).Set("key", "value"))

		assert.Equal(t, gid, groupOf(t, path))
	})
}

func Test_JsonStorage_Group_NotAllowed(t *testing.T) {
	const contents = `{"existing":"value"}`

	t.Run("replaced", func(t *testing.T) {
		refuseChown(t)
		path := filepath.Join(t.TempDir(), "config.json")
		require.NoError(t, os.WriteFile(path, []byte(contents), 0o600))

		err := NewJsonStorage(path, WithFileGroup(42)).Set("key", "value")

		require.ErrorIs(t, err, fs.ErrPermission)
		assert.Equal(t, contents, readFileString(t, path))
	})

	t.Run("written in place", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root bypasses directory mode 0555 and does not fall back to in-place writes")
		}
		refuseChown(t)
		dir := t.TempDir()
		path := filepath.Join(dir, "config.json")
		require.NoError(t, os.WriteFile(path, []byte(contents), 0o600))
		require.NoError(t, os.Chmod(dir, 0o555))
		t.Cleanup(func() { assert.NoError(t, os.Chmod(dir, 0o755)) })

		err := NewJsonStorage(path, WithFileGroup(42)).Set("key", "value")

		var pathErr *os.PathError
		require.ErrorAs(t, err, &pathErr)
		assert.Equal(t, path, pathErr.Path)
		require.ErrorIs(t, err, fs.ErrPermission)
		assert.Equal(t, contents, readFileString(t, path))
	})
}

type chownCall struct {
	path string
	uid  int
	gid  int
}

func recordChown(t *testing.T) *[]chownCall {
	t.Helper()
	var calls []chownCall
	chownFile = func(path string, uid, gid int) error {
		calls = append(calls, chownCall{path: path, uid: uid, gid: gid})
		return nil
	}
	t.Cleanup(func() { chownFile = os.Chown })
	return &calls
}

func refuseChown(t *testing.T) {
	t.Helper()
	chownFile = func(path string, _, _ int) error {
		return &os.PathError{Op: "chown", Path: path, Err: fs.ErrPermission}
	}
	t.Cleanup(func() { chownFile = os.Chown })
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

// otherGroup returns a group of the user other than its primary group.
func otherGroup(t *testing.T) (int, bool) {
	t.Helper()
	groups, err := os.Getgroups()
	require.NoError(t, err)
	for _, gid := range groups {
		if gid != os.Getgid() {
			return gid, true
		}
	}
	return 0, false
}
