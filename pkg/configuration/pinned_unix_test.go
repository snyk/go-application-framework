//go:build unix

package configuration

import (
	"io/fs"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_WithPinnedFile_NamedPipeIsRejectedInsteadOfBlocking(t *testing.T) {
	isolateHome(t)
	pipe := filepath.Join(t.TempDir(), "pipe")
	require.NoError(t, syscall.Mkfifo(pipe, 0o600))
	logs := captureLog(t)

	done := make(chan Configuration, 1)
	go func() { done <- NewWithOpts(WithPinnedFile(pipe)) }()
	select {
	case c := <-done:
		assert.Nil(t, c.GetStorage())
		assert.Contains(t, logs.String(), "not a regular file")
	case <-time.After(5 * time.Second):
		t.Fatal("NewWithOpts blocked on a named pipe")
	}
}

func Test_WithPinnedFile_DefaultModeAndGroup(t *testing.T) {
	calls := recordChown(t)
	file := filepath.Join(t.TempDir(), "config.json")
	c := NewWithOpts(WithPinnedFile(file))
	c.PersistInStorage("a")

	c.Set("a", "x")

	assert.Equal(t, fs.FileMode(0o600), modeOf(t, file))
	assert.Empty(t, *calls)
}

func Test_WithPinnedFile_ModeAndGroup(t *testing.T) {
	calls := recordChown(t)
	file := filepath.Join(t.TempDir(), "config.json")
	c := NewWithOpts(WithPinnedFile(file), WithPinnedFileMode(0o640), WithPinnedFileGroup(42))
	c.PersistInStorage("a")

	c.Set("a", "x")

	assert.Equal(t, fs.FileMode(0o640), modeOf(t, file))
	require.Len(t, *calls, 1)
	assert.Equal(t, 42, (*calls)[0].gid)
}

func Test_WithPinnedFile_ExplicitZeroGroup(t *testing.T) {
	calls := recordChown(t)
	file := filepath.Join(t.TempDir(), "config.json")
	c := NewWithOpts(WithPinnedFileMode(0o640), WithPinnedFileGroup(0), WithPinnedFile(file))
	c.PersistInStorage("a")

	c.Set("a", "x")

	assert.Equal(t, fs.FileMode(0o640), modeOf(t, file))
	require.Len(t, *calls, 1)
	assert.Equal(t, 0, (*calls)[0].gid)
}

func Test_WithPinnedFileModeAndGroup_NoEffectWithoutPinnedFile(t *testing.T) {
	isolateHome(t)
	calls := recordChown(t)
	c := NewWithOpts(WithFiles(configFileName), WithPinnedFileMode(0o644), WithPinnedFileGroup(42))
	c.PersistInStorage("a")

	c.Set("a", "x")

	assert.Equal(t, fs.FileMode(0o600), modeOf(t, StorageLocation(c)))
	assert.Empty(t, *calls)
}
