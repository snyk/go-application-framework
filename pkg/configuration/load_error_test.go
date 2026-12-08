package configuration

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_LoadError_IsWhyTheFileWasNotUsed(t *testing.T) {
	corrupt := func(t *testing.T) Configuration {
		t.Helper()
		file := filepath.Join(t.TempDir(), "snyk.json")
		require.NoError(t, os.WriteFile(file, []byte("{"), 0o600))
		return NewWithOpts(WithPinnedFile(file))
	}

	t.Run("pinned file that is not valid JSON", func(t *testing.T) {
		isolateHome(t)
		captureLog(t)

		err := LoadError(corrupt(t))

		assert.ErrorIs(t, err, ErrPinnedFileUnusable)
		assert.ErrorContains(t, err, "is not valid JSON")
	})

	t.Run("pinned relative path", func(t *testing.T) {
		isolateHome(t)
		captureLog(t)

		err := LoadError(NewWithOpts(WithPinnedFile("snyk.json")))

		assert.ErrorIs(t, err, ErrPinnedFileUnusable)
		assert.ErrorContains(t, err, `configuration file "snyk.json" is not an absolute path`)
	})

	t.Run("default file with a relative home directory", func(t *testing.T) {
		t.Setenv("HOME", "relhome")
		t.Setenv("USERPROFILE", "relhome")
		t.Chdir(t.TempDir())
		captureLog(t)

		assert.ErrorIs(t, LoadError(NewWithOpts(WithFiles("snyk"))), ErrNoHomeDirectory)
	})

	t.Run("clone", func(t *testing.T) {
		isolateHome(t)
		captureLog(t)

		err := LoadError(corrupt(t).Clone())

		assert.ErrorIs(t, err, ErrPinnedFileUnusable)
		assert.ErrorContains(t, err, "is not valid JSON")
	})
}

func Test_LoadError_NilWithoutAFileProblem(t *testing.T) {
	isolateHome(t)
	tests := map[string]Configuration{
		"nil":                 nil,
		"in_memory":           NewInMemory(),
		"missing_pinned_file": NewWithOpts(WithPinnedFile(filepath.Join(t.TempDir(), "snyk.json"))),
	}
	for name, config := range tests {
		t.Run(name, func(t *testing.T) {
			assert.NoError(t, LoadError(config))
		})
	}
}

// Reading a pinned file neither locks nor writes it, so a read-only directory is no load error.
func Test_LoadError_NilForAPinnedFileInAReadOnlyDirectory(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("needs a directory the test user cannot write")
	}
	isolateHome(t)
	dir := t.TempDir()
	file := filepath.Join(dir, "snyk.json")
	require.NoError(t, os.WriteFile(file, []byte(`{"org":"my-org"}`), 0o600))
	require.NoError(t, os.Chmod(dir, 0o500))
	t.Cleanup(func() { assert.NoError(t, os.Chmod(dir, 0o700)) })

	config := NewWithOpts(WithPinnedFile(file))

	assert.NoError(t, LoadError(config))
	assert.Equal(t, "my-org", config.GetString("org"))
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, entries, 1, "no lock file or temporary file is created")
}
