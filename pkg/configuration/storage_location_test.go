package configuration

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func fileURLString(path string) string {
	return "file:///" + strings.TrimPrefix(filepath.ToSlash(path), "/")
}

func Test_StorageLocation_IsTheFileOfTheStorage(t *testing.T) {
	t.Run("default_file", func(t *testing.T) {
		isolateHome(t)
		dir, err := DefaultStorageDir()
		require.NoError(t, err)

		location := StorageLocation(NewWithOpts(WithFiles(configFileName)))

		require.NotNil(t, location)
		assert.Equal(t, fileURLString(filepath.Join(dir, configFile)), location.String())
	})

	t.Run("pinned_file", func(t *testing.T) {
		isolateHome(t)
		file := filepath.Join(t.TempDir(), "profile.json")

		location := StorageLocation(NewWithOpts(WithPinnedFile(file)))

		require.NotNil(t, location)
		assert.Equal(t, fileURLString(file), location.String())
	})
}

func Test_StorageLocation_NilWithoutFileStorage(t *testing.T) {
	isolateHome(t)
	captureLog(t)
	corrupt := filepath.Join(t.TempDir(), "profile.json")
	require.NoError(t, os.WriteFile(corrupt, []byte("{corrupt"), 0o644))
	replaced := NewWithOpts(WithFiles(configFileName))
	replaced.SetStorage(&EmptyStorage{})

	tests := map[string]Configuration{
		"nil":              nil,
		"in_memory":        NewInMemory(),
		"rejected_pin":     NewWithOpts(WithPinnedFile("profile.json")),
		"unusable_pin":     NewWithOpts(WithPinnedFile(corrupt)),
		"replaced_storage": replaced,
	}
	for name, config := range tests {
		t.Run(name, func(t *testing.T) {
			assert.Nil(t, StorageLocation(config))
		})
	}
}
