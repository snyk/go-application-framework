package configuration

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_StorageLocation_IsTheFileOfTheStorage(t *testing.T) {
	t.Run("default_file", func(t *testing.T) {
		isolateHome(t)
		dir, err := DefaultStorageDir()
		require.NoError(t, err)

		location := StorageLocation(NewWithOpts(WithFiles(configFileName)))

		assert.Equal(t, filepath.Join(dir, configFile), location)
	})

	t.Run("pinned_file", func(t *testing.T) {
		isolateHome(t)
		file := filepath.Join(t.TempDir(), "profile.json")

		location := StorageLocation(NewWithOpts(WithPinnedFile(file)))

		assert.Equal(t, file, location)
	})
}

func Test_StorageLocation_EmptyWithoutFileStorage(t *testing.T) {
	isolateHome(t)
	captureLog(t)
	corrupt := filepath.Join(t.TempDir(), "profile.json")
	require.NoError(t, os.WriteFile(corrupt, []byte("{corrupt"), 0o644))
	replaced := NewWithOpts(WithFiles(configFileName))
	replaced.SetStorage(&EmptyStorage{})
	typedNil := NewWithOpts(WithFiles(configFileName))
	typedNil.SetStorage((*JsonStorage)(nil))

	tests := map[string]Configuration{
		"nil":              nil,
		"in_memory":        NewInMemory(),
		"rejected_pin":     NewWithOpts(WithPinnedFile("profile.json")),
		"unusable_pin":     NewWithOpts(WithPinnedFile(corrupt)),
		"replaced_storage": replaced,
		"nil_json_storage": typedNil,
	}
	for name, config := range tests {
		t.Run(name, func(t *testing.T) {
			assert.Empty(t, StorageLocation(config))
		})
	}
}
