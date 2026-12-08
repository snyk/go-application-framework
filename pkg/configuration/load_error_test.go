package configuration

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_LoadError(t *testing.T) {
	isolateHome(t)
	captureLog(t)
	corruptFile := filepath.Join(t.TempDir(), "snyk.json")
	require.NoError(t, os.WriteFile(corruptFile, []byte("{"), 0o600))
	corrupt := NewWithOpts(WithPinnedFile(corruptFile))

	for name, config := range map[string]Configuration{"pinned_invalid_json": corrupt, "clone": corrupt.Clone()} {
		t.Run(name, func(t *testing.T) {
			err := LoadError(config)
			assert.ErrorIs(t, err, ErrPinnedFileUnusable)
			assert.ErrorContains(t, err, "is not valid JSON")
		})
	}

	for name, config := range map[string]Configuration{
		"nil":                 nil,
		"in_memory":           NewInMemory(),
		"missing_pinned_file": NewWithOpts(WithPinnedFile(filepath.Join(t.TempDir(), "missing.json"))),
	} {
		t.Run(name, func(t *testing.T) {
			assert.NoError(t, LoadError(config))
		})
	}
}
