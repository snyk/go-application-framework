package configuration

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_CheckStorage(t *testing.T) {
	const (
		noHomeDirectory    = "the home directory could not be determined"
		pinnedFileUnusable = "the configured configuration file cannot be used"
		noStorage          = "the configuration has no storage"
		fileUnusable       = "the configuration file cannot be read and written"
	)
	withoutHomeDirectory := func(t *testing.T) Configuration {
		t.Helper()
		t.Setenv("HOME", "")
		t.Setenv("USERPROFILE", "")
		t.Chdir(t.TempDir())
		c := NewWithOpts(WithFiles("snyk"))
		require.Nil(t, c.GetStorage(), "precondition: no storage without a home directory")
		return c
	}
	// withFile gives a configuration stored in a file with content; nil content leaves the file missing.
	withFile := func(content []byte) func(t *testing.T) Configuration {
		return func(t *testing.T) Configuration {
			t.Helper()
			file := filepath.Join(t.TempDir(), "snyk.json")
			if content != nil {
				require.NoError(t, os.WriteFile(file, content, 0o600))
			}
			c := NewWithOpts()
			c.SetStorage(NewJsonStorage(file))
			return c
		}
	}
	tests := []struct {
		name   string
		config func(t *testing.T) Configuration
		reason string // empty when the configuration can persist values
	}{
		{name: "file without a home directory is refused", config: withoutHomeDirectory, reason: noHomeDirectory},
		{
			name: "empty storage has no storage on purpose",
			config: func(t *testing.T) Configuration {
				t.Helper()
				c := withoutHomeDirectory(t)
				c.SetStorage(&EmptyStorage{})
				return c
			},
			reason: noStorage,
		},
		{name: "in-memory configuration has no storage on purpose", config: func(*testing.T) Configuration { return NewWithOpts() }, reason: noStorage},
		{
			name: "rejected pinned file is refused",
			config: func(t *testing.T) Configuration {
				t.Helper()
				captureLog(t)
				return NewWithOpts(WithPinnedFile("snyk.json"))
			},
			reason: pinnedFileUnusable,
		},
		{
			name: "missing pinned file is accepted",
			config: func(t *testing.T) Configuration {
				t.Helper()
				return NewWithOpts(WithPinnedFile(filepath.Join(t.TempDir(), "snyk.json")))
			},
		},
		{name: "missing file is accepted", config: withFile(nil)},
		{name: "empty file is accepted", config: withFile([]byte{})},
		{name: "corrupt file is refused", config: withFile([]byte("{")), reason: fileUnusable},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			config := tc.config(t)
			// workflows get a clone of the engine configuration
			for _, c := range []Configuration{config, config.Clone()} {
				err := CheckStorage(t.Context(), c)
				if tc.reason != "" {
					require.Error(t, err)
					assert.Contains(t, err.Error(), tc.reason)
					assert.Equal(t, tc.reason == noStorage, errors.Is(err, ErrNoStorage), "only a configuration without storage on purpose matches ErrNoStorage")
				} else {
					assert.NoError(t, err)
				}
			}
		})
	}
}

func Test_CheckStorage_KeepsStoredValues(t *testing.T) {
	file := filepath.Join(t.TempDir(), "snyk.json")
	require.NoError(t, os.WriteFile(file, []byte(`{"api":"token","org":"my-org"}`), 0o600))
	c := NewWithOpts()
	c.SetStorage(NewJsonStorage(file))

	require.NoError(t, CheckStorage(t.Context(), c))

	content, err := os.ReadFile(file)
	require.NoError(t, err)
	assert.JSONEq(t, `{"api":"token","org":"my-org"}`, string(content))
}
