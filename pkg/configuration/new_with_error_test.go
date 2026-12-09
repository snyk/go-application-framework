package configuration

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_NewWithError(t *testing.T) {
	cases := []struct {
		name    string
		setup   func(t *testing.T) []Opts
		is      error  // the sentinel the error matches, nil for no error
		reason  string // substring of the error
		storage bool   // GetStorage() is not nil
	}{
		{
			name: "pinned file with invalid JSON",
			setup: func(t *testing.T) []Opts {
				t.Helper()
				file := filepath.Join(t.TempDir(), "snyk.json")
				require.NoError(t, os.WriteFile(file, []byte("{"), 0o600))
				return []Opts{WithPinnedFile(file)}
			},
			is:     ErrPinnedFileUnusable,
			reason: "is not valid JSON",
		},
		{
			name:   "pinned relative path",
			setup:  func(*testing.T) []Opts { return []Opts{WithPinnedFile("snyk.json")} },
			is:     ErrPinnedFileUnusable,
			reason: "is not an absolute path",
		},
		{
			name: "pinned file missing",
			setup: func(t *testing.T) []Opts {
				t.Helper()
				return []Opts{WithPinnedFile(filepath.Join(t.TempDir(), "snyk.json"))}
			},
			storage: true,
		},
		{
			name: "default file with a relative home directory",
			setup: func(t *testing.T) []Opts {
				t.Helper()
				t.Setenv("HOME", "relative-home")
				t.Setenv("USERPROFILE", "relative-home")
				return []Opts{WithFiles("snyk")}
			},
			is:     ErrNoHomeDirectory,
			reason: "is not an absolute path",
		},
		{
			name:  "no files",
			setup: func(*testing.T) []Opts { return nil },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			isolateHome(t)
			logs := captureLog(t)
			opts := tc.setup(t)

			config, err := NewWithError(opts...)

			require.NotNil(t, config)
			if tc.is == nil {
				assert.NoError(t, err)
			} else {
				assert.ErrorContains(t, err, tc.reason)
			}
			for _, sentinel := range []error{ErrPinnedFileUnusable, ErrNoHomeDirectory} {
				assert.Equal(t, errors.Is(tc.is, sentinel), errors.Is(err, sentinel), "errors.Is(err, %q)", sentinel)
			}
			assert.Equal(t, tc.storage, config.GetStorage() != nil, "GetStorage() != nil")
			assert.Empty(t, logs.String(), "NewWithError logs nothing")

			NewWithOpts(opts...)
			if err != nil {
				assert.Contains(t, logs.String(), err.Error(), "NewWithOpts logs the error of NewWithError")
			}
		})
	}
}
