package machinecredential

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSystemFile_Get(t *testing.T) {
	for name, tc := range map[string]struct {
		content *string
		want    any
		wantErr error
	}{
		"missing file":     {},
		"blank file":       {content: ptr(" \n\t\n")},
		"missing key":      {content: ptr(`{"snyk_token":"a-setting"}`)},
		"string value":     {content: ptr(`{"key":"value"}`), want: "value"},
		"invalid JSON":     {content: ptr(`{"half":`), wantErr: errSystemFileNotJSON},
		"a null document":  {content: ptr("null"), wantErr: errSystemFileNotJSON},
		"a JSON array":     {content: ptr("[]"), wantErr: errSystemFileNotJSON},
		"a non-string key": {content: ptr(`{"key":{"a":1}}`), want: map[string]any{"a": float64(1)}},
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "snyk.json")
			if tc.content != nil {
				require.NoError(t, os.WriteFile(path, []byte(*tc.content), 0o640))
			}

			value, err := (&systemFile{path: path}).Get("key")

			if tc.wantErr != nil {
				require.ErrorIs(t, err, tc.wantErr)
				assert.NotContains(t, err.Error(), "half")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, value)
		})
	}
}

func TestSystemFile_GetLeavesTheFileAlone(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "snyk.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"key":"value"}`), 0o640))
	before, err := os.Stat(path)
	require.NoError(t, err)

	_, err = (&systemFile{path: path}).Get("key")

	require.NoError(t, err)
	after, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, before.Mode(), after.Mode())
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	assert.Len(t, entries, 1, "no lock file is created")
}

func ptr(s string) *string { return &s }
