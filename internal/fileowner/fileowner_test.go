//go:build unix

package fileowner

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOwner_ReadsTheUIDOfAFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(path, nil, 0o600))
	info, err := os.Lstat(path)
	require.NoError(t, err)

	uid, ok := Owner(info)

	assert.True(t, ok)
	assert.Equal(t, uint32(os.Geteuid()), uid)
}
