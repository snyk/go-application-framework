package machinecredential_test

import (
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/machinecredential"
)

func TestPrepareSystemStorage_RejectsWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows-only fail-closed check")
	}
	baseDir := filepath.Join(t.TempDir(), "snyk-system")
	_, err := machinecredential.PrepareSystemStorage(t.Context(), baseDir, "", "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not supported")
	assert.NoDirExists(t, baseDir)
}
