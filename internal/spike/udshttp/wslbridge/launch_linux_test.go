//go:build linux

package wslbridge

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestResolveHelper_FromEnv(t *testing.T) {
	t.Setenv(EnvHelperPath, `C:\ProgramData\Snyk\spike-uds-bridge.exe`)
	got, err := ResolveHelper()
	require.NoError(t, err)
	assert.Equal(t, `C:\ProgramData\Snyk\spike-uds-bridge.exe`, got)
}

func TestResolveHelper_Missing(t *testing.T) {
	t.Setenv(EnvHelperPath, "")
	_, err := ResolveHelper("/tmp/definitely-missing-spike-uds-bridge.exe")
	require.Error(t, err)
	assert.Contains(t, err.Error(), EnvHelperPath)
}

func TestResolveHelper_FromMountPath(t *testing.T) {
	t.Setenv(EnvHelperPath, "")
	dir := t.TempDir()
	exe := filepath.Join(dir, "spike-uds-bridge.exe")
	require.NoError(t, os.WriteFile(exe, []byte("MZ"), 0o755))

	got, err := ResolveHelper(exe)
	require.NoError(t, err)
	// Non-/mnt path is returned as-is by toWindowsPath when not a drive path.
	assert.Equal(t, exe, got)
}

func TestWindowsPathRoundTrip(t *testing.T) {
	mnt, ok := windowsToMount(`C:\ProgramData\Snyk\spike-uds-bridge.exe`)
	require.True(t, ok)
	assert.Equal(t, "/mnt/c/ProgramData/Snyk/spike-uds-bridge.exe", mnt)
	assert.Equal(t, `C:\ProgramData\Snyk\spike-uds-bridge.exe`, toWindowsPath(mnt))
}

func TestInteropEnabled_ReportsPresence(t *testing.T) {
	// On a normal Linux CI host this is false; inside WSL2 it may be true.
	t.Logf("InteropEnabled=%v", InteropEnabled())
}

func TestLaunch_HelperMissing(t *testing.T) {
	t.Setenv(EnvHelperPath, "")
	_, _, err := Launch(context.Background(), LaunchOptions{
		HelperPath: "/tmp/missing-spike-uds-bridge.exe",
		Timeout:    time.Second,
	})
	require.Error(t, err)
}
