package machinecredential_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

func testWriteOpts(trustRoot string) []machinecredential.SystemReaderOption {
	if runtime.GOOS == "windows" {
		return nil
	}
	return []machinecredential.SystemReaderOption{
		machinecredential.WithTrustedOwner(uint32(os.Geteuid())), //nolint:gosec // uid fits in uint32
		machinecredential.WithTrustRoot(trustRoot),
	}
}

func TestOpenSystemConfig_RejectsWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows-only fail-closed check")
	}
	baseDir := filepath.Join(t.TempDir(), "snyk-system")
	_, err := machinecredential.OpenSystemConfig(t.Context(), baseDir, "", "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not supported")
	assert.NoDirExists(t, baseDir)
}

func TestOpenSystemConfig_OpensWithoutCreatingCredentialFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows system-scope enrollment fails closed until Windows ACL support lands")
	}
	root := t.TempDir()
	baseDir := filepath.Join(root, "snyk-system")

	cfg, err := machinecredential.OpenSystemConfig(t.Context(), baseDir, "", "", testWriteOpts(root)...)
	require.NoError(t, err)
	assert.NoFileExists(t, filepath.Join(baseDir, "snyk.json"))

	cred := newCredential(t)
	cred.Origin = "https://api.snyk.io"
	require.NoError(t, machinecredential.SaveSystem(t.Context(), cfg, cred))

	rawBytes, err := os.ReadFile(filepath.Join(baseDir, "snyk.json"))
	require.NoError(t, err)
	var rawMap map[string]any
	require.NoError(t, json.Unmarshal(rawBytes, &rawMap))
	assert.Len(t, rawMap, 1)
	assert.Contains(t, rawMap, machinecredential.CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE)

	reopened, err := configuration.NewWithError(configuration.WithPinnedFile(filepath.Join(baseDir, "snyk.json")))
	require.NoError(t, err)
	loaded, err := machinecredential.LoadSystemIdentity(reopened)
	require.NoError(t, err)
	assert.Equal(t, cred.ClientID, loaded.ClientID)
	assert.Equal(t, cred.Origin, loaded.Origin)

	_, userErr := machinecredential.Load(reopened)
	assert.ErrorIs(t, userErr, machinecredential.ErrNotEnrolled)
}

func TestSaveSystem_RejectsEmptyOrigin(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows system-scope enrollment fails closed until Windows ACL support lands")
	}
	root := t.TempDir()
	baseDir := filepath.Join(root, "snyk-system")
	cfg, err := machinecredential.OpenSystemConfig(t.Context(), baseDir, "", "", testWriteOpts(root)...)
	require.NoError(t, err)

	cred := newCredential(t)
	cred.Origin = ""
	err = machinecredential.SaveSystem(t.Context(), cfg, cred)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "origin")
	assert.NoFileExists(t, filepath.Join(baseDir, "snyk.json"))
}

func TestOpenSystemConfig_LockTimeoutDoesNotWrapDeadlineExceeded(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows system-scope enrollment fails closed until Windows ACL support lands")
	}
	root := t.TempDir()
	baseDir := filepath.Join(root, "snyk-system")
	require.NoError(t, os.MkdirAll(baseDir, 0o755))
	holder, err := configuration.NewWithError(configuration.WithPinnedFile(filepath.Join(baseDir, "snyk.json")))
	require.NoError(t, err)
	require.NoError(t, holder.GetStorage().Lock(t.Context(), time.Millisecond))
	t.Cleanup(func() { assert.NoError(t, holder.GetStorage().Unlock()) })

	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()

	_, err = machinecredential.OpenSystemConfig(ctx, baseDir, "", "", testWriteOpts(root)...)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "cannot be locked")
	assert.NotErrorIs(t, err, context.DeadlineExceeded)
}
