//go:build !windows

package machinecredential_test

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/configuration/profile"
)

func TestCredentialWrite_GivenSystemScopeAndAGroup_WhenSetWithError_ThenTheDirectoriesAndAGroupReadableFileAreCreated(t *testing.T) {
	root := t.TempDir()
	baseDir := filepath.Join(root, "snyk-system")
	useSystemEnrollDir(t, func() (string, error) { return baseDir, nil }, testWriteOpts(root)...)
	groupName, gid := currentUserGroup(t)
	config := systemWriter(t)
	profile.SetMarker(config, "work")
	config.Set(machinecredential.CONFIG_KEY_GROUP, groupName)

	require.NoError(t, config.SetWithError(t.Context(), machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, encodedCredential(t, "system-client")))

	path := filepath.Join(baseDir, "snyk_profiles", "work.json")
	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0o640), info.Mode().Perm())
	stat, ok := info.Sys().(*syscall.Stat_t)
	require.True(t, ok)
	assert.Equal(t, uint32(gid), stat.Gid) //nolint:gosec // a gid fits in uint32
	assert.Equal(t, "system-client", readSystemIdentity(t, path).ClientID)
	identity, err := machinecredential.ReplacedIdentity(config)
	require.NoError(t, err)
	assert.Equal(t, "system-client", identity.ClientID)
}

func TestCredentialWrite_GivenSystemScope_WhenUnsetWithError_ThenTheValueLeavesTheSystemFile(t *testing.T) {
	root := t.TempDir()
	baseDir := filepath.Join(root, "snyk-system")
	useSystemEnrollDir(t, func() (string, error) { return baseDir, nil }, testWriteOpts(root)...)
	config := systemWriter(t)
	require.NoError(t, config.SetWithError(t.Context(), machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, encodedCredential(t, "system-client")))

	require.NoError(t, config.UnsetWithError(t.Context(), machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE))

	path := filepath.Join(baseDir, "snyk.json")
	assert.FileExists(t, path)
	assert.Empty(t, configuration.NewWithOpts(configuration.WithPinnedFile(path)).GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE))
	_, err := machinecredential.ReplacedIdentity(config)
	assert.ErrorIs(t, err, machinecredential.ErrNotEnrolled)
}

func TestReplacedIdentity_GivenSystemScope_WhenTheSystemFileCannotBeRead_ThenItReportsAnError(t *testing.T) {
	root := t.TempDir()
	baseDir := filepath.Join(root, "snyk-system")
	require.NoError(t, os.MkdirAll(baseDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(baseDir, "snyk.json"), []byte("{not json"), 0o644))
	useSystemEnrollDir(t, func() (string, error) { return baseDir, nil }, testWriteOpts(root)...)

	_, err := machinecredential.ReplacedIdentity(systemWriter(t))

	require.Error(t, err)
	assert.NotErrorIs(t, err, machinecredential.ErrNotEnrolled)
}
