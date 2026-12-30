package systemscope_test

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/systemscope"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

const (
	routedKey      = "value"
	systemWriteKey = "system-write"
)

func isSystemWrite(config configuration.Configuration) bool {
	return config.GetBool(systemWriteKey)
}

func fileBackedConfig(t *testing.T) func() configuration.Configuration {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	return func() configuration.Configuration {
		return configuration.NewWithOpts(configuration.WithFiles("snyk"))
	}
}

// useSystemEnrollDir makes system scope reads and writes use baseDir.
func useSystemEnrollDir(t *testing.T, baseDir func() (string, error), trust ...systemscope.TrustOption) {
	t.Helper()
	prevDir, prevTrust := systemscope.EnrollBaseDir, systemscope.EnrollTrust
	systemscope.EnrollBaseDir, systemscope.EnrollTrust = baseDir, trust
	t.Cleanup(func() {
		systemscope.EnrollBaseDir, systemscope.EnrollTrust = prevDir, prevTrust
	})
}

// routed installs a router on config, as the application does, and persists the routed key.
func routed(config configuration.Configuration) configuration.Configuration {
	config.SetStorage(systemscope.NewRouter(config.GetStorage(), routedKey, isSystemWrite))
	config.PersistInStorage(routedKey)
	return config
}

// systemWriter is a routed configuration without a user file that writes the routed key in system scope.
func systemWriter(t *testing.T) configuration.Configuration {
	t.Helper()
	config := routed(configuration.NewWithOpts())
	config.Set(systemWriteKey, true)
	return config
}

func TestRouter_GivenNoSystemWrite_WhenSetAndUnsetWithError_ThenTheUserFileIsWritten(t *testing.T) {
	open := fileBackedConfig(t)
	baseDir := filepath.Join(t.TempDir(), "snyk-system")
	useSystemEnrollDir(t, func() (string, error) { return baseDir, nil })
	config := routed(open())

	require.NoError(t, config.SetWithError(t.Context(), routedKey, "user-value"))

	assert.Equal(t, "user-value", open().GetString(routedKey))
	assert.NoDirExists(t, baseDir, "the system scope file is never written")

	require.NoError(t, config.UnsetWithError(t.Context(), routedKey))

	assert.Empty(t, open().GetString(routedKey))
	assert.NoDirExists(t, baseDir)
}

func TestRouter_GivenSystemScope_WhenSet_ThenNeitherFileIsWritten(t *testing.T) {
	open := fileBackedConfig(t)
	baseDir := filepath.Join(t.TempDir(), "snyk-system")
	useSystemEnrollDir(t, func() (string, error) { return baseDir, nil })
	config := routed(open())
	config.Set(systemWriteKey, true)

	config.Set(routedKey, "memory-value")

	assert.Equal(t, "memory-value", config.GetString(routedKey))
	assert.Empty(t, open().GetString(routedKey))
	assert.NoDirExists(t, baseDir)
}

func TestRouter_GivenNoHomeDirectory_WhenTheStorageIsChecked_ThenTheReasonIsReported(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", "")
	t.Chdir(t.TempDir())
	config := routed(configuration.NewWithOpts(configuration.WithFiles("snyk")))

	require.ErrorIs(t, configuration.CheckStorage(t.Context(), config, routedKey), configuration.ErrNoHomeDirectory)
	assert.ErrorIs(t, config.SetWithError(t.Context(), routedKey, "value"), configuration.ErrNoStorage)
}

func TestRouter_GivenNoHomeDirectory_WhenTheValueIsCleared_ThenOnlyMemoryIsCleared(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("USERPROFILE", "")
	t.Chdir(t.TempDir())
	config := routed(configuration.NewWithOpts(configuration.WithFiles("snyk")))
	config.Set(routedKey, "value")

	require.NoError(t, config.UnsetWithError(t.Context(), routedKey))

	assert.True(t, configuration.IsKeyDeleted(config.Get(routedKey)))
}

func TestRouter_GivenAnUnusableBaseDir_WhenSystemValue_ThenItIsErrUnusableBaseDir(t *testing.T) {
	for name, baseDir := range map[string]func() (string, error){
		"unknown":  func() (string, error) { return "", errors.New("no system directory") },
		"relative": func() (string, error) { return "relative/snyk", nil },
	} {
		t.Run(name, func(t *testing.T) {
			useSystemEnrollDir(t, baseDir)
			config := configuration.NewWithOpts()

			value, path, err := systemscope.NewRouter(config.GetStorage(), routedKey, isSystemWrite).SystemValue(config)

			require.ErrorIs(t, err, systemscope.ErrUnusableBaseDir)
			assert.Nil(t, value)
			assert.Empty(t, path)
		})
	}
}
