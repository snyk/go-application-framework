package configuration_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/golang/mock/gomock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/mocks"
)

func fileBackedConfig(t *testing.T) (configuration.Configuration, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	config := configuration.NewWithOpts()
	config.SetStorage(configuration.NewJsonStorage(path, configuration.WithConfiguration(config)))
	return config, path
}

func readStoredValues(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	values := map[string]any{}
	require.NoError(t, json.Unmarshal(data, &values))
	return values
}

func Test_SetWithError_WritesTheFileAndMemory(t *testing.T) {
	config, path := fileBackedConfig(t)
	config.PersistInStorage("some-key")

	require.NoError(t, config.SetWithError(t.Context(), "some-key", "some-value"))

	assert.Equal(t, "some-value", config.GetString("some-key"))
	assert.Equal(t, "some-value", readStoredValues(t, path)["some-key"])
}

func Test_UnsetWithError_DeletesTheKeyAndItsAlternativesFromTheFileAndMemory(t *testing.T) {
	config, path := fileBackedConfig(t)
	config.AddAlternativeKeys("some-key", []string{"old-key"})
	for _, key := range []string{"some-key", "old-key", "other-key"} {
		config.PersistInStorage(key)
	}
	require.NoError(t, config.SetWithError(t.Context(), "some-key", "a"))
	require.NoError(t, config.SetWithError(t.Context(), "old-key", "b"))
	require.NoError(t, config.SetWithError(t.Context(), "other-key", "c"))

	require.NoError(t, config.UnsetWithError(t.Context(), "some-key"))

	assert.Empty(t, config.GetString("some-key"))
	assert.Empty(t, config.GetString("old-key"))
	assert.Equal(t, map[string]any{"other-key": "c"}, readStoredValues(t, path))
}

func Test_SetWithError_WithoutStorageReturnsErrNoStorageAndKeepsMemory(t *testing.T) {
	config := configuration.NewWithOpts()
	config.SetStorage(nil)
	config.PersistInStorage("some-key")
	config.Set("some-key", "before")

	assert.ErrorIs(t, config.SetWithError(t.Context(), "some-key", "after"), configuration.ErrNoStorage)

	assert.Equal(t, "before", config.GetString("some-key"))
}

func Test_UnsetWithError_WithoutStorageDeletesTheKeyAndItsAlternativesFromMemory(t *testing.T) {
	config := configuration.NewWithOpts()
	config.SetStorage(nil)
	config.AddAlternativeKeys("some-key", []string{"old-key"})
	config.PersistInStorage("some-key")
	config.Set("some-key", "a")
	config.Set("old-key", "b")

	require.NoError(t, config.UnsetWithError(t.Context(), "some-key"))

	assert.Empty(t, config.GetString("some-key"))
	assert.Empty(t, config.GetString("old-key"))
}

func Test_WithErrorMethods_WhileAnotherStorageHoldsTheLockReturnAnErrorAndKeepMemory(t *testing.T) {
	config, path := fileBackedConfig(t)
	config.PersistInStorage("some-key")
	require.NoError(t, config.SetWithError(t.Context(), "some-key", "before"))
	holder := configuration.NewJsonStorage(path)
	require.NoError(t, holder.Lock(t.Context(), time.Millisecond))
	t.Cleanup(func() { assert.NoError(t, holder.Unlock()) })

	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	assert.ErrorIs(t, config.SetWithError(ctx, "some-key", "after"), context.DeadlineExceeded)
	assert.ErrorIs(t, config.UnsetWithError(ctx, "some-key"), context.DeadlineExceeded)

	assert.Equal(t, "before", config.GetString("some-key"))
	assert.Equal(t, "before", readStoredValues(t, path)["some-key"])
}

func Test_WithErrorMethods_ReturnAFailedWriteAndKeepMemory(t *testing.T) {
	storage := mocks.NewMockStorage(gomock.NewController(t))
	config := configuration.NewWithOpts()
	config.SetStorage(storage)
	config.Set("some-key", "before")
	config.PersistInStorage("some-key")
	writeErr := errors.New("disk full")
	storage.EXPECT().Lock(gomock.Any(), gomock.Any()).Return(nil).Times(2)
	storage.EXPECT().Set("some-key", gomock.Any()).Return(writeErr).Times(2)
	storage.EXPECT().Unlock().Return(nil).Times(2)

	assert.ErrorIs(t, config.SetWithError(t.Context(), "some-key", "after"), writeErr)
	assert.ErrorIs(t, config.UnsetWithError(t.Context(), "some-key"), writeErr)

	assert.Equal(t, "before", config.GetString("some-key"))
}

func Test_UnsetWithError_WhenTheStorageReturnsErrNoStorageDeletesTheKeyFromMemory(t *testing.T) {
	storage := mocks.NewMockStorage(gomock.NewController(t))
	config := configuration.NewWithOpts()
	config.SetStorage(storage)
	config.Set("some-key", "before")
	storage.EXPECT().Lock(gomock.Any(), gomock.Any()).Return(nil)
	storage.EXPECT().Set("some-key", gomock.Any()).Return(configuration.ErrNoStorage)
	storage.EXPECT().Unlock().Return(nil)

	require.NoError(t, config.UnsetWithError(t.Context(), "some-key"))

	assert.Empty(t, config.GetString("some-key"))
}

func Test_SetWithError_KeyNotPersistedSetsMemoryAndLeavesTheFileUnchanged(t *testing.T) {
	config, path := fileBackedConfig(t)
	config.PersistInStorage("stored-key")
	require.NoError(t, config.SetWithError(t.Context(), "stored-key", "stored"))

	require.NoError(t, config.SetWithError(t.Context(), "some-key", "some-value"))

	assert.Equal(t, "some-value", config.GetString("some-key"))
	assert.Equal(t, map[string]any{"stored-key": "stored"}, readStoredValues(t, path))
}

func Test_UnsetWithError_LeavesTheKeyUnpersisted(t *testing.T) {
	config, path := fileBackedConfig(t)

	require.NoError(t, config.UnsetWithError(t.Context(), "some-key"))
	config.Set("some-key", "some-value")

	assert.Equal(t, "some-value", config.GetString("some-key"))
	assert.NotContains(t, readStoredValues(t, path), "some-key")
}

func Test_UnsetWithError_FailedWriteLeavesTheKeyUnpersisted(t *testing.T) {
	storage := mocks.NewMockStorage(gomock.NewController(t))
	config := configuration.NewWithOpts()
	config.SetStorage(storage)
	writeErr := errors.New("disk full")
	storage.EXPECT().Lock(gomock.Any(), gomock.Any()).Return(nil)
	storage.EXPECT().Set("some-key", gomock.Any()).Return(writeErr)
	storage.EXPECT().Unlock().Return(nil)

	assert.ErrorIs(t, config.UnsetWithError(t.Context(), "some-key"), writeErr)

	// the mock expects no further storage.Set, so a persisted key fails here
	config.Set("some-key", "after")
}
