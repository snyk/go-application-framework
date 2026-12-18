package configuration_test

import (
	"errors"
	"sync"
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/mocks"
)

const scopedKey = "scoped_key"

func Test_ScopedStorage_GivenARegisteredKey_WhenRead_ThenOnlyTheStorageIsTheSource(t *testing.T) {
	t.Setenv("SCOPED_KEY", "from-env")
	t.Setenv("OLD_SCOPED_KEY", "from-alt-env")
	config := configuration.NewWithOpts(configuration.WithAutomaticEnv())
	config.AddAlternativeKeys(scopedKey, []string{"old_scoped_key"})
	config.Set("other_key", "from-memory")
	storage := mocks.NewMockScopedStorage(gomock.NewController(t))
	storage.EXPECT().Get(config, scopedKey).Return("from-storage", nil)

	require.NoError(t, configuration.SetScopedStorage(config, storage, scopedKey))

	assert.Equal(t, "from-storage", config.GetString(scopedKey))
	assert.Equal(t, "from-memory", config.GetString("other_key"), "an unlisted key never reaches the storage")
}

func newScopedConfig(t *testing.T) (configuration.Configuration, *mocks.MockScopedStorage) {
	t.Helper()
	config := configuration.NewWithOpts()
	storage := mocks.NewMockScopedStorage(gomock.NewController(t))
	require.NoError(t, configuration.SetScopedStorage(config, storage, scopedKey))
	return config, storage
}

func Test_ScopedStorage_GivenARegisteredKey_WhenSetWithError_ThenItWritesThroughTheStorageUnderItsLock(t *testing.T) {
	config, storage := newScopedConfig(t)
	gomock.InOrder(
		storage.EXPECT().Lock(gomock.Any(), gomock.Any()).Return(nil),
		storage.EXPECT().Set(scopedKey, "value").Return(nil),
		storage.EXPECT().Unlock().Return(nil),
	)

	require.NoError(t, config.SetWithError(t.Context(), scopedKey, "value"))
}

func Test_ScopedStorage_GivenAStorageThatRefusesWrites_WhenWritten_ThenSetWithErrorReturnsTheErrorAndSetDropsIt(t *testing.T) {
	config, storage := newScopedConfig(t)
	refused := errors.New("read-only")
	storage.EXPECT().Lock(gomock.Any(), gomock.Any()).Return(refused).Times(2)
	storage.EXPECT().Set(scopedKey, gomock.Any()).Return(refused).Times(2)
	storage.EXPECT().Get(config, scopedKey).Return("stored", nil).Times(2)

	assert.ErrorIs(t, config.SetWithError(t.Context(), scopedKey, "value"), refused)
	assert.ErrorIs(t, config.UnsetWithError(t.Context(), scopedKey), refused)
	config.Set(scopedKey, "value")
	config.Unset(scopedKey)

	assert.Equal(t, "stored", config.GetString(scopedKey), "memory never holds a scoped key")
	assert.True(t, config.IsSet(scopedKey))
}

func Test_ScopedStorage_GivenARegisteredKey_WhenUnset_ThenTheStorageGetsTheDeletion(t *testing.T) {
	config, storage := newScopedConfig(t)
	config.AddAlternativeKeys(scopedKey, []string{"old_scoped_key"})
	storage.EXPECT().Lock(gomock.Any(), gomock.Any()).Return(nil)
	storage.EXPECT().Unlock().Return(nil)
	storage.EXPECT().Set(scopedKey, gomock.Any()).DoAndReturn(func(_ string, value any) error {
		assert.True(t, configuration.IsKeyDeleted(value))
		return nil
	}).Times(2)

	require.NoError(t, config.UnsetWithError(t.Context(), scopedKey))
	config.Unset(scopedKey)
}

func Test_ScopedStorage_GivenARegisteredKey_WhenIsSet_ThenItReportsWhetherTheStorageHasAValue(t *testing.T) {
	config, storage := newScopedConfig(t)
	gomock.InOrder(
		storage.EXPECT().Get(config, scopedKey).Return(nil, nil),
		storage.EXPECT().Get(config, scopedKey).Return("", nil),
		storage.EXPECT().Get(config, scopedKey).Return(nil, errors.New("unreadable")),
		storage.EXPECT().Get(config, scopedKey).Return("value", nil),
	)

	assert.False(t, config.IsSet(scopedKey))
	assert.False(t, config.IsSet(scopedKey))
	assert.False(t, config.IsSet(scopedKey))
	assert.True(t, config.IsSet(scopedKey))
}

func Test_ScopedStorage_GivenACache_WhenRead_ThenTheValueIsCachedUntilADependencyChanges(t *testing.T) {
	config := configuration.NewWithOpts(configuration.WithCachingEnabled(configuration.NoCacheExpiration))
	require.NoError(t, config.AddKeyDependency(scopedKey, "feature_enabled"))
	storage := mocks.NewMockScopedStorage(gomock.NewController(t))
	gomock.InOrder(
		storage.EXPECT().Get(config, scopedKey).Return("first", nil),
		storage.EXPECT().Get(config, scopedKey).Return("second", nil),
	)
	require.NoError(t, configuration.SetScopedStorage(config, storage, scopedKey))

	assert.Equal(t, "first", config.GetString(scopedKey))
	assert.Equal(t, "first", config.GetString(scopedKey))
	config.Set("feature_enabled", true)
	assert.Equal(t, "second", config.GetString(scopedKey))
}

func Test_ScopedStorage_GivenADefaultFunction_WhenRead_ThenItGetsTheStoredValue(t *testing.T) {
	config, storage := newScopedConfig(t)
	storage.EXPECT().Get(config, scopedKey).Return(nil, nil)
	config.AddDefaultValue(scopedKey, configuration.StandardDefaultValueFunction("default"))

	assert.Equal(t, "default", config.GetString(scopedKey))
}

func Test_ScopedStorage_GivenAClone_WhenRead_ThenTheCloneSharesTheStorage(t *testing.T) {
	config, storage := newScopedConfig(t)
	clone := config.Clone()
	storage.EXPECT().Get(clone, scopedKey).Return("shared", nil)

	assert.Equal(t, "shared", clone.GetString(scopedKey))
}

func Test_ScopedStorage_GivenAClone_WhenTheCloneRegistersAStorage_ThenTheOriginalIsUnchanged(t *testing.T) {
	config, _ := newScopedConfig(t)
	clone := config.Clone()

	require.NoError(t, configuration.SetScopedStorage(clone, mocks.NewMockScopedStorage(gomock.NewController(t)), "second_key"))
	config.Set("second_key", "from-memory")

	assert.Equal(t, "from-memory", config.GetString("second_key"))
}

func Test_ScopedStorage_GivenAConfigurationOfAnotherType_WhenRegistered_ThenItReturnsAnError(t *testing.T) {
	config := mocks.NewMockConfiguration(gomock.NewController(t))

	assert.Error(t, configuration.SetScopedStorage(config, mocks.NewMockScopedStorage(gomock.NewController(t)), scopedKey))
}

func Test_ScopedStorage_GivenADerivedConfiguration_WhenNoMappingIsGiven_ThenTheStorageIsCopied(t *testing.T) {
	base, storage := newScopedConfig(t)
	derived, err := configuration.Derive(base)
	require.NoError(t, err)
	storage.EXPECT().Get(derived, scopedKey).Return("inherited", nil)

	assert.Equal(t, "inherited", derived.GetString(scopedKey))
}

func Test_ScopedStorage_GivenADerivedConfiguration_WhenAMappingIsGiven_ThenTheDerivedGetsTheMappedStorage(t *testing.T) {
	base, storage := newScopedConfig(t)
	mapped := mocks.NewMockScopedStorage(gomock.NewController(t))
	derived, err := configuration.Derive(base, configuration.WithScopedStorageMapping(func(inherited configuration.ScopedStorage) (configuration.ScopedStorage, error) {
		assert.Same(t, storage, inherited)
		return mapped, nil
	}))
	require.NoError(t, err)
	mapped.EXPECT().Get(derived, scopedKey).Return("mapped", nil)

	assert.Equal(t, "mapped", derived.GetString(scopedKey))
}

func Test_ScopedStorage_GivenADerivedConfiguration_WhenTheMappingReturnsNil_ThenTheStorageIsDropped(t *testing.T) {
	base, _ := newScopedConfig(t)
	derived, err := configuration.Derive(base, configuration.WithScopedStorageMapping(func(configuration.ScopedStorage) (configuration.ScopedStorage, error) {
		return nil, nil //nolint:nilnil // a nil storage without an error drops the registration
	}))
	require.NoError(t, err)
	derived.Set(scopedKey, "from-memory")

	assert.Equal(t, "from-memory", derived.GetString(scopedKey))
}

func Test_ScopedStorage_GivenADerivedConfiguration_WhenTheMappingFails_ThenDeriveReturnsTheError(t *testing.T) {
	base, _ := newScopedConfig(t)
	failed := errors.New("no copy")

	_, err := configuration.Derive(base, configuration.WithScopedStorageMapping(func(configuration.ScopedStorage) (configuration.ScopedStorage, error) {
		return nil, failed
	}))

	assert.ErrorIs(t, err, failed)
}

func Test_ScopedStorage_GivenConcurrentUse_WhenReadAndWritten_ThenThereIsNoRace(t *testing.T) {
	config := configuration.NewWithOpts(configuration.WithCachingEnabled(configuration.NoCacheExpiration))
	storage := mocks.NewMockScopedStorage(gomock.NewController(t))
	storage.EXPECT().Get(gomock.Any(), scopedKey).DoAndReturn(func(c configuration.Configuration, _ string) (any, error) {
		return c.GetString("other_key"), nil
	}).AnyTimes()
	storage.EXPECT().Set(scopedKey, gomock.Any()).Return(nil).AnyTimes()
	storage.EXPECT().Lock(gomock.Any(), gomock.Any()).Return(nil).AnyTimes()
	storage.EXPECT().Unlock().Return(nil).AnyTimes()
	require.NoError(t, configuration.SetScopedStorage(config, storage, scopedKey))

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = config.GetString(scopedKey)
			_ = config.IsSet(scopedKey)
			config.Set(scopedKey, "value")
			assert.NoError(t, config.SetWithError(t.Context(), scopedKey, "value"))
			assert.NoError(t, configuration.SetScopedStorage(config.Clone(), storage, "second_key"))
			_, err := configuration.Derive(config)
			assert.NoError(t, err)
		}()
	}
	wg.Wait()
}

func Test_ScopedStorage_GivenACache_WhenSetReadsDuringTheWrite_ThenTheNextReadSeesTheNewValue(t *testing.T) {
	config := configuration.NewWithOpts(configuration.WithCachingEnabled(configuration.NoCacheExpiration))
	storage := mocks.NewMockScopedStorage(gomock.NewController(t))
	stored := "old"
	storage.EXPECT().Get(config, scopedKey).DoAndReturn(func(configuration.Configuration, string) (any, error) {
		return stored, nil
	}).AnyTimes()
	storage.EXPECT().Set(scopedKey, "new").DoAndReturn(func(string, any) error {
		_ = config.GetString(scopedKey)
		stored = "new"
		return nil
	})
	require.NoError(t, configuration.SetScopedStorage(config, storage, scopedKey))

	config.Set(scopedKey, "new")

	assert.Equal(t, "new", config.GetString(scopedKey))
}
