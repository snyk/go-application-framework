package configuration_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/mocks"
)

const routedKey = "routed_key"

type callerKey struct{}

type recordedWrite struct {
	caller any
	config configuration.Configuration
	key    string
	value  any
	scope  string
}

type writeRecorder struct {
	mu     sync.Mutex
	writes []recordedWrite
	err    error
}

func (r *writeRecorder) write(ctx context.Context, config configuration.Configuration, key string, value any) error {
	scope := config.GetString("scope")
	r.mu.Lock()
	defer r.mu.Unlock()
	r.writes = append(r.writes, recordedWrite{caller: ctx.Value(callerKey{}), config: config, key: key, value: value, scope: scope})
	return r.err
}

func (r *writeRecorder) recorded() []recordedWrite {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]recordedWrite(nil), r.writes...)
}

// configWithUntouchedStorage returns a configuration whose storage fails the test on any call.
func configWithUntouchedStorage(t *testing.T, opts ...configuration.Opts) configuration.Configuration {
	t.Helper()
	config := configuration.NewWithOpts(opts...)
	config.SetStorage(mocks.NewMockStorage(gomock.NewController(t)))
	return config
}

func Test_WriteFunction_GivenARegisteredKey_WhenSetWithError_ThenTheFunctionWritesInsteadOfTheStorage(t *testing.T) {
	for name, persisted := range map[string]bool{"persisted key": true, "key not persisted": false} {
		t.Run(name, func(t *testing.T) {
			config := configWithUntouchedStorage(t)
			if persisted {
				config.PersistInStorage(routedKey)
			}
			recorder := &writeRecorder{}
			require.NoError(t, configuration.AddWriteFunction(config, routedKey, recorder.write))

			ctx := context.WithValue(t.Context(), callerKey{}, "caller")
			require.NoError(t, config.SetWithError(ctx, routedKey, "some-value"))

			writes := recorder.recorded()
			require.Len(t, writes, 1)
			assert.Equal(t, "caller", writes[0].caller)
			assert.Same(t, config, writes[0].config)
			assert.Equal(t, routedKey, writes[0].key)
			assert.Equal(t, "some-value", writes[0].value)
			assert.Equal(t, "some-value", config.GetString(routedKey))
		})
	}
}

func Test_WriteFunction_GivenACachedDependentKey_WhenSetWithError_ThenTheDependentKeyIsReadAgain(t *testing.T) {
	config := configWithUntouchedStorage(t, configuration.WithCachingEnabled(configuration.NoCacheExpiration))
	config.AddDefaultValue("dependent_key", func(c configuration.Configuration, _ any) (any, error) {
		return c.GetString(routedKey) + "-dependent", nil
	})
	require.NoError(t, config.AddKeyDependency("dependent_key", routedKey))
	require.NoError(t, configuration.AddWriteFunction(config, routedKey, (&writeRecorder{}).write))
	assert.Equal(t, "-dependent", config.GetString("dependent_key"))

	require.NoError(t, config.SetWithError(t.Context(), routedKey, "some-value"))

	assert.Equal(t, "some-value-dependent", config.GetString("dependent_key"))
}

func Test_WriteFunction_GivenAFailingFunction_WhenWrittenWithError_ThenTheErrorIsReturnedAndMemoryIsKept(t *testing.T) {
	config := configWithUntouchedStorage(t)
	config.Set(routedKey, "before")
	writeErr := errors.New("cannot write")
	recorder := &writeRecorder{err: writeErr}
	require.NoError(t, configuration.AddWriteFunction(config, routedKey, recorder.write))

	assert.ErrorIs(t, config.SetWithError(t.Context(), routedKey, "after"), writeErr)
	assert.ErrorIs(t, config.UnsetWithError(t.Context(), routedKey), writeErr)

	assert.Equal(t, "before", config.GetString(routedKey))
	assert.Len(t, recorder.recorded(), 2)
}

func Test_WriteFunction_GivenARegisteredKey_WhenUnsetWithError_ThenTheFunctionReceivesTheDeletedMarkerAndAlternativesUseTheStorage(t *testing.T) {
	config, path := fileBackedConfig(t)
	config.AddAlternativeKeys(routedKey, []string{"old_key"})
	config.PersistInStorage("old_key")
	require.NoError(t, config.SetWithError(t.Context(), "old_key", "old"))
	config.Set(routedKey, "before")
	recorder := &writeRecorder{}
	require.NoError(t, configuration.AddWriteFunction(config, routedKey, recorder.write))

	require.NoError(t, config.UnsetWithError(t.Context(), routedKey))

	writes := recorder.recorded()
	require.Len(t, writes, 1)
	assert.Equal(t, routedKey, writes[0].key)
	assert.True(t, configuration.IsKeyDeleted(writes[0].value))
	assert.Empty(t, config.GetString(routedKey))
	assert.Empty(t, config.GetString("old_key"))
	assert.NotContains(t, readStoredValues(t, path), "old_key")
}

func Test_WriteFunction_GivenARegisteredPersistedKey_WhenSetOrUnset_ThenOnlyMemoryChanges(t *testing.T) {
	config := configWithUntouchedStorage(t)
	config.PersistInStorage(routedKey)
	recorder := &writeRecorder{}
	require.NoError(t, configuration.AddWriteFunction(config, routedKey, recorder.write))

	config.Set(routedKey, "some-value")
	assert.Equal(t, "some-value", config.GetString(routedKey))
	config.Unset(routedKey)
	assert.Empty(t, config.GetString(routedKey))

	assert.Empty(t, recorder.recorded())
}

func Test_WriteFunction_GivenACloneOrDerivedConfiguration_WhenSetWithError_ThenItWritesWithTheFunctionAndPassesItself(t *testing.T) {
	tests := map[string]func(t *testing.T, base configuration.Configuration) configuration.Configuration{
		"clone": func(_ *testing.T, base configuration.Configuration) configuration.Configuration { return base.Clone() },
		"derive": func(t *testing.T, base configuration.Configuration) configuration.Configuration {
			t.Helper()
			derived, err := configuration.Derive(base)
			require.NoError(t, err)
			return derived
		},
	}
	for name, copyOf := range tests {
		t.Run(name, func(t *testing.T) {
			base := configWithUntouchedStorage(t)
			base.PersistInStorage(routedKey)
			recorder := &writeRecorder{}
			require.NoError(t, configuration.AddWriteFunction(base, routedKey, recorder.write))
			copied := copyOf(t, base)
			copied.Set("scope", "system")

			require.NoError(t, copied.SetWithError(t.Context(), routedKey, "some-value"))
			require.NoError(t, copied.UnsetWithError(t.Context(), routedKey))

			writes := recorder.recorded()
			require.Len(t, writes, 2)
			for _, w := range writes {
				assert.Same(t, copied, w.config)
				assert.Equal(t, "system", w.scope)
			}
			assert.Empty(t, base.GetString(routedKey))
		})
	}
}

func Test_WriteFunction_GivenConcurrentUse_WhenWritten_ThenThereIsNoRace(t *testing.T) {
	config := configuration.NewWithOpts(configuration.WithCachingEnabled(configuration.NoCacheExpiration))
	recorder := &writeRecorder{}
	require.NoError(t, configuration.AddWriteFunction(config, routedKey, recorder.write))

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			assert.NoError(t, configuration.AddWriteFunction(config, routedKey, recorder.write))
			assert.NoError(t, config.SetWithError(t.Context(), routedKey, "value"))
			config.Set("scope", "system")
			_ = config.GetString(routedKey)
			clone := config.Clone()
			assert.NoError(t, clone.SetWithError(t.Context(), routedKey, "clone"))
			assert.NoError(t, configuration.AddWriteFunction(clone, routedKey, recorder.write))
			_, err := configuration.Derive(config)
			assert.NoError(t, err)
			assert.NoError(t, config.UnsetWithError(t.Context(), routedKey))
		}()
	}
	wg.Wait()
}

func Test_WriteFunction_GivenAnInvalidRegistration_WhenAdded_ThenItReturnsAnError(t *testing.T) {
	write := (&writeRecorder{}).write
	tests := map[string]struct {
		config configuration.Configuration
		key    string
		fn     configuration.WriteFunction
	}{
		"configuration of another type": {config: mocks.NewMockConfiguration(gomock.NewController(t)), key: routedKey, fn: write},
		"empty key":                     {config: configuration.NewWithOpts(), key: "", fn: write},
		"nil function":                  {config: configuration.NewWithOpts(), key: routedKey, fn: nil},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			assert.Error(t, configuration.AddWriteFunction(tt.config, tt.key, tt.fn))
		})
	}
}

func Test_HasWriteFunction_GivenARegistration_WhenAsked_ThenItReportsTheKeysWithAFunction(t *testing.T) {
	config := configuration.NewWithOpts()
	assert.False(t, configuration.HasWriteFunction(config, routedKey))

	require.NoError(t, configuration.AddWriteFunction(config, routedKey, (&writeRecorder{}).write))

	assert.True(t, configuration.HasWriteFunction(config, routedKey))
	assert.True(t, configuration.HasWriteFunction(config.Clone(), routedKey))
	assert.False(t, configuration.HasWriteFunction(config, "other_key"))
	assert.False(t, configuration.HasWriteFunction(mocks.NewMockConfiguration(gomock.NewController(t)), routedKey))
}

func Test_HasWriteFunction_GivenConcurrentRegistration_WhenAsked_ThenThereIsNoRace(t *testing.T) {
	config := configuration.NewWithOpts()
	write := (&writeRecorder{}).write
	var wg sync.WaitGroup
	for range 10 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			assert.NoError(t, configuration.AddWriteFunction(config, routedKey, write))
		}()
		go func() {
			defer wg.Done()
			configuration.HasWriteFunction(config, routedKey)
		}()
	}
	wg.Wait()
	assert.True(t, configuration.HasWriteFunction(config, routedKey))
}
