package configuration_test

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/golang/mock/gomock"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/mocks"
)

const (
	layeredKey = "layered_key"
	testLayer  = "test"
)

func layerOf(t *testing.T, value any, err error) *mocks.MockLayerStorage {
	t.Helper()
	storage := mocks.NewMockLayerStorage(gomock.NewController(t))
	storage.EXPECT().Get(gomock.Any(), gomock.Any()).Return(value, err).AnyTimes()
	return storage
}

func newLayeredConfig(t *testing.T, opts ...configuration.Opts) configuration.Configuration {
	t.Helper()
	config := configuration.NewWithOpts(opts...)
	require.NoError(t, configuration.AddLayer(config, testLayer, layerOf(t, "from-layer", nil), layeredKey))
	return config
}

func readWithLayer(t *testing.T, config configuration.Configuration, key string) (any, string) {
	t.Helper()
	value, layer, err := configuration.GetWithLayer(config, key)
	require.NoError(t, err)
	return value, layer
}

func deletedMarker() any {
	config := configuration.NewWithOpts()
	config.Unset("key")
	return config.Get("key")
}

func Test_Layer_GivenARegisteredKey_WhenRead_ThenTheLayerIsUsedOnlyWhenNoOtherSourceHoldsAValue(t *testing.T) {
	removeUserValue := func(remove func(configuration.Configuration)) func(*testing.T, configuration.Configuration) {
		return func(_ *testing.T, c configuration.Configuration) {
			c.Set(layeredKey, "from-user")
			remove(c)
		}
	}
	tests := map[string]struct {
		opts      func(t *testing.T) []configuration.Opts
		setup     func(t *testing.T, c configuration.Configuration)
		want      string
		wantLayer string
	}{
		"no other source": {want: "from-layer", wantLayer: testLayer},
		"environment": {opts: func(t *testing.T) []configuration.Opts {
			t.Helper()
			t.Setenv("LAYERED_KEY", "from-env")
			return []configuration.Opts{configuration.WithAutomaticEnv()}
		}, want: "from-env"},
		"alternative key": {opts: func(t *testing.T) []configuration.Opts {
			t.Helper()
			t.Setenv("OLD_LAYERED_KEY", "from-alt-env")
			return []configuration.Opts{configuration.WithAutomaticEnv()}
		}, setup: func(_ *testing.T, c configuration.Configuration) {
			c.AddAlternativeKeys(layeredKey, []string{"old_layered_key"})
		}, want: "from-alt-env"},
		"flag": {setup: func(t *testing.T, c configuration.Configuration) {
			t.Helper()
			flags := pflag.NewFlagSet("test", pflag.ContinueOnError)
			flags.String(layeredKey, "", "")
			require.NoError(t, flags.Parse([]string{"--" + layeredKey + "=from-flag"}))
			require.NoError(t, c.AddFlagSet(flags))
		}, want: "from-flag"},
		"user file": {opts: func(t *testing.T) []configuration.Opts {
			t.Helper()
			file := filepath.Join(t.TempDir(), "config.json")
			require.NoError(t, os.WriteFile(file, []byte(`{"layered_key":"from-file"}`), 0o600))
			return []configuration.Opts{configuration.WithPinnedFile(file)}
		}, want: "from-file"},
		"Set": {setup: func(_ *testing.T, c configuration.Configuration) { c.Set(layeredKey, "from-set") }, want: "from-set"},
		"user value unset": {setup: removeUserValue(func(c configuration.Configuration) { c.Unset(layeredKey) }),
			want: "from-layer", wantLayer: testLayer},
		"user value set empty": {setup: removeUserValue(func(c configuration.Configuration) { c.Set(layeredKey, "") }),
			want: "from-layer", wantLayer: testLayer},
		"user value set to nil": {setup: removeUserValue(func(c configuration.Configuration) { c.Set(layeredKey, nil) }),
			want: "from-layer", wantLayer: testLayer},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			var opts []configuration.Opts
			if tt.opts != nil {
				opts = tt.opts(t)
			}
			config := newLayeredConfig(t, opts...)
			if tt.setup != nil {
				tt.setup(t, config)
			}
			config.Set("other_key", "from-memory")

			value, layer := readWithLayer(t, config, layeredKey)
			assert.Equal(t, tt.want, value)
			assert.Equal(t, tt.wantLayer, layer)
			assert.True(t, config.IsSet(layeredKey))
			_, otherLayer := readWithLayer(t, config, "other_key")
			assert.Empty(t, otherLayer, "an unlisted key never reaches the layer")
		})
	}
}

func Test_Layer_GivenTwoLayers_WhenRead_ThenTheFirstRegisteredWithAValueWins(t *testing.T) {
	failed := errors.New("unreadable")
	tests := map[string]struct {
		first     any
		err       error
		want      string
		wantLayer string
		wantIsSet bool
	}{
		"value":          {first: "from-first", want: "from-first", wantLayer: "first", wantIsSet: true},
		"nil":            {want: "from-second", wantLayer: "second"},
		"empty":          {first: "", want: "from-second", wantLayer: "second"},
		"deleted marker": {first: deletedMarker(), want: "from-second", wantLayer: "second"},
		"error":          {first: "value", err: failed, wantLayer: "first"},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			alone := configuration.NewWithOpts()
			require.NoError(t, configuration.AddLayer(alone, "first", layerOf(t, tt.first, tt.err), layeredKey))
			config := configuration.NewWithOpts()
			require.NoError(t, configuration.AddLayer(config, "first", layerOf(t, tt.first, tt.err), layeredKey))
			require.NoError(t, configuration.AddLayer(config, "second", layerOf(t, "from-second", nil), layeredKey))

			value, layer, err := configuration.GetWithLayer(config, layeredKey)

			if tt.err != nil {
				assert.ErrorIs(t, err, tt.err)
			} else {
				assert.Equal(t, tt.want, value)
			}
			assert.Equal(t, tt.wantLayer, layer)
			assert.Equal(t, tt.wantIsSet, alone.IsSet(layeredKey))
		})
	}
}

func Test_Layer_GivenARegisteredKey_WhenWritten_ThenTheLayerIsNeverWritten(t *testing.T) {
	config := newLayeredConfig(t)
	config.SetStorage(configuration.NewJsonStorage(filepath.Join(t.TempDir(), "config.json")))
	config.PersistInStorage(layeredKey)

	config.Set(layeredKey, "set")
	require.NoError(t, config.SetWithError(t.Context(), layeredKey, "set-with-error"))
	assert.Equal(t, "set-with-error", config.GetString(layeredKey))
	config.Unset(layeredKey)
	require.NoError(t, config.UnsetWithError(t.Context(), layeredKey))

	assert.Equal(t, "from-layer", config.GetString(layeredKey))
}

func Test_Layer_GivenADefaultFunction_WhenRead_ThenItReceivesTheLayerValue(t *testing.T) {
	for name, tt := range map[string]struct {
		layer     any
		want      string
		wantLayer string
	}{
		"layer value": {layer: "from-layer", want: "from-layer-translated", wantLayer: testLayer},
		"empty layer": {want: "default"},
	} {
		t.Run(name, func(t *testing.T) {
			config := configuration.NewWithOpts()
			require.NoError(t, configuration.AddLayer(config, testLayer, layerOf(t, tt.layer, nil), layeredKey))
			config.AddDefaultValue(layeredKey, func(_ configuration.Configuration, existing any) (any, error) {
				if value, ok := existing.(string); ok {
					return value + "-translated", nil
				}
				return "default", nil
			})

			value, layer := readWithLayer(t, config, layeredKey)
			assert.Equal(t, tt.want, value)
			assert.Equal(t, tt.wantLayer, layer)
		})
	}
}

func Test_Layer_GivenACacheAndADefaultFunction_WhenRead_ThenTheValueAndTheLayerAreCachedTogetherUntilADependencyChanges(t *testing.T) {
	config := configuration.NewWithOpts(configuration.WithCachingEnabled(configuration.NoCacheExpiration))
	storage := mocks.NewMockLayerStorage(gomock.NewController(t))
	storage.EXPECT().Get(gomock.Any(), layeredKey).Return("from-layer", nil).Times(1)
	storage.EXPECT().Get(gomock.Any(), layeredKey).Return("changed", nil).AnyTimes()
	require.NoError(t, configuration.AddLayer(config, testLayer, storage, layeredKey))
	config.AddDefaultValue(layeredKey, func(_ configuration.Configuration, existing any) (any, error) { return existing, nil })
	require.NoError(t, config.AddKeyDependency(layeredKey, "feature_enabled"))

	value, layer := readWithLayer(t, config, layeredKey)
	assert.Equal(t, "from-layer", value)
	assert.Equal(t, testLayer, layer)
	assert.Equal(t, "from-layer", config.GetString(layeredKey))

	config.Set("feature_enabled", true)
	assert.Equal(t, "changed", config.GetString(layeredKey))

	config.Set(layeredKey, "from-user")
	value, layer = readWithLayer(t, config, layeredKey)
	assert.Equal(t, "from-user", value)
	assert.Empty(t, layer)
}

func Test_Layer_GivenACacheAndNoDefaultFunction_WhenReadTwice_ThenTheLayerIsReadEachTime(t *testing.T) {
	config := configuration.NewWithOpts(configuration.WithCachingEnabled(configuration.NoCacheExpiration))
	storage := mocks.NewMockLayerStorage(gomock.NewController(t))
	gomock.InOrder(
		storage.EXPECT().Get(gomock.Any(), layeredKey).Return("from-layer", nil),
		storage.EXPECT().Get(gomock.Any(), layeredKey).Return("changed", nil),
	)
	require.NoError(t, configuration.AddLayer(config, testLayer, storage, layeredKey))

	value, layer := readWithLayer(t, config, layeredKey)
	assert.Equal(t, "from-layer", value)
	assert.Equal(t, testLayer, layer)

	value, layer = readWithLayer(t, config, layeredKey)
	assert.Equal(t, "changed", value)
	assert.Equal(t, testLayer, layer)
}

func Test_Layer_GivenACacheAndABlockedLayerRead_WhenAValueIsSetMeanwhile_ThenTheSetValueIsKept(t *testing.T) {
	config := configuration.NewWithOpts(configuration.WithCachingEnabled(configuration.NoCacheExpiration))
	started := make(chan struct{})
	release := make(chan struct{})
	storage := mocks.NewMockLayerStorage(gomock.NewController(t))
	storage.EXPECT().Get(gomock.Any(), layeredKey).DoAndReturn(func(configuration.Configuration, string) (any, error) {
		close(started)
		<-release
		return "from-layer", nil
	}).Times(1)
	require.NoError(t, configuration.AddLayer(config, testLayer, storage, layeredKey))

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _, err := configuration.GetWithLayer(config, layeredKey)
		assert.NoError(t, err)
	}()
	<-started
	config.Set(layeredKey, "from-user")
	close(release)
	<-done

	value, layer := readWithLayer(t, config, layeredKey)
	assert.Equal(t, "from-user", value)
	assert.Empty(t, layer)
}

func Test_GetStringWithLayer_GivenAKey_WhenRead_ThenItReturnsTheStringAndItsLayer(t *testing.T) {
	tests := map[string]struct {
		layerValue any
		setup      func(c configuration.Configuration)
		want       string
		wantLayer  string
	}{
		"unset":           {layerValue: ""},
		"string in layer": {layerValue: "from-layer", want: "from-layer", wantLayer: testLayer},
		"string from Set": {layerValue: "from-layer", setup: func(c configuration.Configuration) { c.Set(layeredKey, "from-set") }, want: "from-set"},
		"set, then unset": {layerValue: "", setup: func(c configuration.Configuration) { c.Set(layeredKey, "from-set"); c.Unset(layeredKey) }},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			config := configuration.NewWithOpts()
			require.NoError(t, configuration.AddLayer(config, testLayer, layerOf(t, tt.layerValue, nil), layeredKey))
			if tt.setup != nil {
				tt.setup(config)
			}

			value, layer, err := configuration.GetStringWithLayer(config, layeredKey)

			require.NoError(t, err)
			assert.Equal(t, tt.want, value)
			assert.Equal(t, tt.wantLayer, layer)
		})
	}
}

func Test_GetStringWithLayer_GivenANonStringValue_WhenRead_ThenItReturnsAnError(t *testing.T) {
	config := configuration.NewWithOpts()
	config.Set(layeredKey, 42)

	value, _, err := configuration.GetStringWithLayer(config, layeredKey)

	require.Error(t, err)
	assert.Empty(t, value)
}

func Test_Layer_GivenAnExistingName_WhenAddedAgain_ThenTheLayerAndItsKeysAreReplacedInPlace(t *testing.T) {
	config := newLayeredConfig(t, configuration.WithCachingEnabled(configuration.NoCacheExpiration))
	require.NoError(t, configuration.AddLayer(config, "second", layerOf(t, "from-second", nil), layeredKey, "other_key"))
	assert.Equal(t, "from-layer", config.GetString(layeredKey))

	require.NoError(t, configuration.AddLayer(config, testLayer, layerOf(t, "replaced", nil), "other_key"))

	assert.Equal(t, "from-second", config.GetString(layeredKey), "the old keys no longer use the replaced layer")
	value, layer := readWithLayer(t, config, "other_key")
	assert.Equal(t, "replaced", value)
	assert.Equal(t, testLayer, layer, "the replaced layer keeps its position")
}

func Test_Layer_GivenAnInvalidRegistration_WhenAdded_ThenItReturnsAnError(t *testing.T) {
	other := mocks.NewMockConfiguration(gomock.NewController(t))
	other.EXPECT().GetWithError(layeredKey).Return("from-other", nil)
	tests := map[string]struct {
		config  configuration.Configuration
		name    string
		storage configuration.LayerStorage
	}{
		"configuration of another type": {config: other, name: testLayer, storage: layerOf(t, nil, nil)},
		"empty name":                    {config: configuration.NewWithOpts(), name: "", storage: layerOf(t, nil, nil)},
		"nil storage":                   {config: configuration.NewWithOpts(), name: testLayer, storage: nil},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			assert.Error(t, configuration.AddLayer(tt.config, tt.name, tt.storage, layeredKey))
		})
	}
	value, layer := readWithLayer(t, other, layeredKey)
	assert.Equal(t, "from-other", value)
	assert.Empty(t, layer)
}

func Test_Layer_GivenAClone_WhenRead_ThenItSharesTheLayersAndAddsItsOwnWithoutChangingTheOriginal(t *testing.T) {
	config := newLayeredConfig(t)
	clone := config.Clone()

	value, layer := readWithLayer(t, clone, layeredKey)
	assert.Equal(t, "from-layer", value)
	assert.Equal(t, testLayer, layer)

	require.NoError(t, configuration.AddLayer(clone, "clone_only", layerOf(t, "from-clone", nil), "second_key"))
	require.NoError(t, configuration.AddLayer(clone, testLayer, layerOf(t, "replaced", nil), layeredKey))

	assert.Empty(t, config.GetString("second_key"))
	assert.Equal(t, "from-layer", config.GetString(layeredKey))
	assert.Equal(t, "from-clone", clone.GetString("second_key"))
	assert.Equal(t, "replaced", clone.GetString(layeredKey))
}

func Test_Layer_GivenADerivedConfiguration_WhenRead_ThenTheMappingDecidesItsLayer(t *testing.T) {
	failed := errors.New("no copy")
	mapTo := func(storage configuration.LayerStorage, err error) []configuration.Opts {
		return []configuration.Opts{configuration.WithLayerMapping(func(configuration.LayerStorage) (configuration.LayerStorage, error) {
			return storage, err
		})}
	}
	tests := map[string]struct {
		opts      func(t *testing.T) []configuration.Opts
		want      any
		wantLayer string
		wantErr   error
	}{
		"no mapping copies the layer": {want: "from-layer", wantLayer: testLayer},
		"a mapping gives its storage": {opts: func(t *testing.T) []configuration.Opts {
			t.Helper()
			return mapTo(layerOf(t, "mapped", nil), nil)
		}, want: "mapped", wantLayer: testLayer},
		"a nil storage drops the layer":  {opts: func(*testing.T) []configuration.Opts { return mapTo(nil, nil) }},
		"a failing mapping fails Derive": {opts: func(*testing.T) []configuration.Opts { return mapTo(nil, failed) }, wantErr: failed},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			base := newLayeredConfig(t)
			var opts []configuration.Opts
			if tt.opts != nil {
				opts = tt.opts(t)
			}

			derived, err := configuration.Derive(base, opts...)

			if tt.wantErr != nil {
				assert.ErrorIs(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			value, layer := readWithLayer(t, derived, layeredKey)
			assert.Equal(t, tt.want, value)
			assert.Equal(t, tt.wantLayer, layer)
			assert.Equal(t, "from-layer", base.GetString(layeredKey))
		})
	}
}

func Test_Layer_GivenConcurrentUse_WhenRead_ThenThereIsNoRace(t *testing.T) {
	config := configuration.NewWithOpts(configuration.WithCachingEnabled(configuration.NoCacheExpiration))
	readsOtherKey := mocks.NewMockLayerStorage(gomock.NewController(t))
	readsOtherKey.EXPECT().Get(gomock.Any(), gomock.Any()).DoAndReturn(func(c configuration.Configuration, _ string) (any, error) {
		return c.GetString("other_key"), nil
	}).AnyTimes()
	require.NoError(t, configuration.AddLayer(config, testLayer, readsOtherKey, layeredKey))
	require.NoError(t, config.AddKeyDependency(layeredKey, "other_key"))

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, err := configuration.GetWithLayer(config, layeredKey)
			assert.NoError(t, err)
			_ = config.IsSet(layeredKey)
			config.Set("other_key", "value")
			assert.NoError(t, configuration.AddLayer(config.Clone(), "clone_only", readsOtherKey, "second_key"))
			assert.NoError(t, configuration.AddLayer(config, "second", readsOtherKey, "second_key"))
			_, err = configuration.Derive(config)
			assert.NoError(t, err)
		}()
	}
	wg.Wait()
}
