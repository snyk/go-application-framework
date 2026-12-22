package configuration

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

//go:generate go tool github.com/golang/mock/mockgen -source=layer.go -destination ../mocks/layer_storage.go -package mocks -self_package github.com/snyk/go-application-framework/pkg/configuration/ -aux_files github.com/snyk/go-application-framework/pkg/configuration=storage.go

// LayerStorage supplies the values of a layer. The configuration calls Get outside its lock, so Get may read other keys
// of config. The configuration never writes to a layer, so Set, Lock and Unlock are only called by code that holds the
// storage itself.
type LayerStorage interface {
	Storage
	Get(config Configuration, key string) (any, error)
}

type layer struct {
	name    string
	storage LayerStorage
	keys    []string
}

type cacheEntry struct {
	value any
	layer string
}

// AddLayer registers storage as the layer name for keys. A layer is read for a key only when flags, the environment,
// the configuration file and alternative keys hold no value for it; nil, "" and the deleted marker count as no value.
// The default function of the key then receives the layer's value. Set, SetWithError, Unset and UnsetWithError never
// reach a layer.
//
// Registering a name again replaces that layer and its keys in place. Layers with different names are read in
// registration order, and the first one that holds a value wins. When a layer's storage returns an error, the read stops
// at that layer and returns the error.
//
// AddLayer returns an error for a configuration that this package did not create, an empty name or a nil storage.
func AddLayer(config Configuration, name string, storage LayerStorage, keys ...string) error {
	ev, ok := config.(*extendedViper)
	if !ok {
		return fmt.Errorf("cannot add a layer to configuration of type %T", config)
	}
	if name == "" {
		return errors.New("cannot add a layer without a name")
	}
	if storage == nil {
		return errors.New("cannot add a layer with a nil storage")
	}

	added := layer{name: name, storage: storage, keys: slices.Clone(keys)}
	ev.mutex.Lock()
	defer ev.mutex.Unlock()
	layers := slices.Clone(ev.layers)
	if i := slices.IndexFunc(layers, func(l layer) bool { return l.name == name }); i >= 0 {
		for _, key := range layers[i].keys {
			ev.clearCache(key)
		}
		layers[i] = added
	} else {
		layers = append(layers, added)
	}
	ev.layers = layers
	for _, key := range keys {
		ev.clearCache(key)
	}
	return nil
}

// GetWithLayer returns the value and error of GetWithError(key) and the name of the layer that supplied the value, or ""
// for a value from any other source, such as Set. Value and layer come from one read through the same cache entry, so
// they always belong together. With a default function, layer names the layer of the value the function received,
// whatever the function returned. When a layer's storage fails, layer names that layer. For a configuration that this
// package did not create, it returns GetWithError(key) and "".
func GetWithLayer(config Configuration, key string) (value any, layer string, err error) {
	ev, ok := config.(*extendedViper)
	if !ok {
		value, err = config.GetWithError(key)
		return value, "", err
	}
	return ev.getWithLayer(key)
}

// GetStringWithLayer returns the value of GetWithLayer(config, key) as a string, with its layer and error. An unset key
// returns "" and no error, as GetString does. A value that is not a string returns an error.
func GetStringWithLayer(config Configuration, key string) (value, layer string, err error) {
	raw, layer, err := GetWithLayer(config, key)
	if err != nil || raw == nil || IsKeyDeleted(raw) {
		return "", layer, err
	}
	value, ok := raw.(string)
	if !ok {
		return "", layer, fmt.Errorf("value for key %s is not a string", key)
	}
	return value, layer, nil
}

// WithLayerMapping gives Derive the storage that the result gets for each layer of the base, under the same name and
// keys. A nil storage drops the layer, and an error fails Derive. Derive calls mapping once per layer, holding no lock.
// Without this option, Derive copies the layers of the base. Other constructors ignore it.
func WithLayerMapping(mapping func(LayerStorage) (LayerStorage, error)) Opts {
	return func(c Configuration) {
		if ev, ok := c.(*extendedViper); ok {
			ev.layerMapping = mapping
		}
	}
}

func (ev *extendedViper) layerSnapshot() []layer {
	ev.mutex.RLock()
	defer ev.mutex.RUnlock()
	return ev.layers
}

func (ev *extendedViper) inheritLayers(inherited []layer) error {
	mapped := make([]layer, 0, len(inherited))
	for _, l := range inherited {
		if ev.layerMapping != nil {
			storage, err := ev.layerMapping(l.storage)
			if err != nil {
				return fmt.Errorf("layer %q: %w", l.name, err)
			}
			if storage == nil {
				continue
			}
			l.storage = storage
		}
		mapped = append(mapped, l)
	}
	ev.mutex.Lock()
	defer ev.mutex.Unlock()
	ev.layers = mapped
	return nil
}

// layersFor returns the layers registered for key in registration order. The caller holds the mutex.
func (ev *extendedViper) layersFor(key string) []layer {
	var result []layer
	for _, l := range ev.layers {
		if slices.ContainsFunc(l.keys, func(k string) bool { return strings.EqualFold(k, key) }) {
			result = append(result, l)
		}
	}
	return result
}

// readLayers returns the first value of layers for key and the name of its layer, or fallback and "" when no layer holds
// a value. The caller must not hold the mutex.
func (ev *extendedViper) readLayers(key string, layers []layer, fallback any) (any, string, error) {
	for _, l := range layers {
		value, err := l.storage.Get(ev, key)
		if err != nil {
			return fallback, l.name, fmt.Errorf("layer %q: %w", l.name, err)
		}
		if hasValue(value) {
			return value, l.name, nil
		}
	}
	return fallback, "", nil
}

func hasValue(value any) bool {
	return value != nil && value != "" && !IsKeyDeleted(value)
}
