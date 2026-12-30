package configuration

import (
	"context"
	"errors"
	"fmt"
)

// WriteFunction stores value for key in place of the configuration's storage. ctx is the one given to SetWithError or
// UnsetWithError. config is the configuration doing the write, such as a clone, so the function can read its other
// keys. An unset passes a value for which IsKeyDeleted reports true.
type WriteFunction func(ctx context.Context, config Configuration, key string, value any) error

// AddWriteFunction registers fn to store key, the write-side twin of a default value function. SetWithError and
// UnsetWithError call fn in place of the storage, whether or not key is persisted, and apply the value in memory only
// after fn succeeds. Set and Unset never call fn and never write key to the storage; they change only memory. fn runs
// without the configuration's lock or the storage lock, so it may read the configuration. A write function runs before
// the storage writes of the other keys in the same call, so an UnsetWithError whose alternative keys go to the storage
// is not atomic. Clone and Derive copy the registration. Registering key again replaces its function.
//
// AddWriteFunction returns an error for a configuration that this package did not create, an empty key or a nil fn.
func AddWriteFunction(config Configuration, key string, fn WriteFunction) error {
	ev, ok := config.(*extendedViper)
	if !ok {
		return fmt.Errorf("cannot add a write function to configuration of type %T", config)
	}
	if key == "" {
		return errors.New("cannot add a write function without a key")
	}
	if fn == nil {
		return errors.New("cannot add a nil write function")
	}

	ev.mutex.Lock()
	defer ev.mutex.Unlock()
	ev.writeFunctions[key] = fn
	return nil
}

// HasWriteFunction reports whether key has a write function registered with AddWriteFunction. It reports false for a
// configuration that this package did not create.
func HasWriteFunction(config Configuration, key string) bool {
	ev, ok := config.(*extendedViper)
	if !ok {
		return false
	}
	ev.mutex.RLock()
	defer ev.mutex.RUnlock()
	return ev.writeFunctions[key] != nil
}

// writeFunctionsFor returns the write function of each of keys, nil for a key without one, and the keys without one.
func (ev *extendedViper) writeFunctionsFor(keys []string) ([]WriteFunction, []string) {
	ev.mutex.RLock()
	defer ev.mutex.RUnlock()
	writes := make([]WriteFunction, len(keys))
	var stored []string
	for i, key := range keys {
		writes[i] = ev.writeFunctions[key]
		if writes[i] == nil {
			stored = append(stored, key)
		}
	}
	return writes, stored
}
