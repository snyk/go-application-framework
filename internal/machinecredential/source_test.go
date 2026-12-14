package machinecredential

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/snyk/go-application-framework/pkg/configuration"
)

// A key with only a default function is present, although IsSet reports it as unset. Presence must not
// rely on IsSet.
func TestRegister_PresentWithoutIsSet(t *testing.T) {
	config := configuration.NewWithOpts()
	Register(config, "source")

	value, registeredNow, ok := Registered[string](config)
	assert.True(t, registeredNow)
	assert.True(t, ok)
	assert.False(t, config.IsSet(configKeyAssertionSource))
	assert.Equal(t, "source", value)
}

// A string set for the key, as an environment value would be, is never a registration.
func TestRegister_IgnoresAnyValueSetForTheKey(t *testing.T) {
	unregistered := configuration.NewWithOpts()
	unregistered.Set(configKeyAssertionSource, "env-string")
	_, registeredNow, _ := Registered[string](unregistered)
	assert.False(t, registeredNow)

	registered := configuration.NewWithOpts()
	Register(registered, "source")
	registered.Set(configKeyAssertionSource, "env-string")
	value, registeredNow, ok := Registered[string](registered)
	assert.True(t, registeredNow)
	assert.True(t, ok)
	assert.Equal(t, "source", value)
}

func TestRegistered_FalseWithoutRegistration(t *testing.T) {
	_, registeredNow, ok := Registered[string](configuration.NewWithOpts())
	assert.False(t, registeredNow)
	assert.False(t, ok)
}
