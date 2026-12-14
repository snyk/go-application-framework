package machinecredential

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/snyk/go-application-framework/pkg/configuration"
)

// Registered tells three cases apart: nothing registered, a registration of the requested type, and a
// registration of another type, which is registered but not usable.
func TestRegistered_ReportsNothingTheRightTypeAndTheWrongType(t *testing.T) {
	t.Run("nothing registered", func(t *testing.T) {
		_, registered, ok := Registered[fmt.Stringer](configuration.NewWithOpts())
		assert.False(t, registered)
		assert.False(t, ok)
	})

	t.Run("registered with the requested type", func(t *testing.T) {
		config := configuration.NewWithOpts()
		Register(config, time.Second)

		value, registered, ok := Registered[fmt.Stringer](config)
		assert.True(t, registered)
		assert.True(t, ok)
		assert.Equal(t, "1s", value.String())
	})

	t.Run("registered with another type", func(t *testing.T) {
		config := configuration.NewWithOpts()
		Register(config, "not a stringer")

		value, registered, ok := Registered[fmt.Stringer](config)
		assert.True(t, registered, "a wrong-type registration is still a registration")
		assert.False(t, ok)
		assert.Nil(t, value)
	})
}

// A value set for the key without a registration, as an environment value would be, is not a registration on
// any path: it is absent, so an unmanaged machine is not blocked by it.
func TestRegistered_ValueSetWithoutRegistrationIsAbsent(t *testing.T) {
	config := configuration.NewWithOpts()
	config.Set(configKeyAssertionSource, "env-string")

	_, registered, ok := Registered[fmt.Stringer](config)

	assert.False(t, registered)
	assert.False(t, ok)
}
