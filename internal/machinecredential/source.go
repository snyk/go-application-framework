package machinecredential

import (
	"errors"

	"github.com/snyk/go-application-framework/pkg/configuration"
)

// ErrRegistrationMisconfigured is returned when a registration holds a value of the wrong type. The machine is
// managed, so the caller fails rather than treating the registration as absent.
var ErrRegistrationMisconfigured = errors.New("machine credential source is misconfigured")

// configKeyAssertionSource is the configuration key of a machine client assertion source. It has no
// environment variable: its value is only ever a default function.
const configKeyAssertionSource = "INTERNAL_MACHINE_CLIENT_ASSERTION_SOURCE"

// assertionSourceRegistration wraps the registered value, so that a value set for the key by any other means
// is never mistaken for a registration.
type assertionSourceRegistration struct{ value any }

// Register makes value available through Registered on c. It is a default function, so it survives Clone and
// Derive, and it ignores any value set for the key. A nil value registers nothing useful: Registered reports a
// registration whose value is not usable.
func Register(c configuration.Configuration, value any) {
	c.AddDefaultValue(configKeyAssertionSource, func(_ configuration.Configuration, _ interface{}) (interface{}, error) {
		return &assertionSourceRegistration{value: value}, nil
	})
}

// Registered is the one typed check of a registration. registered reports whether Register was called on c.
// ok reports whether the registered value is a T, and value is that T. A registration of another type is
// registered but not ok: a caller must treat it as a broken registration, never as no registration. A value set
// for the key without Register is not a registration, so it is absent.
func Registered[T any](c configuration.Configuration) (value T, registered bool, ok bool) {
	raw, err := c.GetWithError(configKeyAssertionSource)
	if err != nil || raw == nil {
		return value, false, false
	}
	registration, isRegistration := raw.(*assertionSourceRegistration)
	if !isRegistration || registration == nil {
		return value, false, false
	}
	value, ok = registration.value.(T)
	return value, true, ok
}
