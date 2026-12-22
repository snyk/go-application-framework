package auth

import (
	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

// CONFIG_KEY_MACHINE_FLEET_KEY_ID returns the key id of the fleet key that enrolled the stored machine credential: the
// RFC 7638 thumbprint of its public key. It is "" when no machine credential is stored or the machine enrolled with a
// device token. It reads the credential authentication would load, whether or not that credential is active. It is
// only set on a configuration registered with RegisterMachineFleetKeyID, and values set from outside are ignored.
const CONFIG_KEY_MACHINE_FLEET_KEY_ID = "internal_machine_fleet_key_id"

// RegisterMachineFleetKeyID adds the default value function of CONFIG_KEY_MACHINE_FLEET_KEY_ID to config, so the key
// can be read and, with caching enabled, is cached until the stored machine credential changes.
func RegisterMachineFleetKeyID(config configuration.Configuration) error {
	err := config.AddKeyDependency(CONFIG_KEY_MACHINE_FLEET_KEY_ID, machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
	// an error keeps a failed read out of the cache, so the next read retries it
	config.AddDefaultValue(CONFIG_KEY_MACHINE_FLEET_KEY_ID, func(c configuration.Configuration, _ any) (any, error) {
		return machinecredential.FleetKeyID(c)
	})
	return err
}
