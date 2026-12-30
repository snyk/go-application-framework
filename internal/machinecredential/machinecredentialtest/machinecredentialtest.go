// Package machinecredentialtest holds test helpers for the machine credential.
package machinecredentialtest

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/internal/systemscope"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

// RouteSystemScope installs the system credential and the router on config and turns the system scope on, as the engine does.
func RouteSystemScope(config configuration.Configuration) {
	machinecredential.RegisterSystemCredential(config, nil)
	config.SetStorage(systemscope.NewRouter(config.GetStorage(), machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, machinecredential.IsSystemWrite))
	config.Set(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, true)
}

// Encode returns the stored form of credential.
func Encode(t *testing.T, credential machinecredential.Credential) string {
	t.Helper()
	scratch := configuration.NewWithOpts()
	require.NoError(t, machinecredential.Publish(scratch, credential))
	return scratch.GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
}
