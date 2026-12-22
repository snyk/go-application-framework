package localworkflows

import (
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/pkg/auth"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/runtimeinfo"
)

// storedFleetKeyID reads the fleet key id from config, registering the key the way CreateAppEngine does.
func storedFleetKeyID(t *testing.T, config configuration.Configuration) string {
	t.Helper()
	require.NoError(t, auth.RegisterMachineFleetKeyID(config))
	return config.GetString(auth.CONFIG_KEY_MACHINE_FLEET_KEY_ID)
}

// enrollWithNewFleetKey enrolls the machine of serial with a fleet key allowed for it, adding flags to the invocation.
func (e *enrollEnv) enrollWithNewFleetKey(t *testing.T, serial string, flags map[string]string) error {
	t.Helper()
	machineID := e.server.RegisterMachine(serial)
	value, fleetKey := fleetKeyValue(t)
	e.server.AllowFleetKey(&fleetKey.PublicKey, machineID)
	e.setMachine(runtimeinfo.Machine{ID: "stable-id", SerialNumber: serial})
	invocation := map[string]string{flagFleetKey: value}
	maps.Copy(invocation, flags)
	return e.enroll(invocation)
}

func Test_machineEnroll_GivenAFleetKey_WhenEnrollingInUserScope_ThenTheFleetKeyIDIsTheKidTheServiceReceived(t *testing.T) {
	env := newEnrollEnv(t)

	require.NoError(t, env.enrollWithNewFleetKey(t, "SERIAL-42", nil))

	received := env.server.FleetKeyIDs()
	require.Len(t, received, 1)
	assert.Equal(t, received[0], storedFleetKeyID(t, openFileBackedConfig()))
}

func Test_machineEnroll_GivenAFleetKey_WhenEnrollingInSystemScope_ThenTheSystemScopeCredentialHasTheKid(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows system-scope enrollment fails closed until Windows ACL support lands")
	}
	systemDir := useTempSystemBaseDir(t)
	env := newEnrollEnv(t)
	enableSystemScope(env)

	require.NoError(t, env.enrollWithNewFleetKey(t, "SERIAL-SYS", map[string]string{flagScope: string(scopeSystem)}))

	reader := openFileBackedConfig()
	reader.Set(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, true)
	machinecredential.RegisterSystemCredential(reader, systemDir, nil,
		machinecredential.WithTrustedOwner(uint32(os.Geteuid())), //nolint:gosec // uid fits in uint32
		machinecredential.WithTrustRoot(filepath.Dir(systemDir)))
	_, layer, err := configuration.GetWithLayer(reader, machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
	require.NoError(t, err)
	require.Equal(t, machinecredential.SystemLayer, layer, "only the system scope holds a credential")
	assert.Equal(t, env.server.FleetKeyIDs(), []string{storedFleetKeyID(t, reader)})
}

func Test_machineEnroll_GivenADeviceToken_WhenEnrolling_ThenThereIsNoFleetKeyID(t *testing.T) {
	env := newEnrollEnv(t)

	require.NoError(t, env.enroll(map[string]string{flagDeviceToken: env.server.IssueDeviceToken(env.server.RegisterMachine("SERIAL-1"))}))

	assert.Empty(t, storedFleetKeyID(t, openFileBackedConfig()))
}

func Test_machineEnroll_GivenAFleetKeyEnrollment_WhenEnrollingAgainWithADeviceToken_ThenThereIsNoFleetKeyID(t *testing.T) {
	env := newEnrollEnv(t)
	require.NoError(t, env.enrollWithNewFleetKey(t, "SERIAL-42", nil))
	require.NotEmpty(t, storedFleetKeyID(t, openFileBackedConfig()))

	require.NoError(t, env.enroll(map[string]string{flagDeviceToken: env.server.IssueDeviceToken(env.server.RegisterMachine("SERIAL-1"))}))

	assert.Empty(t, storedFleetKeyID(t, openFileBackedConfig()))
}

func Test_machineEnroll_GivenAFleetKeyEnrollment_WhenEnrollingAgainWithAnotherFleetKey_ThenTheFleetKeyIDIsTheNewKid(t *testing.T) {
	env := newEnrollEnv(t)
	require.NoError(t, env.enrollWithNewFleetKey(t, "SERIAL-1", nil))
	// a fleet key enrolls only a machine without an active client, so the second enrollment names another machine
	require.NoError(t, env.enrollWithNewFleetKey(t, "SERIAL-2", nil))

	received := env.server.FleetKeyIDs()
	require.Len(t, received, 2)
	require.NotEqual(t, received[0], received[1])
	assert.Equal(t, received[1], storedFleetKeyID(t, openFileBackedConfig()))
}

func Test_machineEnroll_GivenAFleetKeyEnrollment_WhenTheNextSaveFails_ThenTheFleetKeyIDIsUnchanged(t *testing.T) {
	env := newEnrollEnv(t)
	require.NoError(t, env.enrollWithNewFleetKey(t, "SERIAL-1", nil))
	first := storedFleetKeyID(t, openFileBackedConfig())
	require.NotEmpty(t, first)
	env.failWritesAfterEnrolling(t)

	err := env.enrollWithNewFleetKey(t, "SERIAL-2", nil)

	require.ErrorIs(t, err, errDiskFull)
	assert.Equal(t, first, storedFleetKeyID(t, openFileBackedConfig()))
}
