//go:build linux || darwin

package auth

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/machinesourcetest"
	"github.com/snyk/go-application-framework/internal/signingwire"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

// newDetectConfig returns a configuration whose service directory is dir. An empty dir leaves the key unset.
func newDetectConfig(dir string) configuration.Configuration {
	config := configuration.NewWithOpts()
	if dir != "" {
		config.Set(signingwire.ServiceDirConfigKey, dir)
	}
	return config
}

// With the key set, the marker is looked for under the directory, and only there.
func TestDetectSystemMachineSource_MarkerUnderServiceDirectoryIsManaged(t *testing.T) {
	dir := machinesourcetest.ShortDir(t)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "managed"), nil, 0o600))

	system := DetectSystemMachineSource(newDetectConfig(dir))

	assert.True(t, system.Managed)
	require.NotNil(t, system.Source)
}

// An absent marker under the directory is an unmanaged machine, even though the compiled-in marker may exist.
func TestDetectSystemMachineSource_NoMarkerUnderServiceDirectoryIsUnmanaged(t *testing.T) {
	dir := machinesourcetest.ShortDir(t)

	system := DetectSystemMachineSource(newDetectConfig(dir))

	assert.False(t, system.Managed)
	assert.Nil(t, system.Source)
}

// The source asks the socket under the directory, so its messages name that socket.
func TestDetectSystemMachineSource_AsksTheSocketUnderServiceDirectory(t *testing.T) {
	dir := machinesourcetest.ShortDir(t)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "managed"), nil, 0o600))
	socketPath := filepath.Join(dir, "run", "signing.v1.sock")

	system := DetectSystemMachineSource(newDetectConfig(dir))
	_, err := system.Source.ClientAssertion(context.Background(), "https://api.example.test/oauth2/token")

	require.ErrorIs(t, err, ErrMachineSourceUnavailable)
	assert.Contains(t, err.Error(), socketPath)
}

// A directory that is not absolute would resolve against the working directory. The machine is treated as
// managed and every request fails with the reason, so no other credential is used silently.
func TestDetectSystemMachineSource_RelativeServiceDirectoryFailsClosed(t *testing.T) {
	system := DetectSystemMachineSource(newDetectConfig("relative/snyk"))

	require.True(t, system.Managed, "a configuration error must not make the machine unmanaged")
	_, err := system.Source.ClientAssertion(context.Background(), "https://api.example.test/oauth2/token")

	require.ErrorIs(t, err, ErrMachineSourceUnavailable)
	assert.Contains(t, err.Error(), "absolute path")
}

// A socket path that does not fit the socket address is reported on every request, not as a bind failure.
func TestDetectSystemMachineSource_TooLongServiceDirectoryFailsClosed(t *testing.T) {
	system := DetectSystemMachineSource(newDetectConfig("/" + strings.Repeat("d", 200)))

	require.True(t, system.Managed)
	_, err := system.Source.ClientAssertion(context.Background(), "https://api.example.test/oauth2/token")

	require.ErrorIs(t, err, ErrMachineSourceUnavailable)
	assert.True(t, errors.Is(err, ErrMachineSourceUnavailable))
	assert.Contains(t, err.Error(), "too long")
}
