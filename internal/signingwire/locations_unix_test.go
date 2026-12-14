//go:build linux || darwin

package signingwire

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A service directory lays its files out at fixed names under it. The names are not a contract, so the test
// pins them only to show that the daemon and the client resolve the same files.
func TestResolve_ServiceDirectoryLayout(t *testing.T) {
	locations, err := Resolve("/srv/snyk-test")

	require.NoError(t, err)
	assert.Equal(t, "/srv/snyk-test/managed", locations.Marker)
	assert.Equal(t, "/srv/snyk-test/signing/key.json", locations.Key)
	assert.Equal(t, "/srv/snyk-test/run/signing.v1.sock", locations.Socket)
}

// A trailing separator or a doubled one names the same directory, so the cleaned path is used.
func TestResolve_ServiceDirectoryIsCleaned(t *testing.T) {
	locations, err := Resolve("/srv//snyk-test/")

	require.NoError(t, err)
	assert.Equal(t, "/srv/snyk-test/managed", locations.Marker)
}

// A relative directory would resolve against the working directory of whoever runs the daemon or the client.
func TestResolve_RejectsARelativeServiceDirectory(t *testing.T) {
	_, err := Resolve("srv/snyk-test")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "absolute path")
}

// The socket path must fit sockaddr_un with its terminating NUL, so the longest accepted path is one byte
// short of the limit. The directory is sized so that its socket path is exactly the limit, then one byte less.
func TestResolve_RejectsAServiceDirectoryWhoseSocketPathIsTooLong(t *testing.T) {
	const socketSuffix = "/run/signing.v1.sock"
	fits := "/" + strings.Repeat("d", socketPathLimit-1-len(socketSuffix)-1)
	tooLong := fits + "d"

	locations, err := Resolve(fits)
	require.NoError(t, err, "a socket path one byte under the limit is accepted")
	assert.Len(t, locations.Socket, socketPathLimit-1)

	_, err = Resolve(tooLong)
	require.Error(t, err, "a socket path at the limit is rejected at startup, not at bind time")
	assert.Contains(t, err.Error(), "too long")
	assert.Contains(t, err.Error(), "socket path")
}

// The key that names the service directory is part of the configuration surface that the CLI reads through
// its internal_ prefix, so its text is pinned.
func TestServiceDirConfigKey_IsPinned(t *testing.T) {
	assert.Equal(t, "internal_machine_credential_service_dir", ServiceDirConfigKey)
}
