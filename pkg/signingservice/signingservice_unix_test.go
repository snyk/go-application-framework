//go:build linux || darwin

package signingservice

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/machineenrollment"
	"github.com/snyk/go-application-framework/internal/machinesourcetest"
	"github.com/snyk/go-application-framework/internal/signingclient"
	"github.com/snyk/go-application-framework/internal/signingwire"
)

const signingTestAudience = "https://api.example.test/oauth2/token"

// writeSigningTestKeyFile writes a key file the way the daemon reads it: owned by the test user and
// readable by its owner only. It returns the public key that signs the assertions.
func writeSigningTestKeyFile(t *testing.T, path string, tokenURL string) *rsa.PublicKey {
	t.Helper()
	key := machinesourcetest.NewKey(t)
	keyPEM, err := machineenrollment.EncodeKeyPEM(key)
	require.NoError(t, err)
	data, err := json.Marshal(map[string]any{
		"version":         1,
		"client_id":       "test-client",
		"token_urls":      []string{tokenURL},
		"private_key_pem": string(keyPEM),
	})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, data, 0o600))
	return &key.PublicKey
}

// runFixture is a daemon's files in a temporary directory, owned by the test user.
type runFixture struct {
	socketPath string
	keyPath    string
	markerPath string
	uid        uint32
	publicKey  *rsa.PublicKey
}

func newRunFixture(t *testing.T) runFixture {
	t.Helper()
	dir := machinesourcetest.ShortDir(t)
	f := runFixture{
		socketPath: machinesourcetest.SocketPath(t, dir, "signing.sock"),
		keyPath:    filepath.Join(dir, "key.json"),
		markerPath: filepath.Join(dir, "managed"),
		uid:        uint32(os.Geteuid()),
	}
	require.NoError(t, os.WriteFile(f.markerPath, nil, 0o600))
	f.publicKey = writeSigningTestKeyFile(t, f.keyPath, signingTestAudience)
	return f
}

// settingsFor returns the daemon's settings for the fixture, with listen as the listener source and stderr as the
// output stream.
func (f runFixture) settingsFor(listen func(string, uint32) (net.Listener, error), stderr *bytes.Buffer) settings {
	return settings{
		socketPath: f.socketPath,
		keyPath:    f.keyPath,
		markerPath: f.markerPath,
		euid:       f.uid,
		listen:     listen,
		stderr:     stderr,
	}
}

// The listener is bound by the test before the daemon starts, so a request made right after the start waits in
// the listen backlog until Serve accepts it. No polling is needed.
func TestRun_ServesRequestsOnTheListenerAndReturnsWhenCancelled(t *testing.T) {
	f := newRunFixture(t)
	listener, err := net.Listen("unix", f.socketPath)
	require.NoError(t, err)

	var stderr bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	served := make(chan error, 1)
	go func() {
		served <- run(ctx, f.settingsFor(func(string, uint32) (net.Listener, error) { return listener, nil }, &stderr))
	}()

	client := signingclient.New(signingclient.Config{SocketPath: f.socketPath, MarkerPath: f.markerPath})
	answer, err := client.SignClientAssertion(context.Background(), signingTestAudience)
	require.NoError(t, err, "the daemon must answer once it is serving")
	assert.Equal(t, "test-client", answer.ClientID)
	assert.Equal(t, machineenrollment.ClientAssertionType, answer.AssertionType)
	_, claims, err := machinesourcetest.VerifyClientAssertion(answer.Assertion, f.publicKey)
	require.NoError(t, err, "the assertion must verify against the key in the key file")
	assert.Equal(t, signingTestAudience, claims["aud"])

	cancel()
	select {
	case err := <-served:
		require.NoError(t, err, "a canceled daemon returns without error")
	case <-time.After(10 * time.Second):
		require.FailNow(t, "the daemon did not shut down after its context was canceled")
	}
	_, statErr := os.Stat(f.socketPath)
	assert.True(t, errors.Is(statErr, fs.ErrNotExist), "the socket must be unlinked on shutdown, got %v", statErr)
	assert.Equal(t, "snyk signing service: listening on "+f.socketPath+"\n", stderr.String(),
		"a clean shutdown prints only the listening line")
}

// The daemon refuses to start, before it binds anything, unless it runs as the marker's owner. The other
// uid is one more than the test user, which needs no root to model. The refusal prints nothing: the caller
// reports the error once.
func TestRun_RefusesUnlessItRunsAsTheMarkerOwner(t *testing.T) {
	f := newRunFixture(t)
	bound := 0
	listen := func(string, uint32) (net.Listener, error) { bound++; return nil, errors.New("not expected") }
	var stderr bytes.Buffer
	s := f.settingsFor(listen, &stderr)
	s.euid = f.uid + 1

	err := run(context.Background(), s)

	require.Error(t, err)
	assert.Contains(t, err.Error(), "owner of the marker")
	assert.Zero(t, bound, "a refused daemon must not bind the socket")
	assert.Empty(t, stderr.String(), "the refusal is reported once, by the caller")
}

func TestRun_RefusesAKeyFileThatIsNotMode0600(t *testing.T) {
	f := newRunFixture(t)
	require.NoError(t, os.Chmod(f.keyPath, 0o644))
	bound := 0
	listen := func(string, uint32) (net.Listener, error) { bound++; return nil, errors.New("not expected") }
	var stderr bytes.Buffer

	err := run(context.Background(), f.settingsFor(listen, &stderr))

	require.Error(t, err)
	assert.Contains(t, err.Error(), "mode 0600")
	assert.Zero(t, bound, "a refused daemon must not bind the socket")
	assert.Empty(t, stderr.String())
}

// serviceDirectoryFixture lays a daemon out under one service directory, owned by the test user, with the
// marker, the key directory and key file, and the socket directory. It returns the directory.
func serviceDirectoryFixture(t *testing.T) string {
	t.Helper()
	dir := machinesourcetest.ShortDir(t)
	locations, err := signingwire.Resolve(dir)
	require.NoError(t, err)
	require.NoError(t, os.Mkdir(filepath.Dir(locations.Key), 0o700))
	require.NoError(t, os.WriteFile(locations.Marker, nil, 0o600))
	writeSigningTestKeyFile(t, locations.Key, signingTestAudience)
	return dir
}

// Run serves from the service directory: the socket, marker and key are the ones under it, and a client using
// those paths gets an assertion. Canceling the context stops the daemon and removes its socket.
func TestRun_ServesFromTheServiceDirectory(t *testing.T) {
	dir := serviceDirectoryFixture(t)
	locations, err := signingwire.Resolve(dir)
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	served := make(chan error, 1)
	go func() { served <- Run(ctx, WithDirectory(dir)) }()
	require.Eventually(t, func() bool {
		_, statErr := os.Lstat(locations.Socket)
		return statErr == nil
	}, 10*time.Second, 10*time.Millisecond, "the daemon must bind the socket under the directory")

	client := signingclient.New(signingclient.Config{SocketPath: locations.Socket, MarkerPath: locations.Marker})
	answer, err := client.SignClientAssertion(context.Background(), signingTestAudience)
	require.NoError(t, err)
	assert.Equal(t, "test-client", answer.ClientID)

	cancel()
	select {
	case err := <-served:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		require.FailNow(t, "the daemon did not stop after its context was canceled")
	}
	_, statErr := os.Stat(locations.Socket)
	assert.True(t, errors.Is(statErr, fs.ErrNotExist), "the socket must be removed on shutdown, got %v", statErr)
}

// A directory that cannot be used is refused before anything is bound, and the error names the cause.
func TestRun_RefusesAServiceDirectoryThatIsNotUsable(t *testing.T) {
	cases := map[string]string{
		"relative": "relative/snyk",
		"too long": "/" + strings.Repeat("d", 200),
	}
	for name, dir := range cases {
		t.Run(name, func(t *testing.T) {
			err := Run(context.Background(), WithDirectory(dir))

			require.Error(t, err)
			assert.NotContains(t, err.Error(), "listening")
		})
	}
}
