//go:build linux || darwin

package signingclient

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/fileowner"
	"github.com/snyk/go-application-framework/internal/machineenrollment"
	"github.com/snyk/go-application-framework/internal/machinesourcetest"
	"github.com/snyk/go-application-framework/internal/signingwire"
)

const testAudience = "https://api.example.test/oauth2/token"

// fixture is a managed machine in miniature: a marker in one directory and a socket in another, both
// owned by the test user and not writable by anyone else. Socket paths are limited to about 108 bytes,
// so the directory is created under /tmp rather than under the test temp directory.
type fixture struct {
	markerDir, socketDir   string
	markerPath, socketPath string
}

func newFixture(t *testing.T) fixture {
	t.Helper()
	root := machinesourcetest.ShortDir(t)

	f := fixture{markerDir: filepath.Join(root, "etc"), socketDir: filepath.Join(root, "run")}
	for _, dir := range []string{f.markerDir, f.socketDir} {
		require.NoError(t, os.Mkdir(dir, 0o700))
		require.NoError(t, os.Chmod(dir, 0o700))
	}
	f.markerPath = filepath.Join(f.markerDir, "managed")
	require.NoError(t, os.WriteFile(f.markerPath, nil, 0o600))
	require.NoError(t, os.Chmod(f.markerPath, 0o600))
	f.socketPath = machinesourcetest.SocketPath(t, f.socketDir, "signing.sock")
	return f
}

// fakeDaemon answers each exchange with reply and counts the requests it received. It listens on a
// real Unix socket, so the client's peer check sees the test process itself.
type fakeDaemon struct {
	requests atomic.Int32
}

func startFakeDaemon(t *testing.T, socketPath string, reply func(signingwire.Request) []byte) *fakeDaemon {
	t.Helper()
	listener, err := net.Listen("unix", socketPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	daemon := &fakeDaemon{}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go daemon.serve(conn, reply)
		}
	}()
	return daemon
}

func (d *fakeDaemon) serve(conn net.Conn, reply func(signingwire.Request) []byte) {
	defer func() { _ = conn.Close() }()
	payload, err := signingwire.ReadFrame(conn)
	if err != nil {
		return
	}
	d.requests.Add(1)
	var request signingwire.Request
	if err := json.Unmarshal(payload, &request); err != nil {
		return
	}
	if err := signingwire.WriteFrame(conn, reply(request)); err != nil {
		return
	}
}

func okReply(t *testing.T, assertion signingwire.Assertion) []byte {
	t.Helper()
	data, err := json.Marshal(signingwire.Response{V: signingwire.Version, OK: true, Result: &assertion})
	require.NoError(t, err)
	return data
}

// encodeAssertion builds a compact JWS-shaped string. Its signature is not valid: the client does not
// verify signatures, only the claims.
func encodeAssertion(t *testing.T, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	require.NoError(t, err)
	return base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." +
		base64.RawURLEncoding.EncodeToString(payload) + "." +
		base64.RawURLEncoding.EncodeToString([]byte("not-a-real-signature"))
}

func validClaims(now time.Time) map[string]any {
	return map[string]any{
		"iss": "client-1",
		"sub": "client-1",
		"aud": testAudience,
		"exp": now.Add(5 * time.Minute).Unix(),
		"jti": "jti-1",
	}
}

func clientFor(f fixture) *Client {
	return New(Config{SocketPath: f.socketPath, MarkerPath: f.markerPath})
}

func TestSignClientAssertion_TrustedDaemonAnswersWithValidAssertion(t *testing.T) {
	f := newFixture(t)
	good := signingwire.Assertion{
		ClientID:      "client-1",
		AssertionType: machineenrollment.ClientAssertionType,
		Assertion:     encodeAssertion(t, validClaims(time.Now())),
	}
	daemon := startFakeDaemon(t, f.socketPath, func(signingwire.Request) []byte { return okReply(t, good) })

	answer, err := clientFor(f).SignClientAssertion(context.Background(), testAudience)

	require.NoError(t, err)
	assert.Equal(t, good, answer)
	assert.Equal(t, int32(1), daemon.requests.Load())
}

// Each case makes the peer or a file untrusted. The daemon is listening, so the only thing that can stop
// the request is the client's trust check. In every case the client must send nothing.
// ownerOfDirectory reports owner for the directory called like name, and the owner of the test user's files
// for everything else. A different owner for a directory needs root to create, so the lookup is replaced.
func ownerOfDirectory(name string, owner uint32) func(fs.FileInfo) (uint32, bool) {
	return func(info fs.FileInfo) (uint32, bool) {
		if info.IsDir() && info.Name() == filepath.Base(name) {
			return owner, true
		}
		return fileowner.Owner(info)
	}
}

// Directories owned by root are trusted, as the marker's owner and the socket's owner may be root.
func TestSignClientAssertion_DirectoriesOwnedByRootAreTrusted(t *testing.T) {
	f := newFixture(t)
	cfg := Config{SocketPath: f.socketPath, MarkerPath: f.markerPath, ownerOf: func(info fs.FileInfo) (uint32, bool) {
		if info.IsDir() {
			return 0, true
		}
		return fileowner.Owner(info)
	}}
	assertion := encodeAssertion(t, validClaims(time.Now()))
	daemon := startFakeDaemon(t, f.socketPath, func(signingwire.Request) []byte {
		return okReply(t, signingwire.Assertion{ClientID: "client-1", AssertionType: machineenrollment.ClientAssertionType, Assertion: assertion})
	})

	_, err := New(cfg).SignClientAssertion(context.Background(), testAudience)

	require.NoError(t, err)
	assert.Equal(t, int32(1), daemon.requests.Load())
}

// The caller's cancellation ends a wait for the daemon at once. The daemon receives the request and then
// holds its reply, so the client is waiting in the middle of the exchange when the caller cancels. The
// client timeout is a minute, so only the cancellation can end the call in time.
func TestSignClientAssertion_CallerCancellationEndsTheExchangePromptly(t *testing.T) {
	f := newFixture(t)
	received := make(chan struct{}, 1)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	startFakeDaemon(t, f.socketPath, func(signingwire.Request) []byte {
		received <- struct{}{}
		<-release
		return nil
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, err := New(Config{SocketPath: f.socketPath, MarkerPath: f.markerPath, Timeout: time.Minute}).SignClientAssertion(ctx, testAudience)
		result <- err
	}()

	select {
	case <-received:
	case <-time.After(5 * time.Second):
		require.FailNow(t, "the daemon never received the request")
	}
	cancel()
	select {
	case err := <-result:
		require.Error(t, err)
		assert.ErrorIs(t, err, context.Canceled, "the caller's own cancellation is the cause")
		assert.ErrorIs(t, err, signingwire.ErrUnavailable)
	case <-time.After(5 * time.Second):
		require.FailNow(t, "the caller's cancellation did not end the exchange")
	}
}

func TestSignClientAssertion_UntrustedPeerOrFilesSendNothing(t *testing.T) {
	cases := map[string]struct {
		prepare func(t *testing.T, f fixture) Config
		want    string
		noSock  bool
	}{
		"socket not reachable": {
			prepare: func(_ *testing.T, f fixture) Config {
				return Config{SocketPath: f.socketPath, MarkerPath: f.markerPath}
			},
			want:   "socket not reachable",
			noSock: true,
		},
		"marker missing": {
			prepare: func(t *testing.T, f fixture) Config {
				t.Helper()
				require.NoError(t, os.Remove(f.markerPath))
				return Config{SocketPath: f.socketPath, MarkerPath: f.markerPath}
			},
			want: "marker cannot be checked",
		},
		"marker is a symlink": {
			prepare: func(t *testing.T, f fixture) Config {
				t.Helper()
				require.NoError(t, os.Remove(f.markerPath))
				require.NoError(t, os.Symlink(filepath.Join(f.markerDir, "elsewhere"), f.markerPath))
				return Config{SocketPath: f.socketPath, MarkerPath: f.markerPath}
			},
			want: "marker is not a regular file",
		},
		"marker is group writable": {
			prepare: func(t *testing.T, f fixture) Config {
				t.Helper()
				require.NoError(t, os.Chmod(f.markerPath, 0o620))
				return Config{SocketPath: f.socketPath, MarkerPath: f.markerPath}
			},
			want: "marker is group or world writable",
		},
		"marker is world writable": {
			prepare: func(t *testing.T, f fixture) Config {
				t.Helper()
				require.NoError(t, os.Chmod(f.markerPath, 0o602))
				return Config{SocketPath: f.socketPath, MarkerPath: f.markerPath}
			},
			want: "marker is group or world writable",
		},
		"marker directory is group writable": {
			prepare: func(t *testing.T, f fixture) Config {
				t.Helper()
				require.NoError(t, os.Chmod(f.markerDir, 0o770))
				return Config{SocketPath: f.socketPath, MarkerPath: f.markerPath}
			},
			want: "marker directory is group or world writable",
		},
		"marker directory is world writable": {
			prepare: func(t *testing.T, f fixture) Config {
				t.Helper()
				require.NoError(t, os.Chmod(f.markerDir, 0o777))
				return Config{SocketPath: f.socketPath, MarkerPath: f.markerPath}
			},
			want: "marker directory is group or world writable",
		},
		"socket directory is group writable": {
			prepare: func(t *testing.T, f fixture) Config {
				t.Helper()
				require.NoError(t, os.Chmod(f.socketDir, 0o770))
				return Config{SocketPath: f.socketPath, MarkerPath: f.markerPath}
			},
			want: "socket directory is group or world writable",
		},
		"socket directory is world writable": {
			prepare: func(t *testing.T, f fixture) Config {
				t.Helper()
				require.NoError(t, os.Chmod(f.socketDir, 0o777))
				return Config{SocketPath: f.socketPath, MarkerPath: f.markerPath}
			},
			want: "socket directory is group or world writable",
		},
		// A different owner needs root to create, so the owner lookup is replaced: the marker reports
		// a uid that is not the peer's. The real different-owner case is covered by the manual demo.
		"peer is not the marker owner": {
			prepare: func(_ *testing.T, f fixture) Config {
				// The directories are root-owned, which is allowed, so only the peer check can refuse.
				return Config{SocketPath: f.socketPath, MarkerPath: f.markerPath, ownerOf: func(info fs.FileInfo) (uint32, bool) {
					if info.IsDir() {
						return 0, true
					}
					return uint32(os.Geteuid()) + 1, true
				}}
			},
			want: "socket peer is not trusted",
		},
		"socket directory is owned by neither the marker owner nor root": {
			prepare: func(_ *testing.T, f fixture) Config {
				return Config{SocketPath: f.socketPath, MarkerPath: f.markerPath, ownerOf: ownerOfDirectory(f.socketDir, 4242)}
			},
			want: "socket directory is not owned by the marker owner or root",
		},
		"marker directory is owned by neither the marker owner nor root": {
			prepare: func(_ *testing.T, f fixture) Config {
				return Config{SocketPath: f.socketPath, MarkerPath: f.markerPath, ownerOf: ownerOfDirectory(f.markerDir, 4242)}
			},
			want: "marker directory is not owned by the marker owner or root",
		},
		"marker owner cannot be read": {
			prepare: func(_ *testing.T, f fixture) Config {
				return Config{SocketPath: f.socketPath, MarkerPath: f.markerPath, ownerOf: func(fs.FileInfo) (uint32, bool) {
					return 0, false
				}}
			},
			want: "marker owner cannot be read",
		},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			cfg := tc.prepare(t, f)
			var daemon *fakeDaemon
			if !tc.noSock {
				daemon = startFakeDaemon(t, f.socketPath, func(signingwire.Request) []byte {
					return okReply(t, signingwire.Assertion{ClientID: "client-1", AssertionType: machineenrollment.ClientAssertionType, Assertion: "a.b.c"})
				})
			}

			_, err := New(cfg).SignClientAssertion(context.Background(), testAudience)

			require.Error(t, err)
			assert.True(t, errors.Is(err, signingwire.ErrUnavailable), "got %v", err)
			assert.EqualError(t, err, tc.want)
			if daemon != nil {
				assert.Zero(t, daemon.requests.Load(), "an untrusted daemon must receive no request")
			}
		})
	}
}
