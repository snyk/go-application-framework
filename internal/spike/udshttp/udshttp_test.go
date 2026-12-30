package udshttp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDefaultSocketPath_PerOS(t *testing.T) {
	path := DefaultSocketPath()
	require.NotEmpty(t, path)
	assert.True(t, strings.HasSuffix(path, SocketFileName), path)
	switch runtime.GOOS {
	case "windows":
		assert.Contains(t, path, "Snyk")
		assert.True(t, len(path) < MaxUnixPathLen, "default path %q len=%d must fit sun_path", path, len(path))
	case "linux":
		assert.Equal(t, "/run/snyk/"+SocketFileName, path)
	case "darwin":
		assert.Equal(t, "/var/run/snyk/"+SocketFileName, path)
	}
}

func TestListenDial_HTTPRoundTrip(t *testing.T) {
	socketPath := shortSocketPath(t)

	listener, err := Listen(socketPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	serveAsync(t, listener)
	waitForSocket(t, socketPath)

	ctx := context.Background()

	t.Run("client route", func(t *testing.T) {
		resp, err := Get(ctx, socketPath, "/profiles/default/oauth/client_credentials/client")
		require.NoError(t, err)
		defer resp.Body.Close()

		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, SpikeDaemonVersion, resp.Header.Get(DaemonVersionHeader))
		body := decodeJSON(t, resp.Body)
		assert.Equal(t, "spike-client-id", body["client_id"])
		assert.Equal(t, "https://api.snyk.io", body["api_url"])
		assert.Equal(t, "default", body["profile"])
	})

	t.Run("assertion route", func(t *testing.T) {
		resp, err := Get(ctx, socketPath, "/profiles/default/oauth/client_credentials/assertion")
		require.NoError(t, err)
		defer resp.Body.Close()

		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, SpikeDaemonVersion, resp.Header.Get(DaemonVersionHeader))
		assert.Equal(t, "no-store", resp.Header.Get("Cache-Control"))
		body := decodeJSON(t, resp.Body)
		assert.Equal(t, "urn:ietf:params:oauth:client-assertion-type:jwt-bearer", body["assertion_type"])
		assert.Equal(t, "spike.dummy.assertion", body["assertion"])
	})
}

func TestListen_RemovesStaleSocketFile(t *testing.T) {
	socketPath := shortSocketPath(t)

	// Leave a non-listening leftover at the path (Windows AF_UNIX leftovers are files).
	require.NoError(t, os.WriteFile(socketPath, []byte("stale"), 0o666))

	listener, err := Listen(socketPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	serveAsync(t, listener)
	waitForSocket(t, socketPath)

	resp, err := Get(context.Background(), socketPath, "/profiles/default/oauth/client_credentials/client")
	require.NoError(t, err)
	defer resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestListen_RefusesWhenAnotherDaemonListens(t *testing.T) {
	socketPath := shortSocketPath(t)

	first, err := Listen(socketPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = first.Close() })
	serveAsync(t, first)
	waitForSocket(t, socketPath)

	_, err = Listen(socketPath)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "another daemon is listening")
}

func TestListen_LongSocketPath(t *testing.T) {
	dir := t.TempDir()
	// Build a path at or over sun_path (108 bytes including NUL → 107 usable).
	base := filepath.Join(dir, strings.Repeat("p", 200))
	require.NoError(t, os.MkdirAll(base, 0o755))
	longPath := filepath.Join(base, SocketFileName)
	t.Logf("long socket path len=%d path=%q", len(longPath), longPath)
	require.GreaterOrEqual(t, len(longPath), MaxUnixPathLen)

	_, err := Listen(longPath)
	require.Error(t, err, "AF_UNIX sun_path is %d bytes including NUL; longer paths must fail", MaxUnixPathLen)
	t.Logf("long path error: %v", err)
}

func TestDefaultPathUnderProgramData_WindowsShape(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("ProgramData default is Windows-specific")
	}
	t.Setenv("ProgramData", `D:\CustomProgramData`)
	assert.Equal(t, `D:\CustomProgramData\Snyk\`+SocketFileName, DefaultSocketPath())
}

func TestListen_UnderProgramDataEnv(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("exercises %ProgramData% layout on Windows")
	}
	root := t.TempDir()
	t.Setenv("ProgramData", root)

	socketPath := DefaultSocketPath()
	require.True(t, strings.HasPrefix(socketPath, root))

	listener, err := Listen(socketPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	serveAsync(t, listener)
	waitForSocket(t, socketPath)

	resp, err := Get(context.Background(), socketPath, "/profiles/default/oauth/client_credentials/client")
	require.NoError(t, err)
	defer resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
}

func TestSameUserDifferentProcess_HTTPRoundTrip(t *testing.T) {
	// Cross-user needs a second OS account; CI usually has one user.
	// This covers a separate connection as the same user (raw HTTP client).
	socketPath := shortSocketPath(t)
	listener, err := Listen(socketPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	serveAsync(t, listener)
	waitForSocket(t, socketPath)

	conn, err := net.DialTimeout("unix", socketPath, 2*time.Second)
	require.NoError(t, err)
	defer conn.Close()

	req := "GET /profiles/default/oauth/client_credentials/client HTTP/1.1\r\nHost: unix\r\nConnection: close\r\n\r\n"
	_, err = io.WriteString(conn, req)
	require.NoError(t, err)

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	require.NoError(t, err)
	raw := string(buf[:n])
	assert.Contains(t, raw, "HTTP/1.1 200")
	// net/http canonicalizes header names (X-Snyk-Daemon-Version).
	assert.Contains(t, strings.ToLower(raw), strings.ToLower(DaemonVersionHeader)+": "+SpikeDaemonVersion)
}

func serveAsync(t *testing.T, listener net.Listener) {
	t.Helper()
	errCh := make(chan error, 1)
	go func() { errCh <- Serve(listener) }()
	t.Cleanup(func() {
		_ = listener.Close()
		select {
		case err := <-errCh:
			if err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, http.ErrServerClosed) {
				t.Logf("Serve ended: %v", err)
			}
		case <-time.After(2 * time.Second):
		}
	})
}

func shortSocketPath(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	// Keep under sun_path; TempDir on Windows can be long — shorten if needed.
	path := filepath.Join(dir, "s.sock")
	if len(path) >= MaxUnixPathLen {
		// t.Name can contain slashes; flatten and cap so the socket path fits.
		name := "gafuds" + strings.ReplaceAll(t.Name(), "/", "_")
		if len(name) > 40 {
			name = name[:40]
		}
		short := filepath.Join(os.TempDir(), name)
		require.NoError(t, os.MkdirAll(short, 0o755))
		t.Cleanup(func() { _ = os.RemoveAll(short) })
		path = filepath.Join(short, "s.sock")
	}
	require.Less(t, len(path), MaxUnixPathLen, path)
	return path
}

func waitForSocket(t *testing.T, socketPath string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("unix", socketPath, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("socket %s did not accept connections in time", socketPath)
}

func decodeJSON(t *testing.T, r io.Reader) map[string]string {
	t.Helper()
	var body map[string]string
	require.NoError(t, json.NewDecoder(r).Decode(&body))
	return body
}
