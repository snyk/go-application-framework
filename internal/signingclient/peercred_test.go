//go:build linux || darwin

package signingclient

import (
	"net"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/machinesourcetest"
)

// peerUID must report the uid of the process on the other end, read from the connected socket. Both ends
// here are this test process, so both peers report its effective uid. This is the per-OS wrapper's contract
// on Linux (SO_PEERCRED) and macOS (LOCAL_PEERCRED); the macOS build is compile-checked only.
func TestPeerUID_ReportsTheUIDOfTheOtherEnd(t *testing.T) {
	dir := machinesourcetest.ShortDir(t)

	listener, err := net.Listen("unix", machinesourcetest.SocketPath(t, dir, "s.sock"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	client, err := net.Dial("unix", listener.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	server, err := listener.Accept()
	require.NoError(t, err)
	t.Cleanup(func() { _ = server.Close() })

	want := uint32(os.Geteuid())
	gotClient, err := peerUID(client)
	require.NoError(t, err)
	assert.Equal(t, want, gotClient, "the client's peer is this process")
	gotServer, err := peerUID(server)
	require.NoError(t, err)
	assert.Equal(t, want, gotServer, "the accepted connection's peer is this process")
}

// A connection that is not a Unix socket has no peer uid, so the caller refuses it.
func TestPeerUID_RefusesANonUnixConnection(t *testing.T) {
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })

	_, err := peerUID(a)

	assert.ErrorIs(t, err, errNotUnix)
}
