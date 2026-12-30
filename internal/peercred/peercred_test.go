//go:build linux || darwin

package peercred

import (
	"net"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/machinesourcetest"
)

// UID must report the uid of the process on the other end, read from the connected socket. Both ends here are
// this test process, so both peers report its effective uid. This is the per-OS contract on Linux
// (SO_PEERCRED) and macOS (LOCAL_PEERCRED); the macOS build is compile-checked only.
func TestUID_ReportsTheUIDOfTheOtherEnd(t *testing.T) {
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
	gotClient, err := UID(client)
	require.NoError(t, err)
	assert.Equal(t, want, gotClient)
	gotServer, err := UID(server)
	require.NoError(t, err)
	assert.Equal(t, want, gotServer)
}

func TestUID_RefusesANonUnixConnection(t *testing.T) {
	a, b := net.Pipe()
	t.Cleanup(func() { _ = a.Close(); _ = b.Close() })

	_, err := UID(a)

	assert.ErrorIs(t, err, ErrNotUnix)
}
