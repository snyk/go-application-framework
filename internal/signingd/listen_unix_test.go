//go:build linux || darwin

package signingd

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/machinesourcetest"
)

// The stale-socket check dials the socket. Only a refused connection or a missing socket shows that nothing
// listens there. Any other dial result, including a timeout, keeps the socket: a timed-out daemon may be alive.
func TestListen_StaleSocketRemovalFollowsTheDialResult(t *testing.T) {
	timeoutErr := &net.OpError{Op: "dial", Net: "unix", Err: os.ErrDeadlineExceeded}
	tests := []struct {
		name        string
		dialErr     error
		wantRemoved bool
	}{
		{name: "connection refused: stale, removed", dialErr: &net.OpError{Op: "dial", Net: "unix", Err: syscall.ECONNREFUSED}, wantRemoved: true},
		{name: "socket missing: removed", dialErr: &net.OpError{Op: "dial", Net: "unix", Err: syscall.ENOENT}, wantRemoved: true},
		{name: "dial timeout: a daemon may be alive, kept", dialErr: timeoutErr, wantRemoved: false},
		{name: "other dial error: unknown, kept", dialErr: &net.OpError{Op: "dial", Net: "unix", Err: syscall.EAGAIN}, wantRemoved: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := filepath.Join(machinesourcetest.ShortDir(t), "run")
			require.NoError(t, os.Mkdir(dir, 0o755))
			socket := machinesourcetest.SocketPath(t, dir, "signing.sock")
			makeStaleSocket(t, socket)
			dial := func(string, string, time.Duration) (net.Conn, error) { return nil, tt.dialErr }

			listener, err := listen(socket, testUID(), dial)
			if listener != nil {
				defer func() { _ = listener.Close() }()
			}

			_, statErr := os.Lstat(socket)
			if tt.wantRemoved {
				require.NoError(t, err)
				assert.NotNil(t, listener)
				return
			}
			assert.Error(t, err)
			assert.Nil(t, listener)
			assert.NoError(t, statErr, "the socket must be kept when its state is not known to be stale")
			assert.False(t, errors.Is(err, syscall.ECONNREFUSED))
		})
	}
}
