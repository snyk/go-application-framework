//go:build windows

package udshttp

import (
	"context"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestSocketACL_IcaclsCanRestrictAndRestore documents what Windows-side access
// control is possible on an AF_UNIX socket file: NTFS ACLs via icacls.
// os.Chmod is not meaningful for this on Windows.
func TestSocketACL_IcaclsCanRestrictAndRestore(t *testing.T) {
	socketPath := shortSocketPath(t)
	listener, err := Listen(socketPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	serveAsync(t, listener)
	waitForSocket(t, socketPath)

	before, err := exec.Command("icacls", socketPath).CombinedOutput()
	require.NoError(t, err, string(before))
	t.Logf("default ACL after listen:\n%s", before)

	// Deny Everyone read/write data — connecting to AF_UNIX needs FILE_READ_DATA/WRITE_DATA.
	out, err := exec.Command("icacls", socketPath, "/deny", "*S-1-1-0:(RD,WD)").CombinedOutput()
	require.NoError(t, err, string(out))
	t.Cleanup(func() {
		_, _ = exec.Command("icacls", socketPath, "/remove:d", "*S-1-1-0").CombinedOutput()
	})

	denied, err := exec.Command("icacls", socketPath).CombinedOutput()
	require.NoError(t, err)
	t.Logf("ACL after deny Everyone RD,WD:\n%s", denied)
	assert.Contains(t, strings.ToLower(string(denied)), "everyone")

	// Dial from this process may still succeed if the process token is also
	// Administrators / owner with residual rights. Record the outcome either way.
	conn, dialErr := net.DialTimeout("unix", socketPath, time.Second)
	if dialErr != nil {
		t.Logf("dial after deny Everyone: ERROR (expected if ACL binds connect): %v", dialErr)
	} else {
		_ = conn.Close()
		t.Log("dial after deny Everyone: SUCCEEDED (owner/admin rights still allow connect; ACL alone is not a full multi-user gate without stripping owner rights)")
	}

	_, _ = exec.Command("icacls", socketPath, "/remove:d", "*S-1-1-0").CombinedOutput()

	resp, err := Get(context.Background(), socketPath, "/profiles/default/oauth/client_credentials/client")
	require.NoError(t, err)
	defer resp.Body.Close()
	assert.Equal(t, 200, resp.StatusCode)
}
