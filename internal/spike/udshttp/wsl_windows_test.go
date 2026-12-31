//go:build windows

package udshttp

import (
	"bytes"
	"fmt"
	"net"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestWSL_AvailabilityAndHostSocketReach documents whether this Windows runner
// has WSL and whether a Linux binary inside WSL can reach a Windows-side UDS.
// Hosted CI often has no WSL or only WSL1 without nested virt for WSL2.
func TestWSL_AvailabilityAndHostSocketReach(t *testing.T) {
	wslPath, err := exec.LookPath("wsl")
	if err != nil {
		t.Log("WSL binary not found on PATH — WSL interop unverified on this runner")
		t.Skip("wsl.exe not available")
	}
	t.Logf("wsl binary: %s", wslPath)

	versionOut, versionErr := exec.Command(wslPath, "--version").CombinedOutput()
	t.Logf("wsl --version (err=%v):\n%s", versionErr, versionOut)

	listOut, listErr := exec.Command(wslPath, "-l", "-v").CombinedOutput()
	// wsl -l -v often emits UTF-16 on Windows; normalize for logging.
	listText := decodeWSLOutput(listOut)
	t.Logf("wsl -l -v (err=%v):\n%s", listErr, listText)
	if listErr != nil {
		t.Log("wsl -l -v failed — treating WSL as unavailable on this runner")
		t.Skip("WSL list failed")
	}
	if strings.TrimSpace(listText) == "" || strings.Contains(strings.ToLower(listText), "no installed") {
		t.Skip("no WSL distributions installed")
	}

	hasWSL1, hasWSL2 := false, false
	for _, line := range strings.Split(listText, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		last := fields[len(fields)-1]
		switch last {
		case "1":
			hasWSL1 = true
		case "2":
			hasWSL2 = true
		}
	}
	t.Logf("detected WSL1=%v WSL2=%v", hasWSL1, hasWSL2)

	socketPath := shortSocketPath(t)
	listener, err := Listen(socketPath)
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	serveAsync(t, listener)
	waitForSocket(t, socketPath)

	// Translate Windows path to a /mnt/<drive>/... path for the guest.
	mntPath, ok := windowsPathToWSLMount(socketPath)
	if !ok {
		t.Logf("could not map %q to a /mnt path — skipping guest dial", socketPath)
		return
	}
	t.Logf("Windows socket %q → WSL path %q", socketPath, mntPath)

	// Probe from inside the default distro. AF_UNIX interop is documented for
	// WSL1 only; WSL2 is expected to fail (Microsoft: by design).
	script := fmt.Sprintf(
		`python3 - <<'PY'
import socket, sys
path = %q
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(2)
try:
    s.connect(path)
    print("CONNECT_OK")
except Exception as e:
    print("CONNECT_FAIL", type(e).__name__, e)
    sys.exit(2)
finally:
    s.close()
PY`, mntPath)

	cmd := exec.Command(wslPath, "-e", "bash", "-lc", script)
	out, guestErr := cmd.CombinedOutput()
	guestText := decodeWSLOutput(out)
	t.Logf("WSL guest dial (err=%v):\n%s", guestErr, guestText)

	switch {
	case guestErr == nil && strings.Contains(guestText, "CONNECT_OK"):
		t.Log("RESULT: WSL guest reached the Windows-side UDS (likely WSL1 interop)")
	case hasWSL2 && !hasWSL1:
		t.Log("RESULT: WSL2-only runner; guest did not reach Windows UDS (expected per Microsoft)")
		if guestErr == nil {
			t.Errorf("unexpected success on WSL2-only: %s", guestText)
		}
	default:
		t.Logf("RESULT: guest dial failed or mixed WSL versions; see log (hasWSL1=%v hasWSL2=%v)", hasWSL1, hasWSL2)
	}

	// Control: host can still dial.
	conn, err := net.DialTimeout("unix", socketPath, time.Second)
	require.NoError(t, err)
	_ = conn.Close()
}

func windowsPathToWSLMount(windowsPath string) (string, bool) {
	// C:\foo\bar → /mnt/c/foo/bar
	if len(windowsPath) < 3 || windowsPath[1] != ':' {
		return "", false
	}
	drive := strings.ToLower(string(windowsPath[0]))
	rest := filepath.ToSlash(windowsPath[2:])
	return "/mnt/" + drive + rest, true
}

func decodeWSLOutput(b []byte) string {
	if len(b) >= 2 && b[1] == 0 {
		// UTF-16LE heuristic
		var out strings.Builder
		for i := 0; i+1 < len(b); i += 2 {
			if b[i+1] == 0 {
				out.WriteByte(b[i])
			} else {
				return string(b)
			}
		}
		return out.String()
	}
	return string(bytes.ReplaceAll(b, []byte{'\x00'}, nil))
}

func TestWindowsVersion_AFUNIXPrerequisite(t *testing.T) {
	out, err := exec.Command("cmd", "/c", "ver").CombinedOutput()
	require.NoError(t, err)
	t.Logf("Windows version: %s", strings.TrimSpace(string(out)))
	// AF_UNIX requires Windows 10 build 17063+ (1803). Server 2022 satisfies this.
}
