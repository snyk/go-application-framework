// Package wslbridge is a SPIKE (EE-4315) Linux-side launcher that starts the
// Windows spike-uds-bridge helper through WSL interop and reads its stdout.
//
// Not production. Do not ship.
package wslbridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// EnvHelperPath is the environment variable that names the Windows helper .exe
// (a Windows path such as C:\...\spike-uds-bridge.exe). Preferred over search.
const EnvHelperPath = "SNYK_SPIKE_UDS_BRIDGE_EXE"

// TokenPackage is the JSON line the Windows helper prints on success.
type TokenPackage struct {
	AccessToken    string `json:"access_token"`
	Expiry         string `json:"expiry"`
	APIURL         string `json:"api_url"`
	DaemonVersion  string `json:"daemon_version"`
	Profile        string `json:"profile"`
	WindowsUser    string `json:"windows_user"`
	WindowsUID     string `json:"windows_uid"`
	LatencyMS      int64  `json:"latency_ms"`
	SocketPath     string `json:"socket_path"`
	HelperIdentity string `json:"helper_identity"`
}

// ErrInteropDisabled means WSL cannot launch Windows binaries.
var ErrInteropDisabled = errors.New("WSL interop appears disabled")

// ResolveHelper returns the Windows path of the spike helper.
// Order: SNYK_SPIKE_UDS_BRIDGE_EXE, then candidate paths under /mnt/c.
func ResolveHelper(candidates ...string) (string, error) {
	if v := strings.TrimSpace(os.Getenv(EnvHelperPath)); v != "" {
		return v, nil
	}
	for _, c := range candidates {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if lookWindowsExe(c) {
			return toWindowsPath(c), nil
		}
	}
	return "", fmt.Errorf("helper not found: set %s to the Windows path of spike-uds-bridge.exe", EnvHelperPath)
}

func lookWindowsExe(path string) bool {
	// Accept a Windows path (C:\...) or a /mnt/<drive>/... path that exists.
	if len(path) >= 3 && path[1] == ':' {
		mnt, ok := windowsToMount(path)
		if !ok {
			return false
		}
		info, err := os.Stat(mnt)
		return err == nil && !info.IsDir()
	}
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func toWindowsPath(path string) string {
	if len(path) >= 3 && path[1] == ':' {
		return path
	}
	if strings.HasPrefix(path, "/mnt/") && len(path) > 6 {
		drive := strings.ToUpper(string(path[5]))
		rest := strings.ReplaceAll(path[6:], "/", `\`)
		return drive + ":" + rest
	}
	return path
}

func windowsToMount(windowsPath string) (string, bool) {
	if len(windowsPath) < 3 || windowsPath[1] != ':' {
		return "", false
	}
	drive := strings.ToLower(string(windowsPath[0]))
	// Backslashes are not filepath.Separator on Linux, so replace explicitly.
	rest := strings.ReplaceAll(windowsPath[2:], `\`, "/")
	return "/mnt/" + drive + rest, true
}

// LaunchOptions configures a helper invocation.
type LaunchOptions struct {
	HelperPath    string
	SocketPath    string // Windows path for the daemon socket; empty → helper default
	Profile       string
	ExpectVersion string
	WhoamiOnly    bool
	Timeout       time.Duration
}

// Launch runs the Windows helper via WSL interop and returns its stdout JSON.
func Launch(ctx context.Context, opt LaunchOptions) (TokenPackage, string, error) {
	if opt.Timeout <= 0 {
		opt.Timeout = 15 * time.Second
	}
	if opt.Profile == "" {
		opt.Profile = "default"
	}
	helper, err := ResolveHelper(opt.HelperPath)
	if err != nil {
		return TokenPackage{}, "", err
	}

	args := []string{helper}
	if opt.WhoamiOnly {
		args = append(args, "-whoami")
	} else {
		if opt.SocketPath != "" {
			args = append(args, "-socket", opt.SocketPath)
		}
		args = append(args, "-profile", opt.Profile)
		if opt.ExpectVersion != "" {
			args = append(args, "-expect-version", opt.ExpectVersion)
		}
	}

	ctx, cancel := context.WithTimeout(ctx, opt.Timeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()
	outText := strings.TrimSpace(stdout.String())
	errText := strings.TrimSpace(stderr.String())

	if runErr != nil {
		if isInteropFailure(runErr, errText) {
			return TokenPackage{}, errText, fmt.Errorf("%w: %w (%s)", ErrInteropDisabled, runErr, errText)
		}
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return TokenPackage{}, errText, fmt.Errorf("helper timed out: %w", ctx.Err())
		}
		return TokenPackage{}, errText, fmt.Errorf("helper exited: %w; stderr=%s; stdout=%s", runErr, errText, outText)
	}

	var pkg TokenPackage
	if err = json.Unmarshal([]byte(outText), &pkg); err != nil {
		return TokenPackage{}, errText, fmt.Errorf("decoding helper stdout %q: %w", outText, err)
	}
	return pkg, errText, nil
}

func isInteropFailure(err error, stderr string) bool {
	msg := strings.ToLower(err.Error() + " " + stderr)
	for _, needle := range []string{
		"wsl interop",
		"interop disabled",
		"binfmt",
		"exec format error",
		"no such file or directory", // common when binfmt won't run .exe
		"cannot execute binary file",
	} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}

// InteropEnabled reports whether WSL interop binfmt entries look present.
func InteropEnabled() bool {
	for _, p := range []string{
		"/proc/sys/fs/binfmt_misc/WSLInterop",
		"/proc/sys/fs/binfmt_misc/WSLInterop-late",
	} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}
