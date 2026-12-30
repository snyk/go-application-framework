package udshttp

import (
	"os"
	"path/filepath"
	"runtime"
)

// SocketFileName is the pitch's proposed socket basename (daemon.v1.sock).
const SocketFileName = "daemon.v1.sock"

// DefaultSocketPath returns the spike's recommended default socket path for
// the current OS. These are recommendations for the pitch, not product config.
//
//	Windows: %ProgramData%\Snyk\daemon.v1.sock
//	Linux:   /run/snyk/daemon.v1.sock
//	macOS:   /var/run/snyk/daemon.v1.sock
//	other:   empty
func DefaultSocketPath() string {
	switch runtime.GOOS {
	case "windows":
		base := os.Getenv("ProgramData")
		if base == "" {
			base = `C:\ProgramData`
		}
		return filepath.Join(base, "Snyk", SocketFileName)
	case "linux":
		return "/run/snyk/" + SocketFileName
	case "darwin":
		return "/var/run/snyk/" + SocketFileName
	default:
		return ""
	}
}

// MaxUnixPathLen is the sockaddr_un sun_path size including the NUL
// terminator (afunix.h / Linux). Paths of this length or longer fail to bind.
const MaxUnixPathLen = 108
