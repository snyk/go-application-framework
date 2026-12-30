//go:build linux || darwin

package signingd

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/snyk/go-application-framework/internal/fileowner"
)

const (
	socketDirMode = 0o755
	// socketMode lets clients run as other users. The client verifies the daemon by the owner of the
	// marker and the peer uid, not by the socket mode.
	socketMode = 0o666
)

// Listen prepares socketPath and binds a Unix listener on it, for a daemon running as euid. An existing
// socket directory must be a directory owned by euid and not writable by group or world; a missing one is
// created with mode 0755 (the umask is not applied). A socket left by an earlier run is removed only if
// euid owns it. Anything else at the path is an error. The listener removes the socket when it is closed.
func Listen(socketPath string, euid uint32) (net.Listener, error) {
	return listen(socketPath, euid, net.DialTimeout)
}

// dialFunc is net.DialTimeout. Tests inject one to set the result of the stale-socket dial.
type dialFunc func(network, address string, timeout time.Duration) (net.Conn, error)

func listen(socketPath string, euid uint32, dial dialFunc) (net.Listener, error) {
	if err := prepareSocketDir(filepath.Dir(socketPath), euid); err != nil {
		return nil, err
	}
	if err := removeStaleSocket(socketPath, euid, dial); err != nil {
		return nil, err
	}
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("listening on the socket: %w", err)
	}
	if err = os.Chmod(socketPath, socketMode); err != nil {
		_ = listener.Close()
		return nil, fmt.Errorf("setting the socket mode: %w", err)
	}
	return listener, nil
}

func prepareSocketDir(dir string, euid uint32) error {
	info, err := os.Lstat(dir)
	switch {
	case err == nil:
		if !info.IsDir() {
			return errors.New("the socket directory is not a directory")
		}
		owner, ok := fileowner.Owner(info)
		if !ok || owner != euid {
			return errors.New("the socket directory is not owned by the daemon's user")
		}
		if info.Mode().Perm()&0o022 != 0 {
			return errors.New("the socket directory is group or world writable")
		}
		return nil
	case errors.Is(err, fs.ErrNotExist):
		if err = os.Mkdir(dir, socketDirMode); err != nil {
			return fmt.Errorf("creating the socket directory: %w", err)
		}
		// Mkdir applies the umask, so the mode is set explicitly.
		if err = os.Chmod(dir, socketDirMode); err != nil {
			return fmt.Errorf("setting the socket directory mode: %w", err)
		}
		return nil
	default:
		return fmt.Errorf("checking the socket directory: %w", err)
	}
}

func removeStaleSocket(path string, euid uint32, dial dialFunc) error {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("checking the socket path: %w", err)
	}
	if info.Mode().Type() != fs.ModeSocket {
		return errors.New("the socket path is occupied by something that is not a socket")
	}
	owner, ok := fileowner.Owner(info)
	if !ok || owner != euid {
		return errors.New("the stale socket is not owned by the daemon's user")
	}
	// A socket that accepts a connection belongs to a live daemon. Removing it would take that daemon's
	// path away, and its listener would unlink the next daemon's socket when it closes.
	// Only a refused connection or a missing socket shows that nothing listens there. A timeout may come from a
	// live daemon that is busy, so it keeps the socket, as does any other dial error.
	conn, dialErr := dial("unix", path, time.Second)
	if dialErr == nil {
		_ = conn.Close()
		return errors.New("another daemon is listening on the socket")
	}
	var netErr net.Error
	if errors.As(dialErr, &netErr) && netErr.Timeout() {
		return errors.New("the socket did not answer in time, so it is not removed")
	}
	if !errors.Is(dialErr, syscall.ECONNREFUSED) && !errors.Is(dialErr, fs.ErrNotExist) {
		return errors.New("the socket state is unknown, so it is not removed")
	}
	if err = os.Remove(path); err != nil {
		return fmt.Errorf("removing the stale socket: %w", err)
	}
	return nil
}
