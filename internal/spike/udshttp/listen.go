package udshttp

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"time"
)

// Listen prepares socketPath and binds a Unix domain socket listener.
// A leftover socket file from a previous run is removed when nothing appears
// to be listening on it. A live peer keeps the path (error).
func Listen(socketPath string) (net.Listener, error) {
	return listen(socketPath, net.DialTimeout)
}

type dialFunc func(network, address string, timeout time.Duration) (net.Conn, error)

func listen(socketPath string, dial dialFunc) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(socketPath), 0o755); err != nil {
		return nil, fmt.Errorf("creating the socket directory: %w", err)
	}
	if err := removeStaleSocket(socketPath, dial); err != nil {
		return nil, err
	}
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("listening on the socket: %w", err)
	}
	return listener, nil
}

func removeStaleSocket(path string, dial dialFunc) error {
	info, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("checking the socket path: %w", err)
	}
	// On Windows a leftover AF_UNIX endpoint is a regular file, not ModeSocket.
	if info.Mode().Type() != 0 && info.Mode().Type() != fs.ModeSocket {
		// Still try dial+remove for Windows regular-file leftovers below.
		if info.IsDir() {
			return errors.New("the socket path is occupied by a directory")
		}
	}

	conn, dialErr := dial("unix", path, time.Second)
	if dialErr == nil {
		_ = conn.Close()
		return errors.New("another daemon is listening on the socket")
	}
	var netErr net.Error
	if errors.As(dialErr, &netErr) && netErr.Timeout() {
		return errors.New("the socket did not answer in time, so it is not removed")
	}
	if err = os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("removing the stale socket: %w", err)
	}
	return nil
}
