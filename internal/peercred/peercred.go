//go:build linux || darwin

// Package peercred reads the uid of the process at the other end of a connected Unix socket, as the kernel
// reports it.
package peercred

import (
	"errors"
	"net"
)

// ErrNotUnix is returned when the connection is not a Unix socket, which the peer check requires.
var ErrNotUnix = errors.New("connection is not a unix socket")

// UID returns the uid of the process at the other end of conn, as the kernel reports it on the connected
// socket. The system call is per OS; see fdUID.
func UID(conn net.Conn) (uint32, error) {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return 0, ErrNotUnix
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var uid uint32
	var uidErr error
	if err = raw.Control(func(fd uintptr) {
		uid, uidErr = fdUID(fd)
	}); err != nil {
		return 0, err
	}
	return uid, uidErr
}
