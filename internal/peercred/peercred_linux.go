package peercred

import "golang.org/x/sys/unix"

// fdUID returns the uid of the peer of the connected socket fd, with SO_PEERCRED.
func fdUID(fd uintptr) (uint32, error) {
	cred, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil {
		return 0, err
	}
	return cred.Uid, nil
}
