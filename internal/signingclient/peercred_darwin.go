package signingclient

import "golang.org/x/sys/unix"

// fdPeerUID returns the uid of the peer of the connected socket fd, with LOCAL_PEERCRED. Only the uid is used;
// the xucred carries no pid, so none is read.
func fdPeerUID(fd uintptr) (uint32, error) {
	cred, err := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	if err != nil {
		return 0, err
	}
	return cred.Uid, nil
}
