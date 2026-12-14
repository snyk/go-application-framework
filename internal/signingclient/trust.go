//go:build linux || darwin

package signingclient

import (
	"io/fs"
	"net"
	"os"
	"path/filepath"
)

// groupOrWorldWrite is the set of permission bits that let someone other than the owner change a file.
const groupOrWorldWrite fs.FileMode = 0o022

// rootUID owns the directories that a system creates, so a directory owned by root is trusted as well as one
// owned by the marker's owner.
const rootUID = 0

// checkTrust decides, before anything is sent, whether the daemon on conn may be trusted. The daemon
// must run as the owner of the marker: its uid is read from the connected socket, so the check is about
// the process that is listening, not about a path that could be replaced. The marker, its directory and
// the socket's directory must not be writable by group or world, and the two directories must be owned by
// the marker's owner or by root. The check walks no further up the tree: the directories' ancestors, such as
// /etc and /run, are not checked. Every failure is a fixed reason.
func (c *Client) checkTrust(conn net.Conn) error {
	markerInfo, err := os.Lstat(c.cfg.MarkerPath)
	if err != nil {
		return unavailable("marker cannot be checked")
	}
	if !markerInfo.Mode().IsRegular() {
		return unavailable("marker is not a regular file")
	}
	if markerInfo.Mode().Perm()&groupOrWorldWrite != 0 {
		return unavailable("marker is group or world writable")
	}
	markerDirInfo, err := os.Lstat(filepath.Dir(c.cfg.MarkerPath))
	if err != nil {
		return unavailable("marker directory cannot be checked")
	}
	if markerDirInfo.Mode().Perm()&groupOrWorldWrite != 0 {
		return unavailable("marker directory is group or world writable")
	}
	socketDirInfo, err := os.Lstat(filepath.Dir(c.cfg.SocketPath))
	if err != nil {
		return unavailable("socket directory cannot be checked")
	}
	if socketDirInfo.Mode().Perm()&groupOrWorldWrite != 0 {
		return unavailable("socket directory is group or world writable")
	}

	owner, ok := c.cfg.ownerOf(markerInfo)
	if !ok {
		return unavailable("marker owner cannot be read")
	}
	if !c.ownedByMarkerOwnerOrRoot(markerDirInfo, owner) {
		return unavailable("marker directory is not owned by the marker owner or root")
	}
	if !c.ownedByMarkerOwnerOrRoot(socketDirInfo, owner) {
		return unavailable("socket directory is not owned by the marker owner or root")
	}
	peer, err := peerUID(conn)
	if err != nil || peer != owner {
		return unavailable("socket peer is not trusted")
	}
	return nil
}

// ownedByMarkerOwnerOrRoot reports whether the directory described by info is owned by the marker's owner or
// by root. An owner that cannot be read is not trusted.
func (c *Client) ownedByMarkerOwnerOrRoot(info fs.FileInfo, markerOwner uint32) bool {
	owner, ok := c.cfg.ownerOf(info)
	return ok && (owner == markerOwner || owner == rootUID)
}

// peerUID returns the uid of the process at the other end of conn, as the kernel reports it on the
// connected socket. The system call is per OS; see fdPeerUID.
func peerUID(conn net.Conn) (uint32, error) {
	unixConn, ok := conn.(*net.UnixConn)
	if !ok {
		return 0, errNotUnix
	}
	raw, err := unixConn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var uid uint32
	var uidErr error
	if err = raw.Control(func(fd uintptr) {
		uid, uidErr = fdPeerUID(fd)
	}); err != nil {
		return 0, err
	}
	return uid, uidErr
}
