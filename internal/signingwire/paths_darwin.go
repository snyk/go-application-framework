package signingwire

// The production paths on macOS. macOS has no /run, so the socket lives under /var/run, which is a symlink to
// /private/var/run. The marker and the key file are the same as on Linux. /etc is a symlink to /private/etc;
// the paths are used as written and the ancestors of a path are not walked, as on Linux.
const (
	// SocketPath is where the signing daemon listens. Clients look for it there.
	SocketPath = "/var/run/snyk/signing.v1.sock"
	// MarkerPath is the marker that makes a machine managed. Its owner is the uid the daemon must run as.
	MarkerPath = "/etc/snyk/managed"
	// KeyPath is the key file the daemon signs with. Only the daemon's uid may read it.
	KeyPath = "/etc/snyk/signing/key.json"
)
