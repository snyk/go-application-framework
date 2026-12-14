package signingwire

// The compiled-in production paths on macOS. macOS has no /run, so the socket lives under /var/run, which is a
// symlink to /private/var/run. The marker and the key file are the same as on Linux. /etc is a symlink to
// /private/etc; the paths are used as written and the ancestors of a path are not walked, as on Linux.
const (
	defaultSocketPath = "/var/run/snyk/signing.v1.sock"
	defaultMarkerPath = "/etc/snyk/managed"
	defaultKeyPath    = "/etc/snyk/signing/key.json"

	// socketPathLimit is the size of sockaddr_un.sun_path on macOS, the terminating NUL included. A socket path
	// must be shorter than it. It is smaller than on Linux, so a directory that fits here fits there too.
	socketPathLimit = 104

	// serviceDirectorySupported reports whether a service directory can be used on this platform.
	serviceDirectorySupported = true
)
