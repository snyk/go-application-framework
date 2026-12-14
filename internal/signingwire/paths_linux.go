//go:build linux

package signingwire

// The compiled-in production paths on Linux. Enrolment tooling writes the key file and the marker onto fleets,
// so a change to any of them is a change to the frozen contract; the tests pin their values.
const (
	defaultSocketPath = "/run/snyk/signing.v1.sock"
	defaultMarkerPath = "/etc/snyk/managed"
	defaultKeyPath    = "/etc/snyk/signing/key.json"

	// socketPathLimit is the size of sockaddr_un.sun_path on Linux, the terminating NUL included. A socket path
	// must be shorter than it.
	socketPathLimit = 108

	// serviceDirectorySupported reports whether a service directory can be used on this platform.
	serviceDirectorySupported = true
)
