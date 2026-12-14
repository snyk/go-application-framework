package signingwire

// The production paths, compiled in and not configurable. Enrolment tooling writes the key file and the marker
// onto fleets, so a change to any of them is a change to the frozen contract; the tests pin their values.
const (
	// SocketPath is where the signing daemon listens. Clients look for it there. The version in the name is
	// the compatibility version of the protocol.
	SocketPath = "/run/snyk/signing.v1.sock"
	// MarkerPath is the marker that makes a machine managed. Its owner is the uid the daemon must run as, and
	// the client trusts the daemon only when its peer has that uid.
	MarkerPath = "/etc/snyk/managed"
	// KeyPath is the key file the daemon signs with. Only the daemon's uid may read it.
	KeyPath = "/etc/snyk/signing/key.json"
)
