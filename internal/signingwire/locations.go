package signingwire

import (
	"errors"
	"fmt"
	"path/filepath"
)

// ServiceDirConfigKey is the configuration key that names a signing service directory. The CLI reads it from
// the environment as INTERNAL_MACHINE_CREDENTIAL_SERVICE_DIR. It is internal: it has no stability contract, and
// the layout under the directory is an implementation detail that may change with the transport.
//
// The value is trusted only as a location, never as an identity. The client still trusts the daemon only when
// the peer runs as the owner of the marker under that directory. Whoever can set the client's environment can
// already set SNYK_TOKEN or SNYK_API, so the key adds no new capability to the client. The daemon reads the value
// from its unit file or launchd plist, which root controls, not from a user's environment.
const ServiceDirConfigKey = "internal_machine_credential_service_dir"

// Locations are the files of one signing service: the marker that makes a machine managed, the key file the
// daemon signs with, and the socket the daemon listens on.
type Locations struct {
	Marker string
	Key    string
	Socket string
}

// endpointName is the file name of the socket in a service directory. The version in the name is the
// compatibility version of the protocol, as in the compiled-in path.
const endpointName = "signing.v1.sock"

// errUnsupportedPlatform is returned for a service directory on a platform without a signing service.
var errUnsupportedPlatform = errors.New("a machine credential service directory is not supported on this platform")

// Resolve returns the files of the signing service. An empty dir gives the compiled-in per-OS paths, which are the
// frozen production contract. Any other dir must be an absolute path, and its files are at fixed names under it:
// dir/managed, dir/signing/key.json and dir/run/signing.v1.sock. Those names are not documented as a contract.
//
// Resolve returns an error for a relative directory, and for a directory whose socket path would not fit the
// socket address on this platform. Such a socket cannot be bound, so the error is reported here, at startup or
// detection, rather than as a bind failure.
func Resolve(dir string) (Locations, error) {
	if dir == "" {
		return Locations{Marker: defaultMarkerPath, Key: defaultKeyPath, Socket: defaultSocketPath}, nil
	}
	if !serviceDirectorySupported {
		return Locations{}, errUnsupportedPlatform
	}
	if !filepath.IsAbs(dir) {
		return Locations{}, errors.New("the directory must be an absolute path")
	}
	dir = filepath.Clean(dir)
	locations := Locations{
		Marker: filepath.Join(dir, "managed"),
		Key:    filepath.Join(dir, "signing", "key.json"),
		Socket: filepath.Join(dir, "run", endpointName),
	}
	if len(locations.Socket) >= socketPathLimit {
		return Locations{}, fmt.Errorf("the directory is too long: its socket path is %d bytes and this platform "+
			"allows at most %d", len(locations.Socket), socketPathLimit-1)
	}
	return locations, nil
}
