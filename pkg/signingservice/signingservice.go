// Package signingservice runs the machine credential signing daemon. The daemon holds a machine's key in a
// file that only the marker's owner can read, and answers client assertion requests over a Unix socket. The
// client side is in pkg/auth.
//
// A host runs the daemon by registering Init with its engine, which adds the hidden `signing-service start` command.
// The daemon uses the compiled-in socket, key file and marker paths unless a service directory is given with
// WithDirectory. The workflow reads that directory from an internal configuration key, and no other configuration or
// environment reaches the daemon. Run is the exported entry point for a Go caller without an engine. The package is
// experimental and is available on Linux and macOS only. Elsewhere Run returns an error that wraps errors.ErrUnsupported.
package signingservice

// Option configures Run.
type Option func(*options)

// options are the settings Run resolves from its options.
type options struct {
	directory string
}

// newOptions applies opts in order to the defaults.
func newOptions(opts ...Option) options {
	var o options
	for _, opt := range opts {
		opt(&o)
	}
	return o
}

// WithDirectory runs the daemon with the files under dir, instead of the compiled-in paths. dir must be an absolute
// path, and the files are at fixed names under it; their layout is an implementation detail. An empty dir keeps the
// compiled-in paths.
//
// The directory is a location, not an identity. The daemon still checks that it runs as the owner of the marker under
// dir, and every other startup check applies to the files under dir. The value must come from the daemon's own
// configuration, such as its unit file or launchd plist, which root controls. A user's environment must not set it.
func WithDirectory(dir string) Option {
	return func(o *options) { o.directory = dir }
}
