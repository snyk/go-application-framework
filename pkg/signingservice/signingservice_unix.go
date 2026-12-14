//go:build linux || darwin

package signingservice

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"

	"github.com/snyk/go-application-framework/internal/signingd"
	"github.com/snyk/go-application-framework/internal/signingwire"
)

// settings are the paths, the effective uid and the output of one run. Run uses the compiled-in values; tests
// build their own.
type settings struct {
	socketPath string
	keyPath    string
	markerPath string
	euid       uint32
	// listen binds the socket. It is the daemon's own listener in production.
	listen func(socketPath string, euid uint32) (net.Listener, error)
	// stderr receives the one line the daemon prints when it starts listening, and accept failures, one line per
	// distinct text.
	stderr io.Writer
}

// Run serves the signing daemon on the compiled-in socket, with the compiled-in key file and marker, or on the files
// under the directory given with WithDirectory. It returns when ctx is done, and returns an error when the directory
// cannot be used, the daemon cannot start, or the listener fails. The error text names a path or an operating system
// error and never contains key material; the caller prints it.
//
// Run does not install signal handlers. A host that stops the daemon on SIGINT or SIGTERM passes a context
// that is canceled by those signals, for example one from signal.NotifyContext.
//
// The daemon refuses to start unless the process runs as the owner of the managed marker, the key directory is
// owned by that user or by root and not writable by others, and the key file is mode 0600, owned by that user, and
// loads. On a successful start it prints exactly one line to stderr.
func Run(ctx context.Context, opts ...Option) error {
	locations, err := signingwire.Resolve(newOptions(opts...).directory)
	if err != nil {
		return err
	}
	return run(ctx, settings{
		socketPath: locations.Socket,
		keyPath:    locations.Key,
		markerPath: locations.Marker,
		euid:       uint32(os.Geteuid()),
		listen:     signingd.Listen,
		stderr:     os.Stderr,
	})
}

// run checks the daemon's files, binds the socket, prints the listening line, and serves until ctx is done.
// The socket is removed when the listener closes.
func run(ctx context.Context, s settings) error {
	if err := signingd.CheckStartup(ctx, s.markerPath, s.keyPath, s.euid); err != nil {
		return err
	}
	listener, err := s.listen(s.socketPath, s.euid)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(s.stderr, "snyk signing service: listening on %s\n", s.socketPath)
	return signingd.Serve(ctx, listener, signingd.NewFileStore(s.keyPath, s.euid), s.stderr)
}
