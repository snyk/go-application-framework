// Package signingservice runs the machine credential signing daemon. The daemon holds a machine's key in a
// file that only the marker's owner can read, and answers client assertion requests over a Unix socket. The
// client side is in pkg/auth.
//
// The daemon is a process, not a workflow: a host starts it before it builds any workflow engine, and it has no
// command, configuration or environment of its own. Run is the only entry point. The package is experimental and
// is available on Linux and macOS only. Elsewhere Run returns an error that wraps errors.ErrUnsupported.
package signingservice
