// Package signingservice runs the machine credential signing daemon. The daemon holds a machine's key in a
// file that only the marker's owner can read, and answers client assertion requests over a Unix socket. The
// client side is in pkg/auth.
//
// A host runs the daemon by registering Init with its engine, which adds the hidden `signing-service start` command.
// The daemon uses the compiled-in socket, key file and marker paths, and reads no configuration or environment of its
// own. Run is the exported entry point for a Go caller without an engine. The package is experimental and is available
// on Linux and macOS only. Elsewhere Run returns an error that wraps errors.ErrUnsupported.
package signingservice
