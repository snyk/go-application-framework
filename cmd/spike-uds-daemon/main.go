// Command spike-uds-daemon is a SPIKE (EE-4315) stub daemon that serves the
// pitch HTTP routes over a local Unix domain socket. Used with spike-uds-bridge.
//
// Not production. Do not ship.
package main

import (
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/snyk/go-application-framework/internal/spike/udshttp"
)

func main() {
	socket := flag.String("socket", "", "Unix socket path (default: spike DefaultSocketPath)")
	flag.Parse()

	socketPath := *socket
	if socketPath == "" {
		socketPath = udshttp.DefaultSocketPath()
	}

	listener, err := udshttp.Listen(socketPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "spike-uds-daemon listen: %v\n", err)
		os.Exit(1)
	}
	defer listener.Close()

	fmt.Fprintf(os.Stderr, "spike-uds-daemon listening on %s\n", socketPath)

	errCh := make(chan error, 1)
	go func() { errCh <- udshttp.Serve(listener) }()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	select {
	case sig := <-sigCh:
		fmt.Fprintf(os.Stderr, "spike-uds-daemon stopping on %v\n", sig)
		_ = listener.Close()
	case err := <-errCh:
		if err != nil {
			fmt.Fprintf(os.Stderr, "spike-uds-daemon serve: %v\n", err)
			os.Exit(1)
		}
	}
}
