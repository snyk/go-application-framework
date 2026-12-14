//go:build linux || darwin

package signingd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/snyk/go-application-framework/internal/signingwire"
)

// serveTimings bounds an exchange on a connection. The request frame must arrive within request; the whole
// exchange, reading and answering, must finish within exchange.
type serveTimings struct {
	request  time.Duration
	exchange time.Duration
}

var defaultTimings = serveTimings{request: time.Second, exchange: 5 * time.Second}

// maxConcurrentConns is the most connections Serve handles at once. A connection beyond it is closed at accept,
// before its request is read, so local callers cannot pile up handlers. Clients retry through their own
// deadline; the daemon does not queue.
const maxConcurrentConns = 64

// acceptBackoff is the fixed pause after a failed Accept that is not a shutdown, such as running out of
// file descriptors. The daemon retries after it instead of stopping.
const acceptBackoff = 50 * time.Millisecond

// Serve answers requests on listener until ctx is done or listener is closed. It closes listener when ctx
// is done and returns only after every in-flight exchange has finished. A failed Accept that is not a
// shutdown is retried after a fixed backoff; Serve does not stop for it. Each such failure is written to logw,
// one line per run of the same error text, so a permanent failure is visible without a line per retry. The
// text is the operating system's, never a request's. It does not check the peer: the client verifies the
// daemon, and the daemon answers any local caller for allowlisted audiences.
func Serve(ctx context.Context, listener net.Listener, store KeyStore, logw io.Writer) error {
	return serve(ctx, listener, store, defaultTimings, logw)
}

func serve(ctx context.Context, listener net.Listener, store KeyStore, timings serveTimings, logw io.Writer) error {
	if logw == nil {
		logw = io.Discard
	}
	closed := make(chan struct{})
	var inFlight sync.WaitGroup
	defer inFlight.Wait()
	defer close(closed)
	slots := make(chan struct{}, maxConcurrentConns)
	lastAcceptErr := ""

	go func() {
		select {
		case <-ctx.Done():
		case <-closed:
		}
		_ = listener.Close()
	}()

	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			if text := err.Error(); text != lastAcceptErr {
				lastAcceptErr = text
				_, _ = fmt.Fprintf(logw, "snyk signing service: accept failed: %s\n", text)
			}
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(acceptBackoff):
			}
			continue
		}
		select {
		case slots <- struct{}{}:
		default:
			_ = conn.Close()
			continue
		}
		inFlight.Add(1)
		go func() {
			defer inFlight.Done()
			defer func() { <-slots }()
			serveConn(ctx, conn, store, timings)
		}()
	}
}

// serveConn handles one exchange. A frame that is oversize or cut short gets no response.
func serveConn(ctx context.Context, conn net.Conn, store KeyStore, timings serveTimings) {
	defer func() { _ = conn.Close() }()
	now := time.Now()
	// Nothing is served without deadlines, so a connection whose deadlines cannot be set is dropped.
	if err := conn.SetDeadline(now.Add(timings.exchange)); err != nil {
		return
	}
	if err := conn.SetReadDeadline(now.Add(timings.request)); err != nil {
		return
	}

	payload, err := signingwire.ReadFrame(conn)
	if err != nil {
		return
	}
	data, err := json.Marshal(answer(ctx, store, payload))
	if err != nil {
		return
	}
	// A failed write leaves nothing to send: the deferred close ends the exchange.
	if err := signingwire.WriteFrame(conn, data); err != nil {
		return
	}
}
