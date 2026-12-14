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

	"github.com/snyk/go-application-framework/internal/peercred"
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

// defaultMaxConnsPerUID is the most connections Serve handles at once for one peer uid, inside
// maxConcurrentConns. The socket is open to every local user, so without it one user could hold every slot.
const defaultMaxConnsPerUID = 8

// acceptBackoff is the fixed pause after a failed Accept that is not a shutdown, such as running out of
// file descriptors. The daemon retries after it instead of stopping.
const acceptBackoff = 50 * time.Millisecond

// ServeOption changes how Serve behaves.
type ServeOption func(*serveSettings)

type serveSettings struct {
	maxPerUID int
	peerUID   func(net.Conn) (uint32, error)
}

// WithMaxConnsPerUID sets the most connections handled at once for one peer uid. Values below one are ignored.
// The total stays capped at maxConcurrentConns.
func WithMaxConnsPerUID(n int) ServeOption {
	return func(s *serveSettings) {
		if n >= 1 {
			s.maxPerUID = n
		}
	}
}

// Serve answers requests on listener until ctx is done or listener is closed. It closes listener when ctx
// is done, cuts off connections that are waiting, and returns after every in-flight exchange has ended. A
// failed Accept that is not a shutdown is retried after a fixed backoff; Serve does not stop for it. Each such
// failure is written to logw, one line per run of the same error text, so a permanent failure is visible
// without a line per retry. The text is the operating system's, never a request's.
//
// The socket is open to every local user and the daemon answers any local caller for allowlisted audiences,
// because the client verifies the daemon. The peer uid is read only to share the connection slots fairly:
// each uid may hold a limited number of them.
func Serve(ctx context.Context, listener net.Listener, store KeyStore, logw io.Writer, opts ...ServeOption) error {
	return serve(ctx, listener, store, defaultTimings, logw, opts...)
}

// syncWriter serializes writes, because connection handlers and the accept loop all log.
type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

// connSet tracks the connections being served so shutdown can wake the ones that are blocked in a read.
type connSet struct {
	mu    sync.Mutex
	conns map[net.Conn]struct{}
	down  bool
}

func (c *connSet) add(conn net.Conn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conns == nil {
		c.conns = make(map[net.Conn]struct{})
	}
	c.conns[conn] = struct{}{}
	if c.down {
		wake(conn)
	}
}

func (c *connSet) remove(conn net.Conn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.conns, conn)
}

// expire makes every blocked read and write on a tracked connection return now, and does the same to
// connections added later.
func (c *connSet) expire() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.down = true
	for conn := range c.conns {
		wake(conn)
	}
}

// wake makes blocked reads and writes on conn return now. A connection that cannot be given a deadline is closed,
// which ends them as well.
func wake(conn net.Conn) {
	if err := conn.SetDeadline(time.Now()); err != nil {
		_ = conn.Close()
	}
}

func serve(ctx context.Context, listener net.Listener, store KeyStore, timings serveTimings, logw io.Writer, opts ...ServeOption) error {
	if logw == nil {
		logw = io.Discard
	}
	logw = &syncWriter{w: logw}
	settings := serveSettings{maxPerUID: defaultMaxConnsPerUID, peerUID: peercred.UID}
	for _, opt := range opts {
		opt(&settings)
	}
	closed := make(chan struct{})
	var inFlight sync.WaitGroup
	defer inFlight.Wait()
	defer close(closed)
	limiter := newConnLimiter(maxConcurrentConns, settings.maxPerUID)
	var tracked connSet
	lastAcceptErr := ""

	go func() {
		select {
		case <-ctx.Done():
			_ = listener.Close()
			tracked.expire()
		case <-closed:
			_ = listener.Close()
		}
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
		// The peer is read before a slot is taken, so a connection over its uid's cap never takes a global one.
		peer := peerKey{}
		if uid, uidErr := settings.peerUID(conn); uidErr == nil {
			peer = peerKey{uid: uid, known: true}
		}
		release, ok := limiter.acquire(peer)
		if !ok {
			_ = conn.Close()
			continue
		}
		tracked.add(conn)
		inFlight.Add(1)
		go func() {
			defer inFlight.Done()
			defer release()
			defer tracked.remove(conn)
			serveConn(ctx, conn, store, timings, logw)
		}()
	}
}

// panicLogLine is the whole log entry for a panic in the handler. It carries nothing from the request.
const panicLogLine = "snyk signing service: request handler panicked\n"

// serveConn handles one exchange. A frame that is oversize or cut short gets no response. The exchange is
// bounded by the exchange timeout even when the store does not honor its context, and a panic in the signing
// path ends this connection only.
func serveConn(ctx context.Context, conn net.Conn, store KeyStore, timings serveTimings, logw io.Writer) {
	defer func() { _ = conn.Close() }()
	defer func() {
		if recover() != nil {
			_, _ = fmt.Fprint(logw, panicLogLine)
		}
	}()
	now := time.Now()
	// Nothing is served without deadlines, so a connection whose deadlines cannot be set is dropped.
	if err := conn.SetDeadline(now.Add(timings.exchange)); err != nil {
		return
	}
	if err := conn.SetReadDeadline(now.Add(timings.request)); err != nil {
		return
	}
	// Shutdown may have expired this connection before the deadlines above replaced its deadline.
	if ctx.Err() != nil {
		return
	}

	payload, err := signingwire.ReadFrame(conn)
	if err != nil {
		return
	}
	exchangeCtx, cancel := context.WithTimeout(ctx, timings.exchange)
	defer cancel()
	response, ok := answerWithin(exchangeCtx, store, payload, logw)
	if !ok {
		return
	}
	data, err := json.Marshal(response)
	if err != nil {
		return
	}
	// A failed write leaves nothing to send: the deferred close ends the exchange.
	if err := signingwire.WriteFrame(conn, data); err != nil {
		return
	}
}

// answerWithin runs answer and gives up when ctx ends, even if the store is stuck in a call that ignores ctx.
// The abandoned call finishes on its own; the connection does not wait for it. ok is false when there is
// no response to send, because ctx ended or the handler panicked.
func answerWithin(ctx context.Context, store KeyStore, payload []byte, logw io.Writer) (response signingwire.Response, ok bool) {
	type outcome struct {
		response signingwire.Response
		ok       bool
	}
	done := make(chan outcome, 1)
	go func() {
		defer func() {
			if recover() != nil {
				_, _ = fmt.Fprint(logw, panicLogLine)
				done <- outcome{}
			}
		}()
		done <- outcome{response: answer(ctx, store, payload), ok: true}
	}()
	select {
	case result := <-done:
		return result.response, result.ok
	case <-ctx.Done():
		return signingwire.Response{}, false
	}
}
