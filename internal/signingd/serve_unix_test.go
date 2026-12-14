//go:build linux || darwin

package signingd

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/internal/machinesourcetest"
	"github.com/snyk/go-application-framework/internal/signingwire"
)

// flakyListener fails the first failures calls to Accept with a transient error, then delegates.
type flakyListener struct {
	net.Listener
	failures atomic.Int32
}

func (l *flakyListener) Accept() (net.Conn, error) {
	if l.failures.Add(-1) >= 0 {
		return nil, errors.New("accept: too many open files")
	}
	return l.Listener.Accept()
}

func TestServe_KeepsRunningAfterTransientAcceptErrors(t *testing.T) {
	socket := machinesourcetest.SocketPath(t, machinesourcetest.ShortDir(t), "s.sock")
	raw, err := net.Listen("unix", socket)
	require.NoError(t, err)
	flaky := &flakyListener{Listener: raw}
	flaky.failures.Store(3)

	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() {
		served <- Serve(ctx, flaky, fixedStore{credential: machinecredential.Credential{ClientID: "client-1", Key: machinesourcetest.NewKey(t)}, audiences: []string{allowedAudience}}, io.Discard)
	}()

	conn, err := net.Dial("unix", socket)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	require.NoError(t, signingwire.WriteFrame(conn, requestPayload(t, signingwire.Version, signingwire.OpSignClientAssertion, allowedAudience)))
	payload, err := signingwire.ReadFrame(conn)
	require.NoError(t, err, "the daemon must answer after transient accept errors")
	assert.Contains(t, string(payload), `"ok":true`)

	select {
	case err := <-served:
		require.Fail(t, "Serve returned on a transient error", "%v", err)
	default:
	}
	cancel()
	require.NoError(t, <-served)
}

func TestServe_ReturnsWhenTheListenerIsClosed(t *testing.T) {
	socket := machinesourcetest.SocketPath(t, machinesourcetest.ShortDir(t), "s.sock")
	listener, err := net.Listen("unix", socket)
	require.NoError(t, err)

	served := make(chan error, 1)
	go func() { served <- Serve(context.Background(), listener, fixedStore{}, io.Discard) }()
	require.NoError(t, listener.Close())

	select {
	case err := <-served:
		assert.NoError(t, err)
	case <-time.After(5 * time.Second):
		require.FailNow(t, "Serve did not return after its listener was closed")
	}
}

// pipeListener hands Serve the server ends of in-memory connections, one per Accept. It reports each accept
// on accepted, so a test knows the connection has reached Serve before it sends the next one.
type pipeListener struct {
	conns    chan net.Conn
	accepted chan struct{}
	done     chan struct{}
	once     sync.Once
}

func newPipeListener(capacity int) *pipeListener {
	return &pipeListener{conns: make(chan net.Conn), accepted: make(chan struct{}, capacity), done: make(chan struct{})}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conns:
		l.accepted <- struct{}{}
		return conn, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return pipeAddr{} }

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "pipe" }

// countingStore counts the requests the daemon asks it to load, and reports no credential.
type countingStore struct{ loads atomic.Int32 }

func (s *countingStore) Load(context.Context) (machinecredential.Credential, []string, error) {
	s.loads.Add(1)
	return machinecredential.Credential{}, nil, ErrNotEnrolled
}

// A client that connects and sends nothing is cut off by the request deadline, long before the exchange
// deadline. The test's own read deadline is longer than the request deadline and shorter than the exchange
// deadline, so the daemon closing the connection shows as end of stream, not as a timeout.
func TestServe_SilentClientIsCutOffByTheRequestDeadline(t *testing.T) {
	listener := newPipeListener(1)
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	timings := serveTimings{request: 50 * time.Millisecond, exchange: 10 * time.Second}
	go func() { served <- serve(ctx, listener, fixedStore{}, timings, io.Discard) }()

	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	listener.conns <- server
	<-listener.accepted
	require.NoError(t, client.SetReadDeadline(time.Now().Add(3*time.Second)))

	_, err := signingwire.ReadFrame(client)

	require.Error(t, err)
	var netErr net.Error
	assert.False(t, errors.As(err, &netErr) && netErr.Timeout(), "the daemon must close the silent connection, not leave it open: %v", err)
	cancel()
	require.NoError(t, <-served)
}

// The daemon serves at most maxConcurrentConns connections at once. Clients that send nothing hold the slots.
// A connection beyond the limit sends a complete request, which the daemon must not read: it closes that
// connection at accept, so the client's write fails and the store is never asked. Once the held connections
// close, their slots are released and a later request is served, so the total is more than the limit.
// Each step waits for Serve to accept the previous connection, so the order is deterministic and needs no
// sleep. Held connections keep a long exchange deadline, so no slot frees by timeout during the test.
func TestServe_ConnectionBeyondTheLimitIsClosedAndSlotsAreFreed(t *testing.T) {
	listener := newPipeListener(maxConcurrentConns + 3)
	store := &countingStore{}
	timings := serveTimings{request: 10 * time.Second, exchange: 10 * time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	// Each connection is a different user, so only the global cap is under test.
	var nextUID atomic.Uint32
	nextConn := func(server net.Conn) net.Conn { return &uidConn{Conn: server, uid: nextUID.Add(1)} }
	go func() { served <- serve(ctx, listener, store, timings, io.Discard, withPeerUID(peerUIDOfUIDConn)) }()

	held := make([]net.Conn, 0, maxConcurrentConns)
	for range maxConcurrentConns {
		client, server := net.Pipe()
		held = append(held, client)
		listener.conns <- nextConn(server)
		<-listener.accepted
	}

	extraClient, extraServer := net.Pipe()
	defer func() { _ = extraClient.Close() }()
	listener.conns <- nextConn(extraServer)
	<-listener.accepted
	request := requestPayload(t, signingwire.Version, signingwire.OpSignClientAssertion, allowedAudience)

	err := signingwire.WriteFrame(extraClient, request)

	assert.ErrorIs(t, err, io.ErrClosedPipe, "a connection beyond the limit must be closed before its request is read, got %v", err)
	assert.Zero(t, store.loads.Load(), "the daemon must not answer a connection beyond the limit")

	for _, client := range held {
		_ = client.Close()
	}
	// The slots are released as the held handlers return, which can be a moment after their clients close.
	// A connection that arrives first is closed at accept again, so the request is retried on a new connection
	// until one is served, within a bound.
	deadline := time.Now().Add(5 * time.Second)
	accepted := maxConcurrentConns + 1
	for {
		require.True(t, time.Now().Before(deadline), "no connection was served after the held ones closed")
		client, server := net.Pipe()
		listener.conns <- nextConn(server)
		<-listener.accepted
		accepted++
		// Both calls fail only when the daemon has already closed this connection at accept, because its slot
		// was still held. net.Pipe reports that from SetDeadline as well as from the write, so both retry.
		if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			_ = client.Close()
			continue
		}
		if err := signingwire.WriteFrame(client, request); err != nil {
			_ = client.Close()
			continue
		}
		_, err := signingwire.ReadFrame(client)
		require.NoError(t, err, "a served request must be answered")
		_ = client.Close()
		break
	}
	assert.Equal(t, int32(1), store.loads.Load(), "one request must reach the store after the slots are freed")
	assert.Greater(t, accepted, maxConcurrentConns, "more connections than the limit must have been accepted")

	cancel()
	select {
	case err := <-served:
		assert.NoError(t, err)
	case <-time.After(10 * time.Second):
		require.FailNow(t, "Serve did not return after its context was canceled")
	}
}

// scriptedListener fails each Accept with the next scripted error, then delegates to the real listener.
type scriptedListener struct {
	net.Listener
	mu     sync.Mutex
	errors []string
}

func (l *scriptedListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if len(l.errors) > 0 {
		text := l.errors[0]
		l.errors = l.errors[1:]
		l.mu.Unlock()
		return nil, errors.New(text)
	}
	l.mu.Unlock()
	return l.Listener.Accept()
}

// syncBuffer is a bytes.Buffer that the daemon goroutine and the test may use at once.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// A permanent accept error, such as running out of descriptors, repeats on every retry. The daemon logs each
// distinct text once, so the operator sees the cause without a line per retry.
func TestServe_LogsEachDistinctAcceptErrorOnce(t *testing.T) {
	socket := machinesourcetest.SocketPath(t, machinesourcetest.ShortDir(t), "s.sock")
	raw, err := net.Listen("unix", socket)
	require.NoError(t, err)
	listener := &scriptedListener{Listener: raw, errors: []string{
		"accept unix: too many open files", "accept unix: too many open files", "accept unix: too many open files",
		"accept unix: connection aborted",
		"accept unix: too many open files",
	}}

	var log syncBuffer
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- serve(ctx, listener, fixedStore{}, defaultTimings, &log) }()

	// Each scripted error is followed by one retry; the daemon must still answer after the script ends.
	conn, err := net.Dial("unix", socket)
	require.NoError(t, err)
	_ = conn.Close()
	require.Eventually(t, func() bool { return strings.Count(log.String(), "\n") >= 3 }, 5*time.Second, time.Millisecond)
	cancel()
	require.NoError(t, <-served)

	assert.Equal(t, []string{
		"snyk signing service: accept failed: accept unix: too many open files",
		"snyk signing service: accept failed: accept unix: connection aborted",
		"snyk signing service: accept failed: accept unix: too many open files",
	}, strings.Split(strings.TrimSuffix(log.String(), "\n"), "\n"))
}
