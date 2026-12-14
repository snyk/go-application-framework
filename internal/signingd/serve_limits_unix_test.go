//go:build linux || darwin

package signingd

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/internal/machinesourcetest"
	"github.com/snyk/go-application-framework/internal/signingwire"
)

// uidConn is a server-side connection that reports a chosen peer uid, so one test process can play several users.
type uidConn struct {
	net.Conn
	uid uint32
}

func peerUIDOfUIDConn(conn net.Conn) (uint32, error) {
	if c, ok := conn.(*uidConn); ok {
		return c.uid, nil
	}
	return 0, errors.New("no peer uid")
}

func withPeerUID(fn func(net.Conn) (uint32, error)) ServeOption {
	return func(s *serveSettings) { s.peerUID = fn }
}

// startServe runs serve on a pipe listener and stops it when the test ends.
func startServe(t *testing.T, store KeyStore, timings serveTimings, logw io.Writer, opts ...ServeOption) (*pipeListener, chan error) {
	t.Helper()
	listener := newPipeListener(256)
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- serve(ctx, listener, store, timings, logw, opts...) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-served:
		case <-time.After(10 * time.Second):
			t.Error("Serve did not return at cleanup")
		}
	})
	return listener, served
}

// connect hands the daemon a new connection that reports uid, and waits until the daemon has accepted it.
func connect(t *testing.T, l *pipeListener, uid uint32) net.Conn {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })
	l.conns <- &uidConn{Conn: server, uid: uid}
	<-l.accepted
	return client
}

// isClosedAtAccept reports whether the daemon closed the connection without reading it.
func isClosedAtAccept(client net.Conn) bool {
	return signingwire.WriteFrame(client, []byte(`{}`)) != nil
}

// exchange sends one valid request and reads the answer.
func exchange(t *testing.T, client net.Conn) ([]byte, error) {
	t.Helper()
	// A connection closed at accept fails here, as it does on the write.
	if err := client.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return nil, err
	}
	if err := signingwire.WriteFrame(client, requestPayload(t, signingwire.Version, signingwire.OpSignClientAssertion, allowedAudience)); err != nil {
		return nil, err
	}
	return signingwire.ReadFrame(client)
}

var longTimings = serveTimings{request: 10 * time.Second, exchange: 10 * time.Second}

func TestServe_OneUIDSaturatingItsCapDoesNotStopAnotherUID(t *testing.T) {
	store := &countingStore{}
	listener, _ := startServe(t, store, longTimings, io.Discard, withPeerUID(peerUIDOfUIDConn), WithMaxConnsPerUID(2))

	connect(t, listener, 1000)
	connect(t, listener, 1000)
	over := connect(t, listener, 1000)
	assert.True(t, isClosedAtAccept(over), "a connection over its uid's cap is closed at accept")

	other := connect(t, listener, 2000)
	payload, err := exchange(t, other)
	require.NoError(t, err, "another uid must still be served")
	assert.Contains(t, string(payload), "not_enrolled")
	assert.Equal(t, int32(1), store.loads.Load())
}

func TestServe_ConnectionOverTheUIDCapDoesNotTakeAGlobalSlot(t *testing.T) {
	listener, _ := startServe(t, fixedStore{}, longTimings, io.Discard, withPeerUID(peerUIDOfUIDConn), WithMaxConnsPerUID(1))

	connect(t, listener, 1)
	for range 2 * maxConcurrentConns {
		require.True(t, isClosedAtAccept(connect(t, listener, 1)))
	}
	// If those refusals had taken global slots, the other uids could not fill the remaining ones.
	for uid := uint32(2); uid <= maxConcurrentConns; uid++ {
		require.False(t, isClosedAtAccept(connect(t, listener, uid)), "uid %d must get a slot", uid)
	}

	assert.True(t, isClosedAtAccept(connect(t, listener, 5000)), "the global cap still holds")
}

func TestServe_SlotsOfAUIDAreFreedWhenItsConnectionsClose(t *testing.T) {
	store := &countingStore{}
	listener, _ := startServe(t, store, longTimings, io.Discard, withPeerUID(peerUIDOfUIDConn), WithMaxConnsPerUID(2))
	first := connect(t, listener, 1000)
	second := connect(t, listener, 1000)
	require.True(t, isClosedAtAccept(connect(t, listener, 1000)))

	_ = first.Close()
	_ = second.Close()

	require.Eventually(t, func() bool {
		client := connect(t, listener, 1000)
		_, err := exchange(t, client)
		return err == nil
	}, 5*time.Second, 5*time.Millisecond, "the uid must be served again after its connections closed")
}

func TestServe_UnreadablePeerUIDsShareOneBucket(t *testing.T) {
	listener, _ := startServe(t, fixedStore{}, longTimings, io.Discard,
		withPeerUID(func(net.Conn) (uint32, error) { return 0, errors.New("no credentials") }), WithMaxConnsPerUID(2))

	connect(t, listener, 1)
	connect(t, listener, 2)
	over := connect(t, listener, 3)

	assert.True(t, isClosedAtAccept(over), "connections with an unreadable uid share one capped bucket")
}

// On a real socket the default reads the kernel's peer uid, so it is applied without any test hook.
func TestServe_AppliesThePerUIDCapToRealConnections(t *testing.T) {
	socket := machinesourcetest.SocketPath(t, machinesourcetest.ShortDir(t), "s.sock")
	raw, err := net.Listen("unix", socket)
	require.NoError(t, err)
	store := &countingStore{}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- serve(ctx, raw, store, longTimings, io.Discard, WithMaxConnsPerUID(2)) }()
	t.Cleanup(func() { cancel(); <-served })

	for range 2 {
		c, dialErr := net.Dial("unix", socket)
		require.NoError(t, dialErr)
		t.Cleanup(func() { _ = c.Close() })
	}
	over, err := net.Dial("unix", socket)
	require.NoError(t, err)
	t.Cleanup(func() { _ = over.Close() })

	_, err = exchange(t, over)

	require.Error(t, err)
	assert.Zero(t, store.loads.Load(), "the request of a connection over the cap must not be answered")
}

// panicOnceStore panics on its first Load, then reports no credential.
type panicOnceStore struct{ calls atomic.Int32 }

func (s *panicOnceStore) Load(context.Context) (machinecredential.Credential, []string, error) {
	if s.calls.Add(1) == 1 {
		panic("request-data-that-must-not-be-logged")
	}
	return machinecredential.Credential{}, nil, ErrNotEnrolled
}

func TestServe_PanickingHandlerClosesTheConnectionAndFreesItsSlot(t *testing.T) {
	var log syncBuffer
	store := &panicOnceStore{}
	listener, served := startServe(t, store, longTimings, &log, withPeerUID(peerUIDOfUIDConn), WithMaxConnsPerUID(1))

	victim := connect(t, listener, 1000)
	_, err := exchange(t, victim)
	require.Error(t, err, "the connection of a panicking handler is closed without an answer")

	select {
	case err := <-served:
		require.Fail(t, "Serve must survive a panic", "%v", err)
	default:
	}
	// The uid's single slot must come back, so the next exchange is answered.
	require.Eventually(t, func() bool {
		payload, err := exchange(t, connect(t, listener, 1000))
		return err == nil && bytes.Contains(payload, []byte("not_enrolled"))
	}, 5*time.Second, 5*time.Millisecond)
	assert.Contains(t, log.String(), "snyk signing service: request handler panicked\n")
	assert.NotContains(t, log.String(), "request-data-that-must-not-be-logged")
}

// blockingStore blocks its first Load forever, ignoring the context, as a stuck read would.
type blockingStore struct {
	calls   atomic.Int32
	release chan struct{}
}

func (s *blockingStore) Load(context.Context) (machinecredential.Credential, []string, error) {
	if s.calls.Add(1) == 1 {
		<-s.release
	}
	return machinecredential.Credential{}, nil, ErrNotEnrolled
}

func TestServe_BlockedLoadDoesNotHoldItsSlotBeyondTheExchangeTimeout(t *testing.T) {
	store := &blockingStore{release: make(chan struct{})}
	t.Cleanup(func() { close(store.release) })
	timings := serveTimings{request: time.Second, exchange: 200 * time.Millisecond}
	listener, _ := startServe(t, store, timings, io.Discard, withPeerUID(peerUIDOfUIDConn), WithMaxConnsPerUID(1))

	stuck := connect(t, listener, 1000)
	started := time.Now()
	_, err := exchange(t, stuck)
	require.Error(t, err, "the stuck exchange is closed")
	assert.Less(t, time.Since(started), 3*time.Second)

	require.Eventually(t, func() bool {
		_, err := exchange(t, connect(t, listener, 1000))
		return err == nil
	}, 5*time.Second, 5*time.Millisecond, "the slot must be free after the exchange timeout")
}

func TestServe_ReturnsPromptlyOnCancelWithAnIdleClient(t *testing.T) {
	listener := newPipeListener(1)
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- serve(ctx, listener, fixedStore{}, longTimings, io.Discard) }()
	client, server := net.Pipe()
	t.Cleanup(func() { _ = client.Close() })
	listener.conns <- server
	<-listener.accepted

	cancel()

	select {
	case err := <-served:
		assert.NoError(t, err)
	case <-time.After(2 * time.Second):
		require.FailNow(t, "Serve waited for an idle connection after cancellation")
	}
}
