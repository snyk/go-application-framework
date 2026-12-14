// Package machinesourcetest provides test doubles for the machine client assertion path: a TLS token
// server that records what it receives, a verifier for client assertions, and a listener wrapper that
// records the bytes exchanged with the signing daemon. It is test support only and must not import
// pkg/auth.
package machinesourcetest

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/machineenrollment"
)

// minTermLength is the shortest PEM line treated as a secret term, matching the redaction minimum.
const minTermLength = 16

// NewKey returns a new machine client key.
func NewKey(tb testing.TB) *rsa.PrivateKey {
	tb.Helper()
	key, err := machineenrollment.GenerateKey()
	require.NoError(tb, err)
	return key
}

// maxSocketPathBytes keeps socket paths under the smallest sockaddr_un limit, 104 bytes on macOS (108 on
// Linux), with room to spare.
const maxSocketPathBytes = 100

// ShortDir returns a new empty directory under /tmp for Unix socket paths. It ignores TMPDIR and
// t.TempDir, which are long on macOS (under /var/folders) and push socket paths past the sockaddr_un limit.
// The directory is removed when the test ends. Unix tests only; /tmp does not exist on Windows.
func ShortDir(tb testing.TB) string {
	tb.Helper()
	dir, err := os.MkdirTemp("/tmp", "sg")
	require.NoError(tb, err)
	tb.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// SocketPath returns filepath.Join(dir, name) for use as a Unix socket path. It fails the test if the path
// is longer than 100 bytes, so a long directory is reported here rather than as a bind error.
func SocketPath(tb testing.TB, dir, name string) string {
	tb.Helper()
	path := filepath.Join(dir, name)
	if len(path) > maxSocketPathBytes {
		tb.Fatalf("socket path is %d bytes, want at most %d: %s", len(path), maxSocketPathBytes, path)
	}
	return path
}

// Request is what a TokenServer received.
type Request struct {
	Method        string
	Path          string
	Authorization string
	Form          url.Values
	Body          []byte
}

// TokenServer is a TLS server that stands in for the token and API endpoints. It issues accessToken from
// /oauth2/token and accepts only that token on /rest/self.
type TokenServer struct {
	*httptest.Server

	accessToken string
	mu          sync.Mutex
	requests    []Request
}

// NewTokenServer starts a TokenServer that issues accessToken. Its Client trusts its certificate.
func NewTokenServer(tb testing.TB, accessToken string) *TokenServer {
	tb.Helper()
	ts := &TokenServer{accessToken: accessToken}
	mux := http.NewServeMux()
	mux.HandleFunc("/oauth2/token", ts.handleToken)
	mux.HandleFunc("/rest/self", ts.handleAPI)
	ts.Server = httptest.NewTLSServer(mux)
	tb.Cleanup(ts.Close)
	return ts
}

// Requests returns a copy of every request received so far.
func (ts *TokenServer) Requests() []Request {
	ts.mu.Lock()
	defer ts.mu.Unlock()
	return append([]Request(nil), ts.requests...)
}

// RequestsTo returns the requests received for path.
func (ts *TokenServer) RequestsTo(path string) []Request {
	var matching []Request
	for _, req := range ts.Requests() {
		if req.Path == path {
			matching = append(matching, req)
		}
	}
	return matching
}

func (ts *TokenServer) record(r *http.Request) {
	// A request this server cannot read or parse is a bug in the test that sent it, so it fails loudly here.
	body, err := io.ReadAll(r.Body)
	if err != nil {
		panic(fmt.Sprintf("machinesourcetest: read request body: %v", err))
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	if err := r.ParseForm(); err != nil {
		panic(fmt.Sprintf("machinesourcetest: parse request form: %v", err))
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()
	ts.requests = append(ts.requests, Request{
		Method:        r.Method,
		Path:          r.URL.Path,
		Authorization: r.Header.Get("Authorization"),
		Form:          r.PostForm,
		Body:          body,
	})
}

func (ts *TokenServer) handleToken(w http.ResponseWriter, r *http.Request) {
	ts.record(r)
	w.Header().Set("Content-Type", "application/json")
	_, _ = fmt.Fprintf(w, `{"access_token":%q,"token_type":"bearer","expires_in":3600}`, ts.accessToken)
}

func (ts *TokenServer) handleAPI(w http.ResponseWriter, r *http.Request) {
	ts.record(r)
	if r.Header.Get("Authorization") != "Bearer "+ts.accessToken {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if _, err := w.Write([]byte("{}")); err != nil {
		return // the client has gone away; there is nothing to report to
	}
}

// VerifyClientAssertion checks that assertion is a compact RS256 JWS signed by pub, and returns its
// header and claims.
func VerifyClientAssertion(assertion string, pub *rsa.PublicKey) (map[string]any, map[string]any, error) {
	parts := strings.Split(assertion, ".")
	if len(parts) != 3 {
		return nil, nil, errors.New("assertion is not a compact JWS")
	}
	var header, claims map[string]any
	for i, target := range []*map[string]any{&header, &claims} {
		raw, err := base64.RawURLEncoding.DecodeString(parts[i])
		if err != nil {
			return nil, nil, fmt.Errorf("assertion segment %d is not base64url: %w", i, err)
		}
		if err = json.Unmarshal(raw, target); err != nil {
			return nil, nil, fmt.Errorf("assertion segment %d is not JSON: %w", i, err)
		}
	}
	if header["alg"] != "RS256" {
		return nil, nil, fmt.Errorf("assertion alg is %v, want RS256", header["alg"])
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, nil, fmt.Errorf("assertion signature is not base64url: %w", err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig); err != nil {
		return nil, nil, fmt.Errorf("assertion signature does not verify: %w", err)
	}
	return header, claims, nil
}

// KeyTerms returns byte strings that must not appear in any output of a key's holder: the PEM encoding,
// each PEM body line of at least minTermLength characters, and the start of the DER encoding.
func KeyTerms(tb testing.TB, key *rsa.PrivateKey) [][]byte {
	tb.Helper()
	pemBytes, err := machineenrollment.EncodeKeyPEM(key)
	require.NoError(tb, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(tb, err)

	terms := [][]byte{bytes.TrimSpace(pemBytes), der[:32]}
	for _, line := range strings.Split(string(pemBytes), "\n") {
		line = strings.TrimSpace(line)
		if len(line) >= minTermLength && !strings.HasPrefix(line, "-----") {
			terms = append(terms, []byte(line))
		}
	}
	return terms
}

// RecordingListener wraps a net.Listener and records every byte read from and written to the
// connections it accepts, in both directions.
type RecordingListener struct {
	net.Listener

	mu       sync.Mutex
	recorded []byte
}

// NewRecordingListener wraps listener.
func NewRecordingListener(listener net.Listener) *RecordingListener {
	return &RecordingListener{Listener: listener}
}

// Accept accepts a connection whose traffic is recorded.
func (l *RecordingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &recordingConn{Conn: conn, listener: l}, nil
}

// Recorded returns every byte exchanged so far on the accepted connections.
func (l *RecordingListener) Recorded() []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]byte(nil), l.recorded...)
}

func (l *RecordingListener) record(p []byte) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.recorded = append(l.recorded, p...)
}

type recordingConn struct {
	net.Conn
	listener *RecordingListener
}

func (c *recordingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.listener.record(p[:n])
	return n, err
}

func (c *recordingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.listener.record(p[:n])
	return n, err
}
