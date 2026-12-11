package machineenrollment_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/fakeapi"
	"github.com/snyk/go-application-framework/internal/machineenrollment"
)

func TestClientAssertion(t *testing.T) {
	key, err := machineenrollment.GenerateKey()
	require.NoError(t, err)
	now := time.Now()

	assertion, err := machineenrollment.ClientAssertion(key, "client-1", "https://api.example.com/oauth2/token", now)
	require.NoError(t, err)

	require.NoError(t, fakeapi.VerifyJWT(assertion, &key.PublicKey))
	header, claims := fakeapi.DecodeJWT(t, assertion)
	assert.Equal(t, "RS256", header["alg"])
	assert.NotEmpty(t, header["kid"])
	assert.Equal(t, "client-1", claims["iss"])
	assert.Equal(t, "client-1", claims["sub"])
	assert.Equal(t, "https://api.example.com/oauth2/token", claims["aud"])
	assert.NotEmpty(t, claims["jti"])
	assert.InDelta(t, now.Add(5*time.Minute).Unix(), claims["exp"], 1)
	assert.NotContains(t, claims, "iat", "iat is left out so clock skew can't get the assertion rejected")

	another, err := machineenrollment.ClientAssertion(key, "client-1", "https://api.example.com/oauth2/token", now)
	require.NoError(t, err)
	_, anotherClaims := fakeapi.DecodeJWT(t, another)
	assert.NotEqual(t, claims["jti"], anotherClaims["jti"])
}

func newFleetKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

func serials(values ...string) []machineenrollment.Identifier {
	var ids []machineenrollment.Identifier
	for _, v := range values {
		ids = append(ids, machineenrollment.Identifier{Type: machineenrollment.IdentifierTypeSerialNumber, Value: v})
	}
	return ids
}

func TestEnrollWithDeviceToken(t *testing.T) {
	srv := fakeapi.NewServer(t)
	token := srv.IssueDeviceToken(srv.RegisterMachine())

	e, err := machineenrollment.EnrollWithDeviceToken(context.Background(), http.DefaultClient, srv.URL, token, time.Now())
	require.NoError(t, err)

	assert.Equal(t, "machine-1", e.MachineID)
	assert.Equal(t, "client-1", e.ClientID)
	assert.NotEmpty(t, e.KeyID)
	require.NotNil(t, e.Key)
	assert.True(t, e.Key.PublicKey.Equal(srv.ClientKey(e.ClientID)), "the client is bound to the returned key")

	// A device token is single-use.
	_, err = machineenrollment.EnrollWithDeviceToken(context.Background(), http.DefaultClient, srv.URL, token, time.Now())
	require.Error(t, err)
	var enrollErr *machineenrollment.EnrollmentError
	require.ErrorAs(t, err, &enrollErr)
	assert.Equal(t, http.StatusUnauthorized, enrollErr.Status)
	assert.Contains(t, err.Error(), "The device token is not valid.")
}

func TestEnrollWithDeviceTokenReEnrollsAnEnrolledMachine(t *testing.T) {
	srv := fakeapi.NewServer(t)
	machineID := srv.RegisterMachine()

	first, err := machineenrollment.EnrollWithDeviceToken(context.Background(), http.DefaultClient, srv.URL, srv.IssueDeviceToken(machineID), time.Now())
	require.NoError(t, err)
	second, err := machineenrollment.EnrollWithDeviceToken(context.Background(), http.DefaultClient, srv.URL, srv.IssueDeviceToken(machineID), time.Now())
	require.NoError(t, err)

	assert.Equal(t, first.MachineID, second.MachineID)
	assert.NotEqual(t, first.ClientID, second.ClientID)
	assert.Nil(t, srv.ClientKey(first.ClientID), "the previous client stops working")
}

func TestEnrollWithDeviceTokenRevokedByANewerToken(t *testing.T) {
	srv := fakeapi.NewServer(t)
	machineID := srv.RegisterMachine()
	old := srv.IssueDeviceToken(machineID)
	srv.IssueDeviceToken(machineID)

	_, err := machineenrollment.EnrollWithDeviceToken(context.Background(), http.DefaultClient, srv.URL, old, time.Now())
	var enrollErr *machineenrollment.EnrollmentError
	require.ErrorAs(t, err, &enrollErr)
	assert.Equal(t, http.StatusUnauthorized, enrollErr.Status)
}

func TestEnrollWithDeviceTokenRejectsMalformedTokens(t *testing.T) {
	// Nothing listens here, so a request would fail with a different error.
	const apiURL = "http://127.0.0.1:1"
	for _, token := range []string{"", "sdt_", "not-a-device-token"} {
		_, err := machineenrollment.EnrollWithDeviceToken(context.Background(), http.DefaultClient, apiURL, token, time.Now())
		assert.ErrorIs(t, err, machineenrollment.ErrMalformedDeviceToken, token)
	}
}

func TestEnrollWithDeviceTokenRejectsRetiredJoinKeys(t *testing.T) {
	const apiURL = "http://127.0.0.1:1"
	_, err := machineenrollment.EnrollWithDeviceToken(context.Background(), http.DefaultClient, apiURL, "sjt_abc", time.Now())
	require.ErrorIs(t, err, machineenrollment.ErrRetiredJoinKey)
	assert.Contains(t, err.Error(), "device token")
	assert.Contains(t, err.Error(), "sdt_")
}

func TestEnrollWithDeviceTokenRequestBody(t *testing.T) {
	var gotPath, gotQuery, gotType string
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotQuery, gotType = r.URL.Path, r.URL.RawQuery, r.Header.Get("Content-Type")
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&gotBody))
		w.WriteHeader(http.StatusCreated)
		_, werr := w.Write([]byte(`{"data":{"id":"c","type":"machine_enrollment","attributes":{"machine_id":"m","client_id":"c","key_id":"k"}}}`))
		assert.NoError(t, werr)
	}))
	defer srv.Close()

	e, err := machineenrollment.EnrollWithDeviceToken(context.Background(), srv.Client(), srv.URL, "sdt_abc", time.Now())
	require.NoError(t, err)
	assert.Equal(t, "m", e.MachineID)

	assert.Equal(t, "/hidden/machines/enrollments", gotPath)
	assert.Equal(t, "version=2024-10-15", gotQuery)
	assert.Equal(t, "application/vnd.api+json", gotType)

	// Exactly {"data":{"type":"machine_enrollment","attributes":{"method":...,"assertion":...,"authorization":...}}}.
	require.Len(t, gotBody, 1)
	data, ok := gotBody["data"].(map[string]any)
	require.True(t, ok)
	require.Len(t, data, 2)
	assert.Equal(t, "machine_enrollment", data["type"])
	attrs, ok := data["attributes"].(map[string]any)
	require.True(t, ok)
	require.Len(t, attrs, 3)
	assert.Equal(t, "device_token", attrs["method"])
	assert.Equal(t, "sdt_abc", attrs["authorization"])
	assertion, ok := attrs["assertion"].(string)
	require.True(t, ok)
	assert.Len(t, strings.Split(assertion, "."), 3)
}

// roundTripFunc captures requests sent through an http.Client.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// capturingClient returns an http.Client that records the body of the requests it sends.
func capturingClient(body *[]byte) *http.Client {
	return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		var err error
		if *body, err = io.ReadAll(r.Body); err != nil {
			return nil, err
		}
		r.Body = io.NopCloser(bytes.NewReader(*body))
		return http.DefaultTransport.RoundTrip(r)
	})}
}

type capturedAttributes struct {
	Method        string `json:"method"`
	Assertion     string `json:"assertion"`
	Authorization string `json:"authorization"`
}

func decodeAttributes(t *testing.T, body []byte) capturedAttributes {
	t.Helper()
	var req struct {
		Data struct {
			Attributes capturedAttributes `json:"attributes"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(body, &req))
	return req.Data.Attributes
}

func TestEnrollWithDeviceTokenSendsClientKeyAssertion(t *testing.T) {
	srv := fakeapi.NewServer(t)
	var body []byte

	e, err := machineenrollment.EnrollWithDeviceToken(context.Background(), capturingClient(&body), srv.URL, srv.IssueDeviceToken(srv.RegisterMachine()), time.Now())
	require.NoError(t, err)

	header, claims := fakeapi.DecodeJWT(t, decodeAttributes(t, body).Assertion)
	assert.Equal(t, "RS256", header["alg"])
	assert.Equal(t, "client-key-assertion+jwt", header["typ"])
	jwk, ok := header["jwk"].(map[string]any)
	require.True(t, ok)
	assert.Equal(t, "RSA", jwk["kty"])
	assert.NotEmpty(t, jwk["n"])
	assert.NotEmpty(t, jwk["e"])
	assert.NotContains(t, jwk, "d")
	assert.Equal(t, srv.URL+"/hidden/machines/enrollments", claims["aud"])
	assert.Contains(t, claims, "iat")
	assert.NotContains(t, claims, "join_token", "the device token travels in authorization, unsigned")
	assert.GreaterOrEqual(t, e.Key.N.BitLen(), 2048)
}

func TestEnrollWithFleetKey(t *testing.T) {
	srv := fakeapi.NewServer(t)
	fleetKey := newFleetKey(t)
	machineID := srv.RegisterMachine("SERIAL-1", "BOARD-1")
	srv.AllowFleetKey(&fleetKey.PublicKey, machineID)
	var body []byte

	// One of the machine's serial numbers is enough, and unknown identifier types are ignored.
	ids := append(serials("BOARD-1"), machineenrollment.Identifier{Type: "mac_address", Value: "00:1B:44:11:3A:B7"})
	e, err := machineenrollment.EnrollWithFleetKey(context.Background(), capturingClient(&body), srv.URL, fleetKey, ids, time.Now())
	require.NoError(t, err)

	assert.Equal(t, machineID, e.MachineID)
	assert.True(t, e.Key.PublicKey.Equal(srv.ClientKey(e.ClientID)))

	attrs := decodeAttributes(t, body)
	assert.Equal(t, "fleet_key", attrs.Method)
	header, claims := fakeapi.DecodeJWT(t, attrs.Authorization)
	assert.Equal(t, "ES256", header["alg"])
	assert.Equal(t, "fleet-key-authorization+jwt", header["typ"])
	assert.NotEmpty(t, header["kid"])
	assert.Equal(t, srv.URL+"/hidden/machines/enrollments", claims["aud"])
	assert.Contains(t, claims, "iat")
	assert.Len(t, claims["identifiers"], 2)
	assert.Contains(t, claims["cnf"], "jkt")
	require.NoError(t, fakeapi.VerifyJWT(attrs.Authorization, &fleetKey.PublicKey))
}

func TestEnrollWithFleetKeyIsReusableByOtherMachines(t *testing.T) {
	srv := fakeapi.NewServer(t)
	fleetKey := newFleetKey(t)
	a, b := srv.RegisterMachine("A"), srv.RegisterMachine("B")
	srv.AllowFleetKey(&fleetKey.PublicKey, a, b)

	first, err := machineenrollment.EnrollWithFleetKey(context.Background(), http.DefaultClient, srv.URL, fleetKey, serials("A"), time.Now())
	require.NoError(t, err)
	second, err := machineenrollment.EnrollWithFleetKey(context.Background(), http.DefaultClient, srv.URL, fleetKey, serials("B"), time.Now())
	require.NoError(t, err)

	assert.Equal(t, a, first.MachineID)
	assert.Equal(t, b, second.MachineID)
}

func TestEnrollWithFleetKeyErrors(t *testing.T) {
	tests := []struct {
		name   string
		setup  func(t *testing.T, srv *fakeapi.Server, fleetKey *ecdsa.PrivateKey)
		ids    []machineenrollment.Identifier
		want   error
		status int
	}{
		{
			name:   "machine not registered",
			setup:  func(_ *testing.T, srv *fakeapi.Server, fk *ecdsa.PrivateKey) { srv.AllowFleetKey(&fk.PublicKey) },
			ids:    serials("UNKNOWN"),
			want:   machineenrollment.ErrMachineNotRegistered,
			status: http.StatusForbidden,
		},
		{
			name: "identifiers ambiguous",
			setup: func(_ *testing.T, srv *fakeapi.Server, fk *ecdsa.PrivateKey) {
				srv.AllowFleetKey(&fk.PublicKey, srv.RegisterMachine("A"), srv.RegisterMachine("B"))
			},
			ids:    serials("A", "B"),
			want:   machineenrollment.ErrIdentifiersAmbiguous,
			status: http.StatusForbidden,
		},
		{
			name: "machine deprovisioned",
			setup: func(_ *testing.T, srv *fakeapi.Server, fk *ecdsa.PrivateKey) {
				id := srv.RegisterMachine("A")
				srv.AllowFleetKey(&fk.PublicKey, id)
				srv.DeprovisionMachine(id)
			},
			ids:    serials("A"),
			want:   machineenrollment.ErrMachineDeprovisioned,
			status: http.StatusForbidden,
		},
		{
			name: "machine enrolled",
			setup: func(t *testing.T, srv *fakeapi.Server, fk *ecdsa.PrivateKey) {
				t.Helper()
				id := srv.RegisterMachine("A")
				srv.AllowFleetKey(&fk.PublicKey, id)
				_, err := machineenrollment.EnrollWithDeviceToken(context.Background(), http.DefaultClient, srv.URL, srv.IssueDeviceToken(id), time.Now())
				require.NoError(t, err)
			},
			ids:    serials("A"),
			want:   machineenrollment.ErrMachineEnrolled,
			status: http.StatusConflict,
		},
		{
			name:   "unknown fleet key",
			setup:  func(*testing.T, *fakeapi.Server, *ecdsa.PrivateKey) {},
			ids:    serials("A"),
			status: http.StatusUnauthorized,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := fakeapi.NewServer(t)
			fleetKey := newFleetKey(t)
			tt.setup(t, srv, fleetKey)

			_, err := machineenrollment.EnrollWithFleetKey(context.Background(), http.DefaultClient, srv.URL, fleetKey, tt.ids, time.Now())

			require.Error(t, err)
			var enrollErr *machineenrollment.EnrollmentError
			require.ErrorAs(t, err, &enrollErr)
			assert.Equal(t, tt.status, enrollErr.Status)
			if tt.want != nil {
				assert.ErrorIs(t, err, tt.want)
				for _, other := range []error{machineenrollment.ErrMachineNotRegistered, machineenrollment.ErrIdentifiersAmbiguous, machineenrollment.ErrMachineDeprovisioned, machineenrollment.ErrMachineEnrolled} {
					if !errors.Is(tt.want, other) {
						assert.NotErrorIs(t, err, other)
					}
				}
			}
		})
	}
}

func TestEnrollWithFleetKeyNotRegisteredListsIdentifiers(t *testing.T) {
	srv := fakeapi.NewServer(t)
	fleetKey := newFleetKey(t)
	srv.AllowFleetKey(&fleetKey.PublicKey)

	_, err := machineenrollment.EnrollWithFleetKey(context.Background(), http.DefaultClient, srv.URL, fleetKey, serials("C02XK1JHJG5J"), time.Now())

	var enrollErr *machineenrollment.EnrollmentError
	require.ErrorAs(t, err, &enrollErr)
	assert.Equal(t, machineenrollment.CodeMachineNotRegistered, enrollErr.Code)
	assert.Equal(t, serials("C02XK1JHJG5J"), enrollErr.Identifiers)
	assert.Contains(t, err.Error(), "Ask an admin to register the machine")
}

func TestEnrollWithFleetKeyRejectsBadInput(t *testing.T) {
	const apiURL = "http://127.0.0.1:1"
	fleetKey := newFleetKey(t)
	tooMany := make([]machineenrollment.Identifier, 33)
	for i := range tooMany {
		tooMany[i] = serials("S")[0]
	}
	for name, ids := range map[string][]machineenrollment.Identifier{
		"none":      nil,
		"too many":  tooMany,
		"empty":     serials(""),
		"too long":  serials(strings.Repeat("x", 257)),
		"nul":       serials("a\x00b"),
		"no type":   {{Value: "A"}},
		"no values": {{Type: "serial_number"}},
	} {
		_, err := machineenrollment.EnrollWithFleetKey(context.Background(), http.DefaultClient, apiURL, fleetKey, ids, time.Now())
		assert.ErrorIs(t, err, machineenrollment.ErrNoIdentifiers, name)
	}

	_, err := machineenrollment.EnrollWithFleetKey(context.Background(), http.DefaultClient, apiURL, nil, serials("A"), time.Now())
	assert.Error(t, err)
}

func TestEnrollRejectsRequestsThatDontConformToTheSpec(t *testing.T) {
	srv := fakeapi.NewServer(t)
	post := func(body string) int {
		res, err := http.Post(srv.URL+"/hidden/machines/enrollments?version=2024-10-15", "application/vnd.api+json", strings.NewReader(body))
		require.NoError(t, err)
		defer func() { assert.NoError(t, res.Body.Close()) }()
		return res.StatusCode
	}

	assert.Equal(t, http.StatusBadRequest, post(`{"data":{"type":"machine_enrollment","attributes":{"assertion":"a"}}}`), "the old body")
	assert.Equal(t, http.StatusBadRequest, post(`{"data":{"type":"machine_enrollment","attributes":{"method":"bogus","assertion":"a","authorization":"b"}}}`))
	assert.Equal(t, http.StatusBadRequest, post(`{"data":{"type":"machine_enrollment","attributes":{"method":"device_token","assertion":"a","authorization":"b","machine_id":"m"}}}`))
	assert.Equal(t, http.StatusBadRequest, post(`{"data":{"type":"machine_enrollment","attributes":{"method":"device_token","assertion":"a","authorization":"b"}}}`), "an assertion that isn't a JWT")
}

func TestEnrollRejectsANilHTTPClientBeforeSendingAnything(t *testing.T) {
	srv := fakeapi.NewServer(t)
	fleetKey := newFleetKey(t)
	srv.AllowFleetKey(&fleetKey.PublicKey, srv.RegisterMachine("A"))
	token := srv.IssueDeviceToken(srv.RegisterMachine())

	_, err := machineenrollment.EnrollWithDeviceToken(context.Background(), nil, srv.URL, token, time.Now())
	assert.Error(t, err)
	_, err = machineenrollment.EnrollWithFleetKey(context.Background(), nil, srv.URL, fleetKey, serials("A"), time.Now())
	assert.Error(t, err)

	assert.Zero(t, srv.EnrollmentRequests())
}

func TestEnrollReportsAnUnknownOutcomeWhenTheResponseNeverArrives(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, err := io.ReadAll(r.Body)
		assert.NoError(t, err)
		panic(http.ErrAbortHandler)
	}))
	defer srv.Close()

	_, err := machineenrollment.EnrollWithDeviceToken(context.Background(), srv.Client(), srv.URL, "sdt_abc", time.Now())

	require.ErrorIs(t, err, machineenrollment.ErrOutcomeUnknown)
	assert.Contains(t, err.Error(), "unknown")
	assert.Contains(t, err.Error(), "device token")
	assert.Contains(t, err.Error(), "revoke")
}

func TestEnrollDoesNotReportAnUnknownOutcomeWhenNothingWasSent(t *testing.T) {
	_, err := machineenrollment.EnrollWithDeviceToken(context.Background(), http.DefaultClient, "http://127.0.0.1:1", "sdt_abc", time.Now())

	require.Error(t, err)
	assert.NotErrorIs(t, err, machineenrollment.ErrOutcomeUnknown)
}

func TestEnrollReportsAnUnknownOutcomeOnlyWhenTheRequestWasWritten(t *testing.T) {
	for name, tt := range map[string]struct {
		writeErr    error
		wantUnknown bool
	}{
		"write succeeded": {writeErr: nil, wantUnknown: true},
		"write failed":    {writeErr: errors.New("write: broken pipe"), wantUnknown: false},
	} {
		t.Run(name, func(t *testing.T) {
			client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				httptrace.ContextClientTrace(r.Context()).WroteRequest(httptrace.WroteRequestInfo{Err: tt.writeErr})
				return nil, errors.New("connection lost")
			})}

			_, err := machineenrollment.EnrollWithDeviceToken(context.Background(), client, "http://api.example.com", "sdt_abc", time.Now())

			require.Error(t, err)
			assert.Equal(t, tt.wantUnknown, errors.Is(err, machineenrollment.ErrOutcomeUnknown))
		})
	}
}

func TestEnrollOutcomeAfterAResponseThatCannotBeUsed(t *testing.T) {
	const truncated = "truncated"
	for name, tt := range map[string]struct {
		status        int
		body          string
		wantUnknown   bool
		wantRejection int // the status of the EnrollmentError, or 0 for none
	}{
		"401 body read fails": {status: http.StatusUnauthorized, body: truncated, wantUnknown: false},
		"201 body read fails": {status: http.StatusCreated, body: truncated, wantUnknown: true},
		"502 body read fails": {status: http.StatusBadGateway, body: truncated, wantUnknown: true},
		"200 body read fails": {status: http.StatusOK, body: truncated, wantUnknown: true},
		"201 not json":        {status: http.StatusCreated, body: "<html>", wantUnknown: true},
		"201 no client_id":    {status: http.StatusCreated, body: `{"data":{"type":"machine_enrollment","attributes":{"machine_id":"m"}}}`, wantUnknown: true},
		"502 with a body":     {status: http.StatusBadGateway, body: `{"errors":[{"detail":"upstream timed out"}]}`, wantUnknown: true, wantRejection: http.StatusBadGateway},
		"504 with a body":     {status: http.StatusGatewayTimeout, body: "", wantUnknown: true, wantRejection: http.StatusGatewayTimeout},
		"200 with a body":     {status: http.StatusOK, body: `{}`, wantUnknown: true, wantRejection: http.StatusOK},
		"302 with a body":     {status: http.StatusFound, body: `{}`, wantUnknown: false, wantRejection: http.StatusFound},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if tt.body == truncated {
					w.Header().Set("Content-Length", "1000")
				}
				w.WriteHeader(tt.status)
				_, werr := w.Write([]byte(tt.body))
				assert.NoError(t, werr)
			}))
			defer srv.Close()

			_, err := machineenrollment.EnrollWithDeviceToken(context.Background(), srv.Client(), srv.URL, "sdt_abc", time.Now())

			require.Error(t, err)
			assert.Equal(t, tt.wantUnknown, errors.Is(err, machineenrollment.ErrOutcomeUnknown), err.Error())
			var enrollErr *machineenrollment.EnrollmentError
			if tt.wantRejection != 0 || !tt.wantUnknown {
				assert.Contains(t, err.Error(), strconv.Itoa(tt.status))
			}
			if tt.wantRejection != 0 {
				require.ErrorAs(t, err, &enrollErr, err.Error())
				assert.Equal(t, tt.wantRejection, enrollErr.Status)
			} else {
				assert.False(t, errors.As(err, &enrollErr), err.Error())
			}
		})
	}
}

// writeFailingConn is a connection whose writes fail while its reads block, as a connection the
// peer has stopped reading from does.
type writeFailingConn struct{ net.Conn }

func (writeFailingConn) Write([]byte) (int, error) { return 0, errors.New("write: broken pipe") }

func TestEnrollReportsAnUnknownOutcomeWhenTheSocketWriteFails(t *testing.T) {
	// The request is buffered before the socket write, so the service may or may not have got it.
	client := &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		conn, peer := net.Pipe()
		t.Cleanup(func() { _ = peer.Close() })
		return writeFailingConn{conn}, nil
	}}}

	_, err := machineenrollment.EnrollWithDeviceToken(context.Background(), client, "http://api.example.com", "sdt_abc", time.Now())

	require.ErrorIs(t, err, machineenrollment.ErrOutcomeUnknown)
}

func TestEnrollmentURL(t *testing.T) {
	assert.Equal(t, "https://api.example.com/hidden/machines/enrollments", machineenrollment.EnrollmentURL("https://api.example.com"))
}

func TestEnrollWithOIDC(t *testing.T) {
	srv := fakeapi.NewServer(t)
	oidcToken := fakeapi.OIDCToken(srv.EnrollmentURL(), map[string]any{"sub": "repo:example/app"})

	e, err := machineenrollment.EnrollWithOIDC(context.Background(), http.DefaultClient, srv.URL, "  "+oidcToken+"\n", time.Now())
	require.NoError(t, err)

	assert.NotEmpty(t, e.ClientID)
	assert.NotEmpty(t, e.MachineID)
	require.NotNil(t, e.Key)
	assert.True(t, e.Key.PublicKey.Equal(srv.ClientKey(e.ClientID)), "the client is bound to the returned key")
	require.Len(t, srv.OIDCClaims(), 1)
	assert.Equal(t, "repo:example/app", srv.OIDCClaims()[0]["sub"])
}

func TestEnrollWithOIDCRequestShape(t *testing.T) {
	var got map[string]any
	var query string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query = r.URL.RawQuery
		assert.Equal(t, "/hidden/machines/enrollments", r.URL.Path)
		assert.Equal(t, "application/vnd.api+json", r.Header.Get("Content-Type"))
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&got))
		w.WriteHeader(http.StatusTeapot)
	}))
	defer ts.Close()

	_, err := machineenrollment.EnrollWithOIDC(context.Background(), ts.Client(), ts.URL, "header.claims.signature", time.Now())

	require.Error(t, err)
	assert.Equal(t, "version=2024-10-15", query)
	data, _ := got["data"].(map[string]any) //nolint:errcheck // asserted below
	assert.Equal(t, "machine_enrollment", data["type"])
	attributes, _ := data["attributes"].(map[string]any) //nolint:errcheck // asserted below
	assert.Len(t, attributes, 3, "no other attribute is sent")
	assert.Equal(t, "oidc", attributes["method"])
	assert.Equal(t, "header.claims.signature", attributes["authorization"])
	assertion, _ := attributes["assertion"].(string) //nolint:errcheck // an empty assertion fails the decoding
	_, claims := fakeapi.DecodeJWT(t, assertion)
	assert.Equal(t, ts.URL+"/hidden/machines/enrollments", claims["aud"], "the assertion is addressed to the enrollment URL")
}

func TestEnrollWithOIDCRejectsAnEmptyToken(t *testing.T) {
	_, err := machineenrollment.EnrollWithOIDC(context.Background(), http.DefaultClient, "https://api.example.com", " \n", time.Now())
	assert.ErrorIs(t, err, machineenrollment.ErrEmptyOIDCToken)
}

func TestEnrollWithOIDCErrors(t *testing.T) {
	for name, tc := range map[string]struct {
		status   int
		code     string
		sentinel error
	}{
		"token rejected":       {status: http.StatusUnauthorized},
		"no policy matches":    {status: http.StatusForbidden, code: machineenrollment.CodeOIDCNotTrusted, sentinel: machineenrollment.ErrOIDCNotTrusted},
		"machine deprovisoned": {status: http.StatusForbidden, code: machineenrollment.CodeMachineDeprovisioned, sentinel: machineenrollment.ErrMachineDeprovisioned},
		"key already enrolled": {status: http.StatusConflict},
	} {
		t.Run(name, func(t *testing.T) {
			srv := fakeapi.NewServer(t)
			srv.FailOIDC(tc.status, tc.code)

			_, err := machineenrollment.EnrollWithOIDC(context.Background(), http.DefaultClient, srv.URL, fakeapi.OIDCToken(srv.EnrollmentURL(), nil), time.Now())

			var enrollmentErr *machineenrollment.EnrollmentError
			require.ErrorAs(t, err, &enrollmentErr)
			assert.Equal(t, tc.status, enrollmentErr.Status)
			assert.Equal(t, tc.code, enrollmentErr.Code)
			if tc.sentinel != nil {
				assert.ErrorIs(t, err, tc.sentinel)
			}
		})
	}
}

func TestEnrollWithOIDCWrongAudienceIsRejected(t *testing.T) {
	srv := fakeapi.NewServer(t)

	_, err := machineenrollment.EnrollWithOIDC(context.Background(), http.DefaultClient, srv.URL, fakeapi.OIDCToken("https://other.example.com", nil), time.Now())

	var enrollmentErr *machineenrollment.EnrollmentError
	require.ErrorAs(t, err, &enrollmentErr)
	assert.Equal(t, http.StatusUnauthorized, enrollmentErr.Status)
}

func TestOIDCNotTrustedErrorSaysWhatToDo(t *testing.T) {
	err := &machineenrollment.EnrollmentError{Status: http.StatusForbidden, Code: machineenrollment.CodeOIDCNotTrusted}
	assert.Contains(t, err.Error(), "trust policy")
}
