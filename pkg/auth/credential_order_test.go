package auth_test

import (
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"

	"github.com/snyk/go-application-framework/internal/fakeapi"
	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/internal/machineenrollment"
	"github.com/snyk/go-application-framework/pkg/auth"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

// configSource builds a configuration holding values, the way a process would find them.
type configSource struct {
	name string
	open func(t *testing.T, values map[string]any) configuration.Configuration
}

var configSources = []configSource{
	{name: "in memory", open: func(t *testing.T, values map[string]any) configuration.Configuration {
		t.Helper()
		config := configuration.NewWithOpts()
		for key, value := range values {
			if value == nil {
				config.Set(key, "deleted-value")
				config.Unset(key)
			} else {
				config.Set(key, value)
			}
		}
		return withActiveCredential(t, config)
	}},
	{name: "json storage", open: func(t *testing.T, values map[string]any) configuration.Configuration {
		t.Helper()
		home := t.TempDir()
		t.Setenv("HOME", home)
		t.Setenv("USERPROFILE", home)
		writer := configuration.NewWithOpts(configuration.WithFiles("snyk"))
		for key, value := range values {
			writer.PersistInStorage(key)
			if value == nil {
				writer.Set(key, "deleted-value")
				writer.Unset(key)
			} else {
				writer.Set(key, value)
			}
		}
		// a fresh configuration over the same file, as the next process would open it
		return withActiveCredential(t, configuration.NewWithOpts(configuration.WithFiles("snyk")))
	}},
}

func withActiveCredential(t *testing.T, config configuration.Configuration) configuration.Configuration {
	t.Helper()
	require.NoError(t, auth.RegisterActiveCredential(config))
	return config
}

func machineCredentialValue(t *testing.T) (string, *rsa.PrivateKey) {
	t.Helper()
	key, err := machineenrollment.GenerateKey()
	require.NoError(t, err)
	scratch := configuration.NewWithOpts()
	require.NoError(t, machinecredential.Publish(scratch, machinecredential.Credential{ClientID: "client-1", Key: key}))
	return scratch.GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE), key
}

func oauthTokenValue(t *testing.T, accessToken string, expiry time.Time) string {
	t.Helper()
	value, err := json.Marshal(&oauth2.Token{AccessToken: accessToken, TokenType: "bearer", RefreshToken: "refresh-" + accessToken, Expiry: expiry.UTC()})
	require.NoError(t, err)
	return string(value)
}

type credentialOrderCase struct {
	name string
	// stored is what the user's file holds. A nil value is written, then deleted.
	stored func(t *testing.T, server *fakeapi.Server) map[string]any
	// env is set in memory only, as the CLI does for environment variables and the OAuth flag.
	env map[string]any
	// system is the content of the system scope file, or nil when there is none.
	system   func(t *testing.T, server *fakeapi.Server) *systemFile
	wantKind auth.CredentialKind
	check    func(t *testing.T, server *fakeapi.Server, req *http.Request, err error)
}

func registeredMachine(t *testing.T, server *fakeapi.Server) string {
	t.Helper()
	value, key := machineCredentialValue(t)
	server.RegisterClient("client-1", &key.PublicKey)
	return value
}

// registeredBoundMachine returns a user scope credential for "client-1" that carries the fake API as its origin.
func registeredBoundMachine(t *testing.T, server *fakeapi.Server) string {
	t.Helper()
	key, err := machineenrollment.GenerateKey()
	require.NoError(t, err)
	scratch := configuration.NewWithOpts()
	require.NoError(t, machinecredential.Publish(scratch, machinecredential.Credential{ClientID: "client-1", Key: key, Origin: server.URL}))
	server.RegisterClient("client-1", &key.PublicKey)
	return scratch.GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
}

func sendsMachineToken(t *testing.T, server *fakeapi.Server, req *http.Request, err error) {
	t.Helper()
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(req.Header.Get("Authorization"), "Bearer "), "a bearer token is sent")
	resp, doErr := server.Client().Do(req)
	require.NoError(t, doErr)
	t.Cleanup(func() { _ = resp.Body.Close() })
	assert.Equal(t, http.StatusOK, resp.StatusCode, "the API accepts the machine token")
	assert.Equal(t, 1, server.TokenRequests, "the machine token is minted with an assertion")
}

func sendsHeader(want string) func(*testing.T, *fakeapi.Server, *http.Request, error) {
	return func(t *testing.T, server *fakeapi.Server, req *http.Request, err error) {
		t.Helper()
		require.NoError(t, err)
		assert.Equal(t, want, req.Header.Get("Authorization"))
		assert.Zero(t, server.TokenAttempts(), "no machine token is minted")
	}
}

func failsWithoutHeader(wantErr string) func(*testing.T, *fakeapi.Server, *http.Request, error) {
	return func(t *testing.T, _ *fakeapi.Server, req *http.Request, err error) {
		t.Helper()
		require.ErrorContains(t, err, wantErr)
		assert.Empty(t, req.Header.Values("Authorization"))
		assert.Empty(t, req.Header.Values("Session-Token"))
	}
}

type systemFile struct {
	content string
}

// systemMachine returns the value of a system scope credential for "system-client", bound to the fake API, and
// registers the client when register is set.
func systemMachine(t *testing.T, server *fakeapi.Server, register bool) string {
	t.Helper()
	key, err := machineenrollment.GenerateKey()
	require.NoError(t, err)
	scratch := configuration.NewWithOpts()
	require.NoError(t, machinecredential.Publish(scratch, machinecredential.Credential{ClientID: "system-client", Key: key, Origin: server.URL}))
	if register {
		server.RegisterClient("system-client", &key.PublicKey)
	}
	return scratch.GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
}

func systemDocument(t *testing.T, value string) string {
	t.Helper()
	doc, err := json.Marshal(map[string]string{machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE: value})
	require.NoError(t, err)
	return string(doc)
}

// attachSystemFile turns the system scope on and installs the system credential and the router on config as the engine does, over a file the test user owns.
func attachSystemFile(t *testing.T, config configuration.Configuration, file *systemFile) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the system scope is off on Windows")
	}
	root := t.TempDir()
	require.NoError(t, os.Chmod(root, 0o755))
	baseDir := filepath.Join(root, "snyk")
	require.NoError(t, os.MkdirAll(baseDir, 0o755))
	if file != nil {
		path := filepath.Join(baseDir, "snyk.json")
		require.NoError(t, os.WriteFile(path, []byte(file.content), 0o644))
		require.NoError(t, os.Chmod(path, 0o644))
	}
	useSystemBaseDir(t, baseDir, root)
	machinecredential.RegisterSystemCredential(config, nil)
	config.SetStorage(machinecredential.NewRouter(config.GetStorage()))
	config.Set(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, true)
}

// useSystemBaseDir makes the application storage read the system scope file under baseDir, trusting the test user up to root.
func useSystemBaseDir(t *testing.T, baseDir, root string) {
	t.Helper()
	prevDir, prevTrust := machinecredential.SystemEnrollBaseDir, machinecredential.SystemEnrollTrust
	machinecredential.SystemEnrollBaseDir = func() (string, error) { return baseDir, nil }
	machinecredential.SystemEnrollTrust = []machinecredential.SystemReaderOption{
		machinecredential.WithTrustedOwner(uint32(os.Getuid())), //nolint:gosec // a uid fits in uint32
		machinecredential.WithTrustRoot(root),
	}
	t.Cleanup(func() {
		machinecredential.SystemEnrollBaseDir, machinecredential.SystemEnrollTrust = prevDir, prevTrust
	})
}

// unsignedToken returns an access token whose claims the client reads, as the fake API mints them.
func unsignedToken(t *testing.T, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	require.NoError(t, err)
	return base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + "." + base64.RawURLEncoding.EncodeToString(payload) + "."
}

func Test_CredentialOrder(t *testing.T) {
	flagOn := map[string]any{configuration.FF_OAUTH_AUTH_FLOW_ENABLED: true}
	flagOff := map[string]any{configuration.FF_OAUTH_AUTH_FLOW_ENABLED: false}
	valid := time.Now().Add(20 * time.Minute)
	euMachineToken := unsignedToken(t, map[string]any{"aud": []string{"https://api.eu.snyk.io"}, "azp": "client-1"})
	userLoginToken := unsignedToken(t, map[string]any{"aud": []string{"https://api.eu.snyk.io"}, "azp": "user-client"})
	expired := time.Now().Add(-time.Minute)
	cachedMachineToken := unsignedToken(t, map[string]any{"azp": "client-1"})

	cases := []credentialOrderCase{
		{
			name:     "nothing stored adds no header",
			stored:   func(*testing.T, *fakeapi.Server) map[string]any { return nil },
			env:      flagOn,
			wantKind: auth.CredentialKindNone,
			check: func(t *testing.T, _ *fakeapi.Server, req *http.Request, err error) {
				t.Helper()
				require.NoError(t, err)
				assert.Empty(t, req.Header.Values("Authorization"))
			},
		},
		{
			name: "login: OAuth token is sent",
			stored: func(t *testing.T, _ *fakeapi.Server) map[string]any {
				t.Helper()
				return map[string]any{auth.CONFIG_KEY_OAUTH_TOKEN: oauthTokenValue(t, "user-access", valid)}
			},
			env:      flagOn,
			wantKind: auth.CredentialKindUser,
			check:    sendsHeader("Bearer user-access"),
		},
		{
			name: "login: API token is sent",
			stored: func(*testing.T, *fakeapi.Server) map[string]any {
				return map[string]any{configuration.AUTHENTICATION_TOKEN: "api-token"}
			},
			env:      flagOn,
			wantKind: auth.CredentialKindUser,
			check:    sendsHeader("token api-token"),
		},
		{
			name: "login with the OAuth flag off: API token is sent, not the stored OAuth token",
			stored: func(t *testing.T, _ *fakeapi.Server) map[string]any {
				t.Helper()
				return map[string]any{
					auth.CONFIG_KEY_OAUTH_TOKEN:        oauthTokenValue(t, "ignored", valid),
					configuration.AUTHENTICATION_TOKEN: "api-token",
				}
			},
			env:      flagOff,
			wantKind: auth.CredentialKindUser,
			check:    sendsHeader("token api-token"),
		},
		{
			name: "login with the OAuth flag off and only an OAuth token: nothing is active and no header is sent",
			stored: func(t *testing.T, _ *fakeapi.Server) map[string]any {
				t.Helper()
				return map[string]any{auth.CONFIG_KEY_OAUTH_TOKEN: oauthTokenValue(t, "user-access", valid)}
			},
			env:      flagOff,
			wantKind: auth.CredentialKindNone,
			check:    sendsHeader(""),
		},
		{
			name: "bearer token with the OAuth flag off: sent instead of the machine credential",
			stored: func(t *testing.T, server *fakeapi.Server) map[string]any {
				t.Helper()
				return map[string]any{machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE: registeredMachine(t, server)}
			},
			env:      map[string]any{configuration.FF_OAUTH_AUTH_FLOW_ENABLED: false, configuration.AUTHENTICATION_BEARER_TOKEN: "env-bearer"},
			wantKind: auth.CredentialKindUser,
			check:    sendsHeader("Bearer env-bearer"),
		},
		{
			name: "enroll: machine credential mints a machine token",
			stored: func(t *testing.T, server *fakeapi.Server) map[string]any {
				t.Helper()
				return map[string]any{machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE: registeredMachine(t, server)}
			},
			env:      flagOn,
			wantKind: auth.CredentialKindMachine,
			check:    sendsMachineToken,
		},
		{
			name: "enroll after a login whose token was not removed: the API token wins over the machine credential",
			stored: func(t *testing.T, server *fakeapi.Server) map[string]any {
				t.Helper()
				return map[string]any{
					machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE: registeredMachine(t, server),
					configuration.AUTHENTICATION_TOKEN:                    "old-api-token",
				}
			},
			env:      flagOn,
			wantKind: auth.CredentialKindUser,
			check:    sendsHeader("token old-api-token"),
		},
		{
			name: "enroll: expired cached machine token is minted again",
			stored: func(t *testing.T, server *fakeapi.Server) map[string]any {
				t.Helper()
				return map[string]any{
					machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE: registeredMachine(t, server),
					auth.CONFIG_KEY_MACHINE_TOKEN:                         oauthTokenValue(t, "expired-machine", expired),
				}
			},
			env:      flagOn,
			wantKind: auth.CredentialKindMachine,
			check:    sendsMachineToken,
		},
		{
			name: "enroll: valid cached machine token is sent without minting",
			stored: func(t *testing.T, server *fakeapi.Server) map[string]any {
				t.Helper()
				return map[string]any{
					machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE: registeredMachine(t, server),
					auth.CONFIG_KEY_MACHINE_TOKEN:                         oauthTokenValue(t, cachedMachineToken, valid),
				}
			},
			env:      flagOn,
			wantKind: auth.CredentialKindMachine,
			check:    sendsHeader("Bearer " + cachedMachineToken),
		},
		{
			name: "enroll: a valid cached machine token of another client is not sent, a new one is minted",
			stored: func(t *testing.T, server *fakeapi.Server) map[string]any {
				t.Helper()
				return map[string]any{
					machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE: registeredMachine(t, server),
					auth.CONFIG_KEY_MACHINE_TOKEN:                         oauthTokenValue(t, unsignedToken(t, map[string]any{"aud": []string{server.URL}, "azp": "system-client"}), valid),
				}
			},
			env:      flagOn,
			wantKind: auth.CredentialKindMachine,
			check:    sendsMachineToken,
		},
		{
			name: "enroll with an origin: a valid cached machine token for another audience is not sent, a new one is minted",
			stored: func(t *testing.T, server *fakeapi.Server) map[string]any {
				t.Helper()
				return map[string]any{
					machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE: registeredBoundMachine(t, server),
					auth.CONFIG_KEY_MACHINE_TOKEN:                         oauthTokenValue(t, euMachineToken, valid),
				}
			},
			env:      flagOn,
			wantKind: auth.CredentialKindMachine,
			check:    sendsMachineToken,
		},
		{
			name: "enroll without an origin: a valid cached machine token of any audience is sent without minting",
			stored: func(t *testing.T, server *fakeapi.Server) map[string]any {
				t.Helper()
				return map[string]any{
					machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE: registeredMachine(t, server),
					auth.CONFIG_KEY_MACHINE_TOKEN:                         oauthTokenValue(t, euMachineToken, valid),
				}
			},
			env:      flagOn,
			wantKind: auth.CredentialKindMachine,
			check:    sendsHeader("Bearer " + euMachineToken),
		},
		{
			name: "enrolled before the machine token had its own key: a fresh machine token is minted, not the old one sent",
			stored: func(t *testing.T, server *fakeapi.Server) map[string]any {
				t.Helper()
				return map[string]any{
					machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE: registeredMachine(t, server),
					auth.CONFIG_KEY_OAUTH_TOKEN:                           oauthTokenValue(t, euMachineToken, valid),
				}
			},
			env:      flagOn,
			wantKind: auth.CredentialKindMachine,
			check: func(t *testing.T, server *fakeapi.Server, req *http.Request, err error) {
				t.Helper()
				sendsMachineToken(t, server, req, err)
				assert.NotContains(t, req.Header.Get("Authorization"), euMachineToken)
			},
		},
		{
			name: "enrolled and logged in with another client: the user token wins over the machine credential",
			stored: func(t *testing.T, server *fakeapi.Server) map[string]any {
				t.Helper()
				return map[string]any{
					machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE: registeredMachine(t, server),
					auth.CONFIG_KEY_OAUTH_TOKEN:                           oauthTokenValue(t, userLoginToken, valid),
				}
			},
			env:      flagOn,
			wantKind: auth.CredentialKindUser,
			check:    sendsHeader("Bearer " + userLoginToken),
		},
		{
			name: "machine token without a machine credential: nothing is active and no header is sent",
			stored: func(t *testing.T, _ *fakeapi.Server) map[string]any {
				t.Helper()
				return map[string]any{auth.CONFIG_KEY_MACHINE_TOKEN: oauthTokenValue(t, "orphan-machine", valid)}
			},
			env:      flagOn,
			wantKind: auth.CredentialKindNone,
			check:    sendsHeader(""),
		},
		{
			name: "revoked machine client and an old API token: the API token is sent",
			stored: func(t *testing.T, server *fakeapi.Server) map[string]any {
				t.Helper()
				value := registeredMachine(t, server)
				server.RevokeClient("client-1")
				return map[string]any{
					machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE: value,
					configuration.AUTHENTICATION_TOKEN:                    "old-api-token",
				}
			},
			env:      flagOn,
			wantKind: auth.CredentialKindUser,
			check:    sendsHeader("token old-api-token"),
		},
		{
			name: "enroll with an env token: the OAuth flag is off and the env token is sent",
			stored: func(t *testing.T, server *fakeapi.Server) map[string]any {
				t.Helper()
				return map[string]any{machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE: registeredMachine(t, server)}
			},
			env:      map[string]any{configuration.FF_OAUTH_AUTH_FLOW_ENABLED: false, configuration.AUTHENTICATION_TOKEN: "env-token"},
			wantKind: auth.CredentialKindUser,
			check:    sendsHeader("token env-token"),
		},
		{
			name: "empty machine credential falls through to the user token",
			stored: func(*testing.T, *fakeapi.Server) map[string]any {
				return map[string]any{
					machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE: "",
					configuration.AUTHENTICATION_TOKEN:                    "api-token",
				}
			},
			env:      flagOn,
			wantKind: auth.CredentialKindUser,
			check:    sendsHeader("token api-token"),
		},
		{
			name: "corrupt machine credential with the OAuth flag off: the user token is sent",
			stored: func(*testing.T, *fakeapi.Server) map[string]any {
				return map[string]any{
					machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE: "{not json",
					configuration.AUTHENTICATION_TOKEN:                    "api-token",
				}
			},
			env:      flagOff,
			wantKind: auth.CredentialKindUser,
			check:    sendsHeader("token api-token"),
		},
		{
			name: "corrupt machine credential with the OAuth flag on: the user token is sent",
			stored: func(*testing.T, *fakeapi.Server) map[string]any {
				return map[string]any{
					machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE: "{not json",
					configuration.AUTHENTICATION_TOKEN:                    "api-token",
				}
			},
			env:      flagOn,
			wantKind: auth.CredentialKindUser,
			check:    sendsHeader("token api-token"),
		},
		{
			name: "expiry: OAuth token that cannot refresh fails and never sends the API token or a machine token",
			stored: func(t *testing.T, _ *fakeapi.Server) map[string]any {
				t.Helper()
				return map[string]any{
					auth.CONFIG_KEY_OAUTH_TOKEN:        oauthTokenValue(t, "expired-user", expired),
					configuration.AUTHENTICATION_TOKEN: "old-api-token",
				}
			},
			env:      flagOn,
			wantKind: auth.CredentialKindUser,
			check: func(t *testing.T, server *fakeapi.Server, req *http.Request, err error) {
				t.Helper()
				require.Error(t, err)
				assert.Empty(t, req.Header.Values("Authorization"))
				assert.Empty(t, req.Header.Values("Session-Token"))
				assert.Zero(t, server.TokenRequests, "no machine token is minted")
			},
		},
		{
			name: "logout: user token keys deleted, machine credential still used",
			stored: func(t *testing.T, server *fakeapi.Server) map[string]any {
				t.Helper()
				return map[string]any{
					machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE: registeredMachine(t, server),
					auth.CONFIG_KEY_OAUTH_TOKEN:                           nil,
					configuration.AUTHENTICATION_TOKEN:                    nil,
				}
			},
			env:      flagOn,
			wantKind: auth.CredentialKindMachine,
			check:    sendsMachineToken,
		},
		{
			name:     "broken system scope file: every request fails naming the file",
			stored:   func(*testing.T, *fakeapi.Server) map[string]any { return nil },
			system:   func(*testing.T, *fakeapi.Server) *systemFile { return &systemFile{content: `{"half":`} },
			env:      flagOn,
			wantKind: auth.CredentialKindMachine,
			check: func(t *testing.T, server *fakeapi.Server, req *http.Request, err error) {
				t.Helper()
				failsWithoutHeader("snyk.json")(t, server, req, err)
				assert.Equal(t, 1, strings.Count(err.Error(), "cannot be used"), err.Error())
			},
		},
		{
			name: "system scope and a corrupt user scope machine credential: fails, never the system scope credential",
			stored: func(*testing.T, *fakeapi.Server) map[string]any {
				return map[string]any{machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE: "{not json"}
			},
			system: func(t *testing.T, server *fakeapi.Server) *systemFile {
				t.Helper()
				return &systemFile{content: systemDocument(t, systemMachine(t, server, true))}
			},
			env:      flagOn,
			wantKind: auth.CredentialKindMachine,
			check:    failsWithoutHeader("machine authentication failed, the stored machine credential cannot be used"),
		},
		{
			name: "system scope with a cached token for its origin and client: the token is reused",
			stored: func(t *testing.T, server *fakeapi.Server) map[string]any {
				t.Helper()
				return map[string]any{auth.CONFIG_KEY_MACHINE_TOKEN: oauthTokenValue(t, unsignedToken(t, map[string]any{"aud": []string{server.URL}, "azp": "system-client"}), valid)}
			},
			system: func(t *testing.T, server *fakeapi.Server) *systemFile {
				t.Helper()
				return &systemFile{content: systemDocument(t, systemMachine(t, server, true))}
			},
			env:      flagOn,
			wantKind: auth.CredentialKindMachine,
			check: func(t *testing.T, server *fakeapi.Server, req *http.Request, err error) {
				t.Helper()
				require.NoError(t, err)
				assert.NotEmpty(t, req.Header.Get("Authorization"))
				assert.Zero(t, server.TokenAttempts(), "the cached token is reused")
			},
		},
		{
			name: "system scope with a cached token for another origin: a new token is minted",
			stored: func(t *testing.T, _ *fakeapi.Server) map[string]any {
				t.Helper()
				return map[string]any{auth.CONFIG_KEY_MACHINE_TOKEN: oauthTokenValue(t, unsignedToken(t, map[string]any{"aud": []string{"https://api.eu.snyk.io"}, "azp": "system-client"}), valid)}
			},
			system: func(t *testing.T, server *fakeapi.Server) *systemFile {
				t.Helper()
				return &systemFile{content: systemDocument(t, systemMachine(t, server, true))}
			},
			env:      flagOn,
			wantKind: auth.CredentialKindMachine,
			check:    sendsMachineToken,
		},
		{
			name: "system scope with a cached token of another client: a new token is minted",
			stored: func(t *testing.T, server *fakeapi.Server) map[string]any {
				t.Helper()
				return map[string]any{auth.CONFIG_KEY_MACHINE_TOKEN: oauthTokenValue(t, unsignedToken(t, map[string]any{"aud": []string{server.URL}, "azp": "planted-client"}), valid)}
			},
			system: func(t *testing.T, server *fakeapi.Server) *systemFile {
				t.Helper()
				return &systemFile{content: systemDocument(t, systemMachine(t, server, true))}
			},
			env:      flagOn,
			wantKind: auth.CredentialKindMachine,
			check:    sendsMachineToken,
		},
		{
			name: "logout: user token keys deleted, nothing else stored",
			stored: func(*testing.T, *fakeapi.Server) map[string]any {
				return map[string]any{auth.CONFIG_KEY_OAUTH_TOKEN: nil, configuration.AUTHENTICATION_TOKEN: nil}
			},
			env:      flagOn,
			wantKind: auth.CredentialKindNone,
			check: func(t *testing.T, _ *fakeapi.Server, req *http.Request, err error) {
				t.Helper()
				require.NoError(t, err)
				assert.Empty(t, req.Header.Values("Authorization"))
			},
		},
	}

	for _, source := range configSources {
		for _, tc := range cases {
			t.Run(source.name+"/"+tc.name, func(t *testing.T) {
				server := fakeapi.NewServer(t)
				config := source.open(t, tc.stored(t, server))
				if tc.system != nil {
					attachSystemFile(t, config, tc.system(t, server))
				}
				config.Set(configuration.API_URL, server.URL)
				for key, value := range tc.env {
					config.Set(key, value)
				}

				assert.Equal(t, string(tc.wantKind), config.GetString(auth.CONFIG_KEY_ACTIVE_CREDENTIAL))

				req, err := http.NewRequest(http.MethodGet, server.URL+"/rest/whoami", http.NoBody)
				require.NoError(t, err)
				err = auth.CreateAuthenticator(config, server.Client()).AddAuthenticationHeader(req)
				tc.check(t, server, req, err)
			})
		}
	}
}

func Test_CreateAuthenticator_CreatedBeforeALoginSendsTheTokenOfTheLogin(t *testing.T) {
	config := withActiveCredential(t, configuration.NewWithOpts())
	authenticator := auth.CreateAuthenticator(config, http.DefaultClient)

	config.Set(configuration.AUTHENTICATION_TOKEN, "api-token")

	req, err := http.NewRequest(http.MethodGet, "http://localhost/", http.NoBody)
	require.NoError(t, err)
	require.NoError(t, authenticator.AddAuthenticationHeader(req))
	assert.Equal(t, "token api-token", req.Header.Get("Authorization"))
}

func Test_CreateAuthenticator_CreatedBeforeAnEnrolmentStopsSendingTheUserToken(t *testing.T) {
	config := withActiveCredential(t, configuration.NewWithOpts())
	config.Set(configuration.FF_OAUTH_AUTH_FLOW_ENABLED, true)
	config.Set(configuration.AUTHENTICATION_TOKEN, "api-token")
	authenticator := auth.CreateAuthenticator(config, http.DefaultClient)

	value, _ := machineCredentialValue(t)
	config.Set(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, value)
	config.Unset(configuration.AUTHENTICATION_TOKEN)

	req, err := http.NewRequest(http.MethodGet, "http://localhost/", http.NoBody)
	require.NoError(t, err)
	require.NoError(t, authenticator.AddAuthenticationHeader(req))
	assert.Empty(t, req.Header.Values("Authorization"), "the user token is not sent once the machine is the active credential")
}

func Test_CreateAuthenticator_WithoutTheActiveCredentialComputesItWithoutChangingTheConfiguration(t *testing.T) {
	cases := []struct {
		name   string
		values func(t *testing.T, server *fakeapi.Server) map[string]any
		check  func(t *testing.T, server *fakeapi.Server, req *http.Request, err error)
	}{
		{
			name: "API token: sent",
			values: func(*testing.T, *fakeapi.Server) map[string]any {
				return map[string]any{configuration.AUTHENTICATION_TOKEN: "api-token"}
			},
			check: sendsHeader("token api-token"),
		},
		{
			name: "machine credential with the OAuth flag on: machine token sent",
			values: func(t *testing.T, server *fakeapi.Server) map[string]any {
				t.Helper()
				return map[string]any{
					machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE: registeredMachine(t, server),
					configuration.FF_OAUTH_AUTH_FLOW_ENABLED:              true,
				}
			},
			check: sendsMachineToken,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := fakeapi.NewServer(t)
			config := configuration.NewWithOpts()
			config.Set(configuration.API_URL, server.URL)
			for key, value := range tc.values(t, server) {
				config.Set(key, value)
			}

			req, err := http.NewRequest(http.MethodGet, server.URL+"/rest/whoami", http.NoBody)
			require.NoError(t, err)
			err = auth.CreateAuthenticator(config, server.Client()).AddAuthenticationHeader(req)
			tc.check(t, server, req, err)
			assert.Empty(t, config.GetString(auth.CONFIG_KEY_ACTIVE_CREDENTIAL), "the configuration is not changed")
		})
	}
}

func Test_ActiveCredential_IgnoresAValueSetFromOutside(t *testing.T) {
	config := withActiveCredential(t, configuration.NewWithOpts())
	config.Set(configuration.AUTHENTICATION_TOKEN, "api-token")
	config.Set(auth.CONFIG_KEY_ACTIVE_CREDENTIAL, string(auth.CredentialKindMachine))

	assert.Equal(t, string(auth.CredentialKindUser), config.GetString(auth.CONFIG_KEY_ACTIVE_CREDENTIAL))
}

func Test_ActiveCredential_FollowsAChangeOfItsInputsWithCachingOn(t *testing.T) {
	config := withActiveCredential(t, configuration.NewWithOpts(configuration.WithCachingEnabled(time.Hour)))
	config.Set(configuration.FF_OAUTH_AUTH_FLOW_ENABLED, true)
	require.Equal(t, string(auth.CredentialKindNone), config.GetString(auth.CONFIG_KEY_ACTIVE_CREDENTIAL))

	config.Set(configuration.AUTHENTICATION_TOKEN, "api-token")
	assert.Equal(t, string(auth.CredentialKindUser), config.GetString(auth.CONFIG_KEY_ACTIVE_CREDENTIAL))

	value, _ := machineCredentialValue(t)
	config.Set(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE, value)
	assert.Equal(t, string(auth.CredentialKindUser), config.GetString(auth.CONFIG_KEY_ACTIVE_CREDENTIAL))

	config.Unset(configuration.AUTHENTICATION_TOKEN)
	assert.Equal(t, string(auth.CredentialKindMachine), config.GetString(auth.CONFIG_KEY_ACTIVE_CREDENTIAL))

	config.Set(configuration.FF_OAUTH_AUTH_FLOW_ENABLED, false)
	assert.Equal(t, string(auth.CredentialKindNone), config.GetString(auth.CONFIG_KEY_ACTIVE_CREDENTIAL))
}

func Test_MachineToken_IsCachedUnderItsOwnKey(t *testing.T) {
	server := fakeapi.NewServer(t)
	config := configSources[1].open(t, map[string]any{machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE: registeredMachine(t, server)})
	config.Set(configuration.API_URL, server.URL)
	config.Set(configuration.FF_OAUTH_AUTH_FLOW_ENABLED, true)

	req, err := http.NewRequest(http.MethodGet, server.URL+"/rest/whoami", http.NoBody)
	require.NoError(t, err)
	require.NoError(t, auth.CreateAuthenticator(config, server.Client()).AddAuthenticationHeader(req))

	next := configuration.NewWithOpts(configuration.WithFiles("snyk"))
	sent := strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")
	require.NotEmpty(t, sent)
	assert.Contains(t, next.GetString(auth.CONFIG_KEY_MACHINE_TOKEN), sent)
	assert.Empty(t, next.GetString(auth.CONFIG_KEY_OAUTH_TOKEN), "the OAuth key holds only user tokens")
}

func Test_MachineToken_AClientSecretLoginWhoseMachineCredentialDeleteFailedSendsTheUserToken(t *testing.T) {
	server := fakeapi.NewServer(t)
	userToken := oauthTokenValue(t, "client-secret-user", time.Now().Add(20*time.Minute))
	// a client-secret login whose machine credential delete failed
	config := configSources[1].open(t, map[string]any{
		machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE: registeredMachine(t, server),
		auth.CONFIG_KEY_OAUTH_TOKEN:                           userToken,
		auth.CONFIG_KEY_MACHINE_TOKEN:                         oauthTokenValue(t, "expired-machine", time.Now().Add(-time.Minute)),
	})
	config.Set(configuration.API_URL, server.URL)
	config.Set(configuration.FF_OAUTH_AUTH_FLOW_ENABLED, true)

	req, err := http.NewRequest(http.MethodGet, server.URL+"/rest/whoami", http.NoBody)
	require.NoError(t, err)
	sendsHeader("Bearer client-secret-user")(t, server, req, auth.CreateAuthenticator(config, server.Client()).AddAuthenticationHeader(req))

	assert.Equal(t, userToken, configuration.NewWithOpts(configuration.WithFiles("snyk")).GetString(auth.CONFIG_KEY_OAUTH_TOKEN))
}

func Test_MachineToken_MintedByAnotherProcessIsReadInsteadOfMintingAgain(t *testing.T) {
	server := fakeapi.NewServer(t)
	config := configSources[1].open(t, map[string]any{machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE: registeredMachine(t, server)})
	config.Set(configuration.API_URL, server.URL)
	config.Set(configuration.FF_OAUTH_AUTH_FLOW_ENABLED, true)
	authenticator := auth.CreateAuthenticator(config, server.Client())

	other := configuration.NewWithOpts(configuration.WithFiles("snyk"))
	other.PersistInStorage(auth.CONFIG_KEY_MACHINE_TOKEN)
	otherProcessToken := unsignedToken(t, map[string]any{"azp": "client-1"})
	other.Set(auth.CONFIG_KEY_MACHINE_TOKEN, oauthTokenValue(t, otherProcessToken, time.Now().Add(20*time.Minute)))

	req, err := http.NewRequest(http.MethodGet, server.URL+"/rest/whoami", http.NoBody)
	require.NoError(t, err)
	require.NoError(t, authenticator.AddAuthenticationHeader(req))
	assert.Equal(t, "Bearer "+otherProcessToken, req.Header.Get("Authorization"))
	assert.Zero(t, server.TokenAttempts(), "no machine token is minted")
}

func Test_GetOAuthTokenFromKey(t *testing.T) {
	const key = "some_token_key"

	t.Run("valid token", func(t *testing.T) {
		config := configuration.NewWithOpts()
		config.Set(key, oauthTokenValue(t, "access-token", time.Now().Add(time.Hour)))

		token, err := auth.GetOAuthTokenFromKey(config, key)

		require.NoError(t, err)
		require.NotNil(t, token)
		assert.Equal(t, "access-token", token.AccessToken)
	})

	t.Run("empty key", func(t *testing.T) {
		token, err := auth.GetOAuthTokenFromKey(configuration.NewWithOpts(), key)

		assert.NoError(t, err)
		assert.Nil(t, token)
	})

	t.Run("invalid JSON", func(t *testing.T) {
		config := configuration.NewWithOpts()
		config.Set(key, "not-json")

		token, err := auth.GetOAuthTokenFromKey(config, key)

		var syntaxErr *json.SyntaxError
		assert.ErrorAs(t, err, &syntaxErr)
		assert.Nil(t, token)
	})
}

func Test_SystemMachineToken_AFailedMintDoesNotSendAForeignCachedTokenLater(t *testing.T) {
	server := fakeapi.NewServer(t)
	foreign := oauthTokenValue(t, unsignedToken(t, map[string]any{"aud": []string{"https://api.eu.snyk.io"}, "azp": "system-client"}), time.Now().Add(20*time.Minute))
	config := configSources[1].open(t, map[string]any{auth.CONFIG_KEY_MACHINE_TOKEN: foreign})
	attachSystemFile(t, config, &systemFile{content: systemDocument(t, systemMachine(t, server, false))})
	config.Set(configuration.API_URL, server.URL)
	config.Set(configuration.FF_OAUTH_AUTH_FLOW_ENABLED, true)
	authenticator := auth.CreateAuthenticator(config, server.Client())

	for attempt := range 2 {
		req, err := http.NewRequest(http.MethodGet, server.URL+"/rest/whoami", http.NoBody)
		require.NoError(t, err)
		err = authenticator.AddAuthenticationHeader(req)
		require.Error(t, err, "attempt %d", attempt)
		assert.Empty(t, req.Header.Values("Authorization"), "attempt %d", attempt)
	}
}
