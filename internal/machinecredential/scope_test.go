package machinecredential

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/machineenrollment"
	"github.com/snyk/go-application-framework/internal/systemscope"
	"github.com/snyk/go-application-framework/pkg/configuration"
)

const systemValue = `{"client_id":"system","private_key_pem":"pem","origin":"https://api.snyk.io"}`

// useEnrollBaseDir makes the router read and write the system scope file under baseDir, checked with trust.
func useEnrollBaseDir(t *testing.T, baseDir func() (string, error), trust ...systemscope.TrustOption) {
	t.Helper()
	prevDir, prevTrust := systemscope.EnrollBaseDir, systemscope.EnrollTrust
	systemscope.EnrollBaseDir, systemscope.EnrollTrust = baseDir, trust
	t.Cleanup(func() { systemscope.EnrollBaseDir, systemscope.EnrollTrust = prevDir, prevTrust })
}

// useSystemBaseDir makes the router read the system scope file under baseDir, checked with trust.
func useSystemBaseDir(t *testing.T, baseDir string, trust ...systemscope.TrustOption) {
	t.Helper()
	useEnrollBaseDir(t, func() (string, error) { return baseDir, nil }, trust...)
}

func newRouter(inner configuration.Storage) *systemscope.Router {
	return systemscope.NewRouter(inner, CONFIG_KEY_MACHINE_IDENTITY_STORAGE, IsSystemWrite)
}

// systemWriter is a routed configuration without a user file that writes the machine credential in system scope.
func systemWriter(t *testing.T) configuration.Configuration {
	t.Helper()
	config := configuration.NewWithOpts()
	config.SetStorage(newRouter(config.GetStorage()))
	config.PersistInStorage(CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
	config.Set(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, true)
	config.Set(CONFIG_KEY_SCOPE, ScopeSystem)
	return config
}

// newSystemBaseDir returns a base directory below a fresh trust root owned by the test user, which the router reads.
func newSystemBaseDir(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the system scope is off on Windows")
	}
	root := t.TempDir()
	baseDir := filepath.Join(root, "snyk")
	require.NoError(t, os.Mkdir(baseDir, 0o755))
	useSystemBaseDir(t, baseDir, systemscope.WithTrustedOwner(uint32(os.Getuid())), systemscope.WithTrustRoot(root)) //nolint:gosec // a uid fits in uint32
	return baseDir
}

// newRoutedConfig returns a configuration with the system credential and the router, as the application builds it.
func newRoutedConfig(logger *zerolog.Logger) configuration.Configuration {
	config := configuration.NewWithOpts()
	RegisterSystemCredential(config, logger)
	config.SetStorage(newRouter(config.GetStorage()))
	return config
}

func quoteJSON(s string) string {
	quoted, _ := json.Marshal(s) //nolint:errcheck // a string always encodes
	return string(quoted)
}

func writeSystemFile(t *testing.T, baseDir, profileName, value string) {
	t.Helper()
	path, err := systemscope.FilePath(baseDir, profileName)
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(`{"`+CONFIG_KEY_MACHINE_IDENTITY_STORAGE+`":`+quoteJSON(value)+`}`), 0o644))
}

func newSystemScopeConfig(t *testing.T) configuration.Configuration {
	t.Helper()
	config := newRoutedConfig(nil)
	config.Set(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, true)
	return config
}

func TestSystemCredential_WithoutARouterNeverReadsTheFile(t *testing.T) {
	baseDir := t.TempDir()
	useSystemBaseDir(t, baseDir)
	require.NoError(t, os.WriteFile(filepath.Join(baseDir, "snyk.json"), []byte("not JSON"), 0o644))
	config := configuration.NewWithOpts()
	RegisterSystemCredential(config, nil)
	config.Set(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, true)

	value, err := config.GetWithError(CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
	require.NoError(t, err)
	assert.Empty(t, value)
}

func TestSystemCredential_ConcurrentResolvesAgree(t *testing.T) {
	baseDir := newSystemBaseDir(t)
	writeSystemFile(t, baseDir, "", systemValue)
	config := newSystemScopeConfig(t)

	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			value, _ := config.GetWithError(CONFIG_KEY_MACHINE_IDENTITY_STORAGE) //nolint:errcheck // test values are not credentials
			assert.Equal(t, systemValue, value)
		})
	}
	wg.Wait()
}

func TestSystemCredential_AnUnusableBaseDirectoryIsReportedOnce(t *testing.T) {
	logs := &bytes.Buffer{}
	logger := zerolog.New(logs)
	useSystemBaseDir(t, "")
	config := newRoutedConfig(&logger)
	config.Set(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, true)

	assert.Empty(t, config.GetString(CONFIG_KEY_MACHINE_IDENTITY_STORAGE))
	assert.Empty(t, config.GetString(CONFIG_KEY_MACHINE_IDENTITY_STORAGE))
	assert.Equal(t, 1, strings.Count(logs.String(), `"level":"warn"`))
	assert.Contains(t, logs.String(), "system configuration directory")
}

func encodeFields(t *testing.T, fields map[string]string) string {
	t.Helper()
	value, err := json.Marshal(fields)
	require.NoError(t, err)
	return string(value)
}

func validKeyPEM(t *testing.T) string {
	t.Helper()
	key, err := machineenrollment.GenerateKey()
	require.NoError(t, err)
	pemBytes, err := machineenrollment.EncodeKeyPEM(key)
	require.NoError(t, err)
	return string(pemBytes)
}

func systemConfigWith(t *testing.T, value string) configuration.Configuration {
	t.Helper()
	baseDir := newSystemBaseDir(t)
	writeSystemFile(t, baseDir, "", value)
	return newSystemScopeConfig(t)
}

func TestLoadIdentity_ACredentialFromTheSystemFileIsBound(t *testing.T) {
	config := systemConfigWith(t, encodeFields(t, map[string]string{
		"client_id": "machine-client", "private_key_pem": validKeyPEM(t), "origin": "HTTPS://API.EU.SNYK.IO:443/path",
	}))

	identity, err := LoadIdentity(config)

	require.NoError(t, err)
	assert.Equal(t, "machine-client", identity.ClientID)
	assert.Equal(t, "https://api.eu.snyk.io", identity.Origin)
	assert.NotNil(t, identity.Signer)
	assert.Equal(t, "https://api.eu.snyk.io", BoundOrigin(config))
}

func TestLoadIdentity_ABrokenSystemCredentialNamesTheFileWithoutItsContent(t *testing.T) {
	keyPEM := validKeyPEM(t)
	for name, value := range map[string]string{
		"not JSON":     `{"client_id":"machine-client","private_key_pem":"` + strings.ReplaceAll(keyPEM, "\n", `\n`),
		"no client id": encodeFields(t, map[string]string{"private_key_pem": keyPEM, "origin": "https://api.snyk.io"}),
		"no key":       encodeFields(t, map[string]string{"client_id": "c", "origin": "https://api.snyk.io"}),
		"no origin":    encodeFields(t, map[string]string{"client_id": "c", "private_key_pem": keyPEM}),
		"bad origin":   encodeFields(t, map[string]string{"client_id": "c", "private_key_pem": keyPEM, "origin": "ftp://x"}),
		"bad key":      encodeFields(t, map[string]string{"client_id": "c", "private_key_pem": "secret-material", "origin": "https://api.snyk.io"}),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := LoadIdentity(systemConfigWith(t, value))

			require.Error(t, err)
			assert.NotErrorIs(t, err, ErrNotEnrolled)
			assert.Contains(t, err.Error(), "snyk.json")
			assert.NotContains(t, err.Error(), "secret-material")
			for _, line := range strings.Split(keyPEM, "\n") {
				if len(line) > 16 && !strings.HasPrefix(line, "-----") {
					assert.NotContains(t, err.Error(), line)
				}
			}
		})
	}
}

func TestLoad_GivenAUserScopeCredentialWithoutAnOrigin_WhenLoaded_ThenItIsAccepted(t *testing.T) {
	config := systemConfigWith(t, "")
	config.Set(CONFIG_KEY_MACHINE_IDENTITY_STORAGE, encodeFields(t, map[string]string{"client_id": "user-client", "private_key_pem": validKeyPEM(t)}))

	credential, err := Load(config)

	require.NoError(t, err)
	assert.Equal(t, "user-client", credential.ClientID)
	assert.Empty(t, credential.Origin)
}

func TestLoad_GivenNoScopeHoldsACredential_WhenLoaded_ThenItIsNotEnrolled(t *testing.T) {
	config := systemConfigWith(t, "")

	_, err := Load(config)
	assert.ErrorIs(t, err, ErrNotEnrolled)
	_, err = LoadIdentity(config)
	assert.ErrorIs(t, err, ErrNotEnrolled)
}

func TestBoundOrigin_ReadsOnlyTheOrigin(t *testing.T) {
	for name, tc := range map[string]struct{ value, want string }{
		"unparsed key": {value: encodeFields(t, map[string]string{"client_id": "c", "private_key_pem": "not parsed", "origin": "https://api.snyk.io"}), want: "https://api.snyk.io"},
		"not JSON":     {value: `{"origin":"https://api.snyk.io"`},
		"no origin":    {value: encodeFields(t, map[string]string{"client_id": "c"})},
		"bad origin":   {value: encodeFields(t, map[string]string{"client_id": "c", "origin": "ftp://x"})},
	} {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, BoundOrigin(systemConfigWith(t, tc.value)))
		})
	}
}

func TestSecretTerms_CoverAnUndecodableSystemValue(t *testing.T) {
	keyPEM := validKeyPEM(t)
	config := systemConfigWith(t, `{"client_id":"machine-client","private_key_pem":"`+strings.ReplaceAll(keyPEM, "\n", `\n`))

	terms := SecretTerms(config)

	for _, line := range strings.Split(keyPEM, "\n") {
		if len(line) >= 16 && !strings.HasPrefix(line, "-----") {
			assert.Contains(t, terms, line)
		}
	}
	assert.NotContains(t, terms, "machine-client")
}

func TestSystemCredential_AValueWithoutAnOriginIsReturnedWithItsError(t *testing.T) {
	value := encodeFields(t, map[string]string{"client_id": "c", "private_key_pem": validKeyPEM(t)})
	config := systemConfigWith(t, value)

	got, err := config.GetWithError(CONFIG_KEY_MACHINE_IDENTITY_STORAGE)

	require.ErrorContains(t, err, "no origin")
	assert.Contains(t, err.Error(), "snyk.json")
	assert.Equal(t, value, got, "the value is returned so that its key can be redacted")
}

func TestReplacedIdentity_GivenSystemScope_WhenTheBaseDirectoryIsUnusable_ThenItReportsAnError(t *testing.T) {
	for name, baseDir := range map[string]func() (string, error){
		"unknown":  func() (string, error) { return "", errors.New("no system directory") },
		"relative": func() (string, error) { return "relative/snyk", nil },
	} {
		t.Run(name, func(t *testing.T) {
			useEnrollBaseDir(t, baseDir)

			_, err := ReplacedIdentity(systemWriter(t))

			require.Error(t, err)
			assert.NotErrorIs(t, err, ErrNotEnrolled)
		})
	}
}

func TestReplacedIdentity_GivenSystemScope_WhenTheSystemFileCannotBeRead_ThenItReportsAnError(t *testing.T) {
	baseDir := newSystemBaseDir(t)
	require.NoError(t, os.MkdirAll(baseDir, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(baseDir, "snyk.json"), []byte("{not json"), 0o644))

	_, err := ReplacedIdentity(systemWriter(t))

	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrNotEnrolled)
}

func TestSystemScopeEnabled(t *testing.T) {
	assert.False(t, SystemScopeEnabled(nil))

	cfg := configuration.NewInMemory()
	assert.False(t, SystemScopeEnabled(cfg))

	cfg.Set(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, true)
	assert.True(t, SystemScopeEnabled(cfg))

	t.Run("env_var_opt_in_with_internal_prefix", func(t *testing.T) {
		t.Setenv("INTERNAL_MANAGED_MODE_SYSTEM_SCOPE_ENABLED", "true")
		envCfg := configuration.NewWithOpts(configuration.WithSupportedEnvVarPrefixes("snyk_", "internal_"))
		assert.True(t, SystemScopeEnabled(envCfg))
	})
}

func TestIsSystemWrite(t *testing.T) {
	for name, tc := range map[string]struct {
		enabled bool
		scope   string
		want    bool
	}{
		"system scope while enabled":  {enabled: true, scope: ScopeSystem, want: true},
		"system scope while disabled": {scope: ScopeSystem},
		"user scope while enabled":    {enabled: true, scope: ScopeUser},
		"no scope while enabled":      {enabled: true},
	} {
		t.Run(name, func(t *testing.T) {
			config := configuration.NewWithOpts()
			config.Set(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, tc.enabled)
			config.Set(CONFIG_KEY_SCOPE, tc.scope)

			assert.Equal(t, tc.want, IsSystemWrite(config))
		})
	}
}

func TestSystemCredential_GivenAMissingOrUntrustedFile_WhenResolved_ThenNothingIsLogged(t *testing.T) {
	for name, tc := range map[string]struct {
		arrange func(t *testing.T, baseDir string)
		wantErr bool
	}{
		"missing file": {arrange: func(*testing.T, string) {}},
		"untrusted file": {
			arrange: func(t *testing.T, baseDir string) {
				t.Helper()
				writeSystemFile(t, baseDir, "", systemValue)
				require.NoError(t, os.Chmod(filepath.Join(baseDir, "snyk.json"), 0o664))
			},
			wantErr: true,
		},
	} {
		t.Run(name, func(t *testing.T) {
			baseDir := newSystemBaseDir(t)
			tc.arrange(t, baseDir)
			logs := &bytes.Buffer{}
			logger := zerolog.New(logs)
			config := newRoutedConfig(&logger)
			config.Set(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, true)

			value, err := config.GetWithError(CONFIG_KEY_MACHINE_IDENTITY_STORAGE)

			if tc.wantErr {
				require.ErrorContains(t, err, "snyk.json")
			} else {
				require.NoError(t, err)
			}
			assert.Nil(t, value)
			assert.Empty(t, logs.String())
		})
	}
}
