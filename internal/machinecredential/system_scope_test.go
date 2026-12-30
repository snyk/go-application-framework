package machinecredential

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/configuration/profile"
)

const systemValue = `{"client_id":"system","private_key_pem":"pem","origin":"https://api.snyk.io"}`

// useSystemBaseDir makes the router read the system scope file under baseDir, checked with trust.
func useSystemBaseDir(t *testing.T, baseDir string, trust ...SystemReaderOption) {
	t.Helper()
	prevDir, prevTrust := SystemEnrollBaseDir, SystemEnrollTrust
	SystemEnrollBaseDir = func() (string, error) { return baseDir, nil }
	SystemEnrollTrust = trust
	t.Cleanup(func() { SystemEnrollBaseDir, SystemEnrollTrust = prevDir, prevTrust })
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
	useSystemBaseDir(t, baseDir, WithTrustedOwner(uint32(os.Getuid())), WithTrustRoot(root)) //nolint:gosec // a uid fits in uint32
	return baseDir
}

// newRoutedConfig returns a configuration with the system credential and the router, as the application builds it.
func newRoutedConfig(logger *zerolog.Logger) configuration.Configuration {
	config := configuration.NewWithOpts()
	RegisterSystemCredential(config, logger)
	config.SetStorage(NewRouter(config.GetStorage()))
	return config
}

func quoteJSON(s string) string {
	quoted, _ := json.Marshal(s) //nolint:errcheck // a string always encodes
	return string(quoted)
}

func writeSystemFile(t *testing.T, baseDir, profileName, value string) {
	t.Helper()
	path, err := SystemFilePath(baseDir, profileName)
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

func TestSystemCredential_FlagOffNeverReadsTheFile(t *testing.T) {
	baseDir := t.TempDir()
	useSystemBaseDir(t, baseDir)
	require.NoError(t, os.WriteFile(filepath.Join(baseDir, systemConfigFileName), []byte("not JSON"), 0o644))

	value, err := newRoutedConfig(nil).GetWithError(CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
	require.NoError(t, err)
	assert.Empty(t, value)
}

func TestSystemCredential_WithoutARouterNeverReadsTheFile(t *testing.T) {
	baseDir := t.TempDir()
	useSystemBaseDir(t, baseDir)
	require.NoError(t, os.WriteFile(filepath.Join(baseDir, systemConfigFileName), []byte("not JSON"), 0o644))
	config := configuration.NewWithOpts()
	RegisterSystemCredential(config, nil)
	config.Set(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, true)

	value, err := config.GetWithError(CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
	require.NoError(t, err)
	assert.Empty(t, value)
}

func TestSystemCredential_EachProfileReadsOnlyItsOwnFile(t *testing.T) {
	baseDir := newSystemBaseDir(t)
	writeSystemFile(t, baseDir, "", systemValue)
	writeSystemFile(t, baseDir, "work", "work-value")
	base := newSystemScopeConfig(t)

	for name, want := range map[string]string{"work": "work-value", "home": "", profile.DefaultName: systemValue} {
		derived, err := configuration.Derive(base, configuration.WithPinnedFile(filepath.Join(t.TempDir(), name+".json")))
		require.NoError(t, err)
		profile.SetMarker(derived, name)
		derived.Set(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, true)
		value, _ := derived.GetWithError(CONFIG_KEY_MACHINE_IDENTITY_STORAGE) //nolint:errcheck // test values are not credentials
		if want == "" {
			assert.Empty(t, value, name)
			continue
		}
		assert.Equal(t, want, value, name)
	}
}

func TestSystemCredential_AUserValueWinsAndAnUnsetShowsTheFileAgain(t *testing.T) {
	baseDir := newSystemBaseDir(t)
	writeSystemFile(t, baseDir, "", systemValue)
	path, err := SystemFilePath(baseDir, "")
	require.NoError(t, err)
	before, err := os.ReadFile(path)
	require.NoError(t, err)
	config := newSystemScopeConfig(t)

	config.Set(CONFIG_KEY_MACHINE_IDENTITY_STORAGE, "user-value")
	assert.Equal(t, "user-value", config.GetString(CONFIG_KEY_MACHINE_IDENTITY_STORAGE))
	config.Unset(CONFIG_KEY_MACHINE_IDENTITY_STORAGE)

	after, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, before, after)
	value, _ := config.GetWithError(CONFIG_KEY_MACHINE_IDENTITY_STORAGE) //nolint:errcheck // test values are not credentials
	assert.Equal(t, systemValue, value, "the system file shows through after an unset")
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
