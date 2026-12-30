package machinecredential

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/configuration/profile"
)

const systemValue = `{"client_id":"system","private_key_pem":"pem","origin":"https://api.snyk.io"}`

// withPlainReads skips the trust check, so that these tests run on every platform, and counts the reads.
func withPlainReads(reads *atomic.Int32) SystemReaderOption {
	return func(r *systemReader) {
		r.readFile = func(path, _ string, _ uint32, _ string) ([]byte, error) {
			reads.Add(1)
			return os.ReadFile(path)
		}
	}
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

func newSystemScopeConfig(t *testing.T, baseDir string, reads *atomic.Int32) configuration.Configuration {
	t.Helper()
	config := configuration.NewWithOpts()
	RegisterSystemCredential(config, baseDir, nil, withPlainReads(reads))
	config.Set(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, true)
	return config
}

func TestSystemCredential_FlagOffNeverReadsTheFile(t *testing.T) {
	baseDir := t.TempDir()
	writeSystemFile(t, baseDir, "", systemValue)
	config := configuration.NewWithOpts()
	RegisterSystemCredential(config, baseDir, nil, func(r *systemReader) {
		r.readFile = func(string, string, uint32, string) ([]byte, error) {
			t.Fatal("the system scope file was read with the system scope off")
			return nil, nil
		}
	})

	value, err := config.GetWithError(CONFIG_KEY_MACHINE_IDENTITY_STORAGE)
	require.NoError(t, err)
	assert.Empty(t, value)
}

func TestSystemCredential_EachProfileReadsOnlyItsOwnFile(t *testing.T) {
	baseDir := t.TempDir()
	writeSystemFile(t, baseDir, "", systemValue)
	writeSystemFile(t, baseDir, "work", "work-value")
	var reads atomic.Int32
	base := newSystemScopeConfig(t, baseDir, &reads)

	for name, want := range map[string]string{"work": "work-value", "home": "", profile.DefaultName: systemValue} {
		derived, err := configuration.Derive(base)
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
	baseDir := t.TempDir()
	writeSystemFile(t, baseDir, "", systemValue)
	path, err := SystemFilePath(baseDir, "")
	require.NoError(t, err)
	before, err := os.ReadFile(path)
	require.NoError(t, err)
	var reads atomic.Int32
	config := newSystemScopeConfig(t, baseDir, &reads)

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
	baseDir := t.TempDir()
	writeSystemFile(t, baseDir, "", systemValue)
	var reads atomic.Int32
	config := newSystemScopeConfig(t, baseDir, &reads)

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
	config := configuration.NewWithOpts()
	RegisterSystemCredential(config, "", &logger, func(r *systemReader) {
		r.readFile = func(string, string, uint32, string) ([]byte, error) {
			t.Fatal("a file was read without a base directory")
			return nil, nil
		}
	})
	config.Set(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, true)

	assert.Empty(t, config.GetString(CONFIG_KEY_MACHINE_IDENTITY_STORAGE))
	assert.Empty(t, config.GetString(CONFIG_KEY_MACHINE_IDENTITY_STORAGE))
	assert.Equal(t, 1, strings.Count(logs.String(), `"level":"warn"`))
	assert.Contains(t, logs.String(), "system configuration directory")
}
