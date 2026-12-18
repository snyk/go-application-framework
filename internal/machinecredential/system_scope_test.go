package machinecredential

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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
	return `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
}

func writeSystemFile(t *testing.T, baseDir, profileName, value string) {
	t.Helper()
	path, err := SystemFilePath(baseDir, profileName)
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(`{"`+CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE+`":`+quoteJSON(value)+`}`), 0o644))
}

func newSystemScopeConfig(t *testing.T, baseDir string, reads *atomic.Int32, opts ...configuration.Opts) configuration.Configuration {
	t.Helper()
	config := configuration.NewWithOpts(opts...)
	RegisterSystemCredential(config, baseDir, nil, withPlainReads(reads))
	config.Set(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, true)
	return config
}

func TestSystemStorage_FlagOffNeverReadsTheFile(t *testing.T) {
	baseDir := t.TempDir()
	writeSystemFile(t, baseDir, "", systemValue)
	config := configuration.NewWithOpts()
	RegisterSystemCredential(config, baseDir, nil, func(r *systemReader) {
		r.readFile = func(string, string, uint32, string) ([]byte, error) {
			t.Fatal("the system scope file was read with the system scope off")
			return nil, nil
		}
	})
	config.Set(CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE, "planted")

	assert.Empty(t, config.GetString(CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE))
}

func TestSystemStorage_IgnoresEveryOtherSource(t *testing.T) {
	for name, fileValue := range map[string]string{"with a system file": systemValue, "without a system file": ""} {
		t.Run(name, func(t *testing.T) {
			baseDir := t.TempDir()
			if fileValue != "" {
				writeSystemFile(t, baseDir, "", fileValue)
			}
			userFile := filepath.Join(t.TempDir(), "snyk.json")
			require.NoError(t, os.WriteFile(userFile, []byte(`{"`+CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE+`":"from-user-file"}`), 0o600))
			t.Setenv(CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE, "from-env")

			var reads atomic.Int32
			config := newSystemScopeConfig(t, baseDir, &reads,
				configuration.WithPinnedFile(userFile),
				configuration.WithAutomaticEnv(),
				configuration.WithSupportedEnvVarPrefixes("snyk_", "internal_"))
			config.Set(CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE, "from-set")

			assert.Equal(t, fileValue, config.GetString(CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE))
		})
	}
}

func TestSystemStorage_EachProfileReadsOnlyItsOwnFile(t *testing.T) {
	baseDir := t.TempDir()
	writeSystemFile(t, baseDir, "", systemValue)
	writeSystemFile(t, baseDir, "work", "work-value")
	var reads atomic.Int32
	base := newSystemScopeConfig(t, baseDir, &reads)
	registry, err := profile.NewFileRegistry(t.TempDir(), base)
	require.NoError(t, err)

	for name, want := range map[string]string{"work": "work-value", "home": "", profile.DefaultName: systemValue} {
		p, profileErr := registry.Profile(name)
		require.NoError(t, profileErr)
		p.Configuration().Set(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, true)
		assert.Equal(t, want, p.Configuration().GetString(CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE), name)
	}
}

func TestSystemStorage_CloneSharesTheStorage(t *testing.T) {
	baseDir := t.TempDir()
	writeSystemFile(t, baseDir, "", systemValue)
	var reads atomic.Int32
	clone := newSystemScopeConfig(t, baseDir, &reads).Clone()
	clone.Set(CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE, "planted")

	assert.Equal(t, systemValue, clone.GetString(CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE))
}

func TestSystemStorage_RefusesWrites(t *testing.T) {
	baseDir := t.TempDir()
	writeSystemFile(t, baseDir, "", systemValue)
	path, err := SystemFilePath(baseDir, "")
	require.NoError(t, err)
	before, err := os.ReadFile(path)
	require.NoError(t, err)
	var reads atomic.Int32
	config := newSystemScopeConfig(t, baseDir, &reads)

	require.Error(t, config.SetWithError(t.Context(), CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE, "planted"))
	require.Error(t, config.UnsetWithError(t.Context(), CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE))

	after, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, before, after)
	assert.Equal(t, systemValue, config.GetString(CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE))
}

func TestSystemStorage_RefusesEveryOtherKey(t *testing.T) {
	baseDir := t.TempDir()
	var reads atomic.Int32
	storage := newSystemStorage(newSystemReader(nil, withPlainReads(&reads)), baseDir, "")
	config := configuration.NewWithOpts()
	config.Set(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, true)

	_, err := storage.Get(config, configuration.AUTHENTICATION_TOKEN)
	require.Error(t, err)
	require.Error(t, storage.Set(configuration.AUTHENTICATION_TOKEN, "value"))
	assert.Zero(t, reads.Load())
}

func TestSystemStorage_FollowsTheConfigurationCache(t *testing.T) {
	t.Run("caching on reads the file once", func(t *testing.T) {
		baseDir := t.TempDir()
		writeSystemFile(t, baseDir, "", systemValue)
		var reads atomic.Int32
		config := newSystemScopeConfig(t, baseDir, &reads, configuration.WithCachingEnabled(time.Hour))

		assert.Equal(t, systemValue, config.GetString(CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE))
		writeSystemFile(t, baseDir, "", "changed")
		assert.Equal(t, systemValue, config.GetString(CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE))
		assert.Equal(t, int32(1), reads.Load())
	})

	t.Run("caching off shows a changed file on the next resolve", func(t *testing.T) {
		baseDir := t.TempDir()
		writeSystemFile(t, baseDir, "", systemValue)
		var reads atomic.Int32
		config := newSystemScopeConfig(t, baseDir, &reads)

		assert.Equal(t, systemValue, config.GetString(CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE))
		writeSystemFile(t, baseDir, "", "changed")
		assert.Equal(t, "changed", config.GetString(CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE))
	})
}

func TestSystemStorage_ConcurrentResolvesAgree(t *testing.T) {
	for name, opts := range map[string][]configuration.Opts{
		"caching off": nil,
		"caching on":  {configuration.WithCachingEnabled(time.Hour)},
	} {
		t.Run(name, func(t *testing.T) {
			baseDir := t.TempDir()
			writeSystemFile(t, baseDir, "", systemValue)
			var reads atomic.Int32
			config := newSystemScopeConfig(t, baseDir, &reads, opts...)

			var wg sync.WaitGroup
			for range 16 {
				wg.Go(func() {
					assert.Equal(t, systemValue, config.GetString(CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE))
				})
			}
			wg.Wait()
		})
	}
}

func TestSystemStorage_AnUnusableBaseDirectoryIsReportedOnce(t *testing.T) {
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

	assert.Empty(t, config.GetString(CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE))
	assert.Empty(t, config.GetString(CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE))
	assert.Equal(t, 1, strings.Count(logs.String(), `"level":"warn"`))
	assert.Contains(t, logs.String(), "system configuration directory")
}
