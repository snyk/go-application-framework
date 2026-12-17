package localworkflows

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/rs/zerolog"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/pkg/auth"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/configuration/profile"
)

func setTestSystemBaseDir(t *testing.T, fn func() (string, error)) {
	t.Helper()
	prev := resolveSystemBaseDir
	resolveSystemBaseDir = fn
	t.Cleanup(func() { resolveSystemBaseDir = prev })
}

func useTempSystemBaseDir(t *testing.T) string {
	t.Helper()
	baseDir := filepath.Join(t.TempDir(), "snyk-system")
	setTestSystemBaseDir(t, func() (string, error) { return baseDir, nil })
	return baseDir
}

func loadSystemCredential(t *testing.T, path string) machinecredential.Credential {
	t.Helper()
	cfg, err := configuration.NewWithError(configuration.WithPinnedFile(path))
	require.NoError(t, err)
	cred, err := machinecredential.Load(cfg)
	require.NoError(t, err)
	return cred
}

func Test_machineEnroll_systemScopeWritesDefaultFileAndPreservesUserTokens(t *testing.T) {
	systemDir := useTempSystemBaseDir(t)
	env := newEnrollEnv(t)
	userTokens := env.storeUserTokens(t)
	overrideDir := t.TempDir()
	env.config.Set(profile.DirKey, overrideDir)

	require.NoError(t, env.enroll(map[string]string{
		flagDeviceToken: env.server.IssueDeviceToken(env.server.RegisterMachine("SERIAL-SYS-1")),
		flagScope:       scopeSystem,
	}))

	systemFile := filepath.Join(systemDir, "snyk.json")
	rawBytes, err := os.ReadFile(systemFile)
	require.NoError(t, err)
	var rawMap map[string]any
	require.NoError(t, json.Unmarshal(rawBytes, &rawMap))
	assert.Len(t, rawMap, 1)
	assert.Contains(t, rawMap, machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)

	credential := loadSystemCredential(t, systemFile)
	assert.Equal(t, env.server.URL, credential.Origin)
	assert.Equal(t, http.StatusOK, requestToken(t, env.server, credential).StatusCode)

	reopenedUser := openFileBackedConfig()
	for key, want := range userTokens {
		assert.Equal(t, want, reopenedUser.GetString(key), "disk user token %s", key)
		assert.Equal(t, want, env.config.GetString(key), "engine user token %s", key)
	}
	_, userCredErr := machinecredential.Load(reopenedUser)
	assert.ErrorIs(t, userCredErr, machinecredential.ErrNotEnrolled)
	_, engineCredErr := machinecredential.Load(env.config)
	assert.ErrorIs(t, engineCredErr, machinecredential.ErrNotEnrolled)
	assert.Empty(t, filesUnder(t, overrideDir))
}

func Test_machineEnroll_systemScopeNamedProfileIsIsolated(t *testing.T) {
	for _, tc := range []struct {
		name      string
		useInvoke bool
	}{
		{name: "via_engine_invoke_and_profile_registry", useInvoke: true},
		{name: "via_invoke_with_config", useInvoke: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			systemDir := useTempSystemBaseDir(t)
			env := newEnrollEnv(t)
			userProfileDir := t.TempDir()
			env.config.Set(profile.DirKey, userProfileDir)

			deviceToken := env.server.IssueDeviceToken(env.server.RegisterMachine("SERIAL-PROF-1"))
			if tc.useInvoke {
				env.config.Set(profile.ConfigKey, "work")
				env.config.AddDefaultValue(configuration.API_URL, configuration.ImmutableDefaultValueFunction(env.server.URL))
				fsFlags := pflag.NewFlagSet("test", pflag.ContinueOnError)
				fsFlags.String(flagDeviceToken, "", "")
				fsFlags.String(flagScope, scopeUser, "")
				require.NoError(t, fsFlags.Parse([]string{"--" + flagDeviceToken, deviceToken, "--" + flagScope, scopeSystem}))
				require.NoError(t, env.config.AddFlagSet(fsFlags))

				_, err := env.engine.Invoke(WORKFLOWID_MACHINE_ENROLL)
				require.NoError(t, err)
			} else {
				require.NoError(t, env.enroll(map[string]string{
					flagDeviceToken:   deviceToken,
					flagScope:         scopeSystem,
					profile.ConfigKey: "work",
				}))
			}

			namedFile := filepath.Join(systemDir, "snyk_profiles", "work.json")
			assert.Equal(t, env.server.URL, loadSystemCredential(t, namedFile).Origin)
			assert.NoFileExists(t, filepath.Join(systemDir, "snyk.json"))
			assert.NoFileExists(t, filepath.Join(userProfileDir, "work.json"))
		})
	}
}

func Test_machineEnroll_systemScopeInvalidInputsFailBeforeCallingServer(t *testing.T) {
	tests := []struct {
		name  string
		flags map[string]string
		setup func(t *testing.T, systemDir string)
	}{
		{name: "unknown_scope", flags: map[string]string{flagScope: "machine"}},
		{name: "explicit_empty_scope", flags: map[string]string{flagScope: ""}},
		{name: "group_with_default_user_scope", flags: map[string]string{flagGroup: "staff"}},
		{name: "group_with_explicit_user_scope", flags: map[string]string{flagScope: scopeUser, flagGroup: "staff"}},
		{name: "invalid_profile", flags: map[string]string{flagScope: scopeSystem, profile.ConfigKey: "../escape"}},
		{name: "invalid_api_url", flags: map[string]string{flagScope: scopeSystem, configuration.API_URL: "not-a-url"}},
		{
			name:  "system_base_dir_unavailable",
			flags: map[string]string{flagScope: scopeSystem},
			setup: func(t *testing.T, _ string) {
				t.Helper()
				setTestSystemBaseDir(t, func() (string, error) { return "", errors.New("ProgramData unset") })
			},
		},
		{
			name:  "storage_preflight_failure",
			flags: map[string]string{flagScope: scopeSystem},
			setup: func(t *testing.T, systemDir string) {
				t.Helper()
				require.NoError(t, os.MkdirAll(systemDir, 0o755))
				require.NoError(t, os.WriteFile(filepath.Join(systemDir, "snyk.json"), []byte("{corrupt"), 0o644))
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			systemDir := useTempSystemBaseDir(t)
			env := newEnrollEnv(t)
			if tc.setup != nil {
				tc.setup(t, systemDir)
			}
			flags := map[string]string{flagDeviceToken: env.server.IssueDeviceToken(env.server.RegisterMachine("SERIAL-ERR"))}
			for k, v := range tc.flags {
				flags[k] = v
			}

			require.Error(t, env.enroll(flags))
			assert.Equal(t, 0, env.server.ClientCount(), "single-use device token must not be spent")
			_, userCredErr := machinecredential.Load(openFileBackedConfig())
			assert.ErrorIs(t, userCredErr, machinecredential.ErrNotEnrolled, "must never fall back to user storage")
		})
	}
}

func Test_machineEnroll_systemScopeFailedEnrolmentLeavesExistingStateIntact(t *testing.T) {
	systemDir := useTempSystemBaseDir(t)
	systemFile := filepath.Join(systemDir, "snyk.json")
	env := newEnrollEnv(t)

	// Failed first enrolment must not leave an empty snyk.json behind.
	require.Error(t, env.enroll(map[string]string{
		flagDeviceToken: "invalid-device-token",
		flagScope:       scopeSystem,
	}))
	assert.NoFileExists(t, systemFile)

	if runtime.GOOS == "windows" {
		return
	}
	u, err := user.Current()
	require.NoError(t, err)
	g, err := user.LookupGroupId(u.Gid)
	require.NoError(t, err)

	// Enroll with --group (0640), then fail re-enrolment without --group and verify mode + contents stay intact.
	require.NoError(t, env.enroll(map[string]string{
		flagDeviceToken: env.server.IssueDeviceToken(env.server.RegisterMachine("SERIAL-GRP")),
		flagScope:       scopeSystem,
		flagGroup:       g.Name,
	}))
	info, err := os.Stat(systemFile)
	require.NoError(t, err)
	assert.Equal(t, fs.FileMode(0o640), info.Mode().Perm())
	beforeContents, err := os.ReadFile(systemFile)
	require.NoError(t, err)

	require.Error(t, env.enroll(map[string]string{
		flagDeviceToken: "invalid-device-token",
		flagScope:       scopeSystem,
	}))
	info, err = os.Stat(systemFile)
	require.NoError(t, err)
	assert.Equal(t, fs.FileMode(0o640), info.Mode().Perm())
	afterContents, err := os.ReadFile(systemFile)
	require.NoError(t, err)
	assert.Equal(t, beforeContents, afterContents)
}

func Test_machineEnroll_systemScopeIgnoresUserTokenRegionAndLogsSystemReplacement(t *testing.T) {
	systemDir := useTempSystemBaseDir(t)
	env := newEnrollEnv(t)
	var logs bytes.Buffer
	logger := zerolog.New(&logs).Level(zerolog.DebugLevel)
	env.engine.SetLogger(&logger)

	// Seed a user credential and a user OAuth token whose region would override API_URL.
	require.NoError(t, env.enroll(map[string]string{flagDeviceToken: env.server.IssueDeviceToken(env.server.RegisterMachine("SERIAL-USER"))}))
	userCred, err := machinecredential.Load(openFileBackedConfig())
	require.NoError(t, err)

	env.config.AddDefaultValue(configuration.API_URL, func(c configuration.Configuration, existing any) (any, error) {
		if c.GetString(auth.CONFIG_KEY_OAUTH_TOKEN) != "" {
			return "https://api.eu.snyk.io", nil
		}
		return existing, nil
	})
	env.config.Set(auth.CONFIG_KEY_OAUTH_TOKEN, `{"access_token":"eu-user-token"}`)
	env.config.Set(configuration.API_URL, env.server.URL+"/")

	systemFile := filepath.Join(systemDir, "snyk.json")
	require.NoError(t, env.enroll(map[string]string{
		flagDeviceToken: env.server.IssueDeviceToken(env.server.RegisterMachine("SERIAL-SYS-A")),
		flagScope:       scopeSystem,
	}))
	sysCred1 := loadSystemCredential(t, systemFile)
	assert.Equal(t, env.server.URL, sysCred1.Origin)

	logs.Reset()
	require.NoError(t, env.enroll(map[string]string{
		flagDeviceToken: env.server.IssueDeviceToken(env.server.RegisterMachine("SERIAL-SYS-B")),
		flagScope:       scopeSystem,
	}))
	sysCred2 := loadSystemCredential(t, systemFile)

	assert.NotEqual(t, sysCred1.ClientID, sysCred2.ClientID)
	assert.Contains(t, logs.String(), "replaced the credential of client "+sysCred1.ClientID)
	assert.NotContains(t, logs.String(), userCred.ClientID)

	reopenedUserCred, err := machinecredential.Load(openFileBackedConfig())
	require.NoError(t, err)
	assert.Equal(t, userCred.ClientID, reopenedUserCred.ClientID)
}
