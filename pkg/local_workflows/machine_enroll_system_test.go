package localworkflows

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/pkg/auth"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/configuration/profile"
	"github.com/snyk/go-application-framework/pkg/workflow"
)

func setTestSystemBaseDir(t *testing.T, fn func() (string, error), opts ...machinecredential.SystemReaderOption) {
	t.Helper()
	prevDir := machinecredential.SystemEnrollBaseDir
	prevOpts := machinecredential.SystemEnrollTrust
	machinecredential.SystemEnrollBaseDir = fn
	machinecredential.SystemEnrollTrust = opts
	t.Cleanup(func() {
		machinecredential.SystemEnrollBaseDir = prevDir
		machinecredential.SystemEnrollTrust = prevOpts
	})
}

func useTempSystemBaseDir(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	baseDir := filepath.Join(root, "snyk-system")
	var opts []machinecredential.SystemReaderOption
	if runtime.GOOS != "windows" {
		opts = []machinecredential.SystemReaderOption{
			machinecredential.WithTrustedOwner(uint32(os.Geteuid())), //nolint:gosec // uid fits in uint32
			machinecredential.WithTrustRoot(root),
		}
	}
	setTestSystemBaseDir(t, func() (string, error) { return baseDir, nil }, opts...)
	return baseDir
}

func enableSystemScope(env *enrollEnv) {
	env.config.Set(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, true)
}

func loadSystemIdentity(t *testing.T, path string) machinecredential.Identity {
	t.Helper()
	cfg, err := configuration.NewWithError(configuration.WithPinnedFile(path))
	require.NoError(t, err)
	identity, err := machinecredential.LoadSystemIdentity(cfg)
	require.NoError(t, err)
	return identity
}

func currentGroupName(t *testing.T) string {
	t.Helper()
	u, err := user.Current()
	require.NoError(t, err)
	g, err := user.LookupGroupId(u.Gid)
	require.NoError(t, err)
	return g.Name
}

func Test_machineEnroll_scopeAndGroupFlagsAreHidden(t *testing.T) {
	env := newEnrollEnv(t)
	entry, ok := env.engine.GetWorkflow(WORKFLOWID_MACHINE_ENROLL)
	require.True(t, ok)
	fsFlags := workflow.FlagsetFromConfigurationOptions(entry.GetConfigurationOptions())
	require.NotNil(t, fsFlags)

	scopeFlag := fsFlags.Lookup(flagScope)
	require.NotNil(t, scopeFlag)
	assert.True(t, scopeFlag.Hidden, "--%s should be hidden while system scope is gated", flagScope)

	groupFlag := fsFlags.Lookup(flagGroup)
	require.NotNil(t, groupFlag)
	assert.True(t, groupFlag.Hidden, "--%s should be hidden while system scope is gated", flagGroup)
}

func Test_machineEnroll_systemScopeIsGatedWhenDisabled(t *testing.T) {
	for _, tc := range []struct {
		name  string
		flags map[string]string
	}{
		{name: "scope_system", flags: map[string]string{flagScope: string(auth.CredentialScopeSystem)}},
		{name: "unknown_scope_does_not_advertise_system", flags: map[string]string{flagScope: "other"}},
		{name: "group_flag_does_not_advertise_system", flags: map[string]string{flagGroup: "staff"}},
		{name: "empty_group_does_not_advertise_system", flags: map[string]string{flagGroup: ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			systemDir := useTempSystemBaseDir(t)
			env := newEnrollEnv(t)
			env.config.Set(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, false)

			flags := map[string]string{
				flagDeviceToken: env.server.IssueDeviceToken(env.server.RegisterMachine("SERIAL-GATED")),
			}
			for k, v := range tc.flags {
				flags[k] = v
			}

			err := env.enroll(flags)
			require.Error(t, err)
			assert.Contains(t, err.Error(), "not enabled")
			assert.NotContains(t, err.Error(), configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, "error must not leak internal config key")
			assert.NotContains(t, err.Error(), "--scope=system", "error must not advertise hidden flag while disabled")
			assert.Equal(t, 0, env.server.ClientCount(), "single-use device token must not be spent")
			assert.NoDirExists(t, systemDir, "gated refusal must not touch system directory")
		})
	}

	// User scope remains unaffected when system scope is disabled.
	env := newEnrollEnv(t)
	env.config.Set(configuration.MANAGED_MODE_SYSTEM_SCOPE_ENABLED, false)
	require.NoError(t, env.enroll(map[string]string{
		flagDeviceToken: env.server.IssueDeviceToken(env.server.RegisterMachine("SERIAL-USER-GATED")),
	}))
	assert.Equal(t, 1, env.server.ClientCount())
}

func Test_machineEnroll_systemScopeFailsClosedOnWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows-only fail-closed check")
	}
	systemDir := useTempSystemBaseDir(t)
	env := newEnrollEnv(t)
	enableSystemScope(env)

	err := env.enroll(map[string]string{
		flagDeviceToken: env.server.IssueDeviceToken(env.server.RegisterMachine("SERIAL-WIN")),
		flagScope:       string(auth.CredentialScopeSystem),
	})
	require.Error(t, err)
	assert.Equal(t, 0, env.server.ClientCount(), "single-use device token must not be spent on Windows")
	assert.NoDirExists(t, systemDir)
}

func Test_machineEnroll_systemScopePreservesUserTokens(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows system-scope enrollment fails closed until Windows ACL support lands")
	}
	systemDir := useTempSystemBaseDir(t)
	env := newEnrollEnv(t)
	enableSystemScope(env)
	userTokens := env.storeUserTokens(t)
	overrideDir := t.TempDir()
	env.config.Set(profile.DirKey, overrideDir)

	require.NoError(t, env.enroll(map[string]string{
		flagDeviceToken: env.server.IssueDeviceToken(env.server.RegisterMachine("SERIAL-SYS-1")),
		flagScope:       string(auth.CredentialScopeSystem),
	}))

	systemFile := filepath.Join(systemDir, "snyk.json")
	rawBytes, err := os.ReadFile(systemFile)
	require.NoError(t, err)
	var rawMap map[string]any
	require.NoError(t, json.Unmarshal(rawBytes, &rawMap))
	assert.Len(t, rawMap, 1)
	assert.Contains(t, rawMap, machinecredential.CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE)

	assert.Equal(t, env.server.URL, loadSystemIdentity(t, systemFile).Origin)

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

func Test_machineEnroll_systemScopeClearsEngineCache(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows system-scope enrollment fails closed until Windows ACL support lands")
	}
	systemDir := useTempSystemBaseDir(t)
	env := newEnrollEnv(t)
	env.config = openFileBackedConfig(configuration.WithCachingEnabled(time.Hour))
	env.config.Set(configuration.API_URL, env.server.URL)
	env.config.Set(configuration.FF_OAUTH_AUTH_FLOW_ENABLED, true)
	enableSystemScope(env)
	nop := zerolog.Nop()
	machinecredential.RegisterSystemCredential(
		env.config,
		systemDir,
		&nop,
		machinecredential.WithTrustedOwner(uint32(os.Geteuid())), //nolint:gosec // uid fits in uint32
		machinecredential.WithTrustRoot(filepath.Dir(systemDir)),
	)
	env.engine = workflow.NewWorkFlowEngine(env.config)
	require.NoError(t, InitMachineEnrollWorkflow(env.engine))
	require.NoError(t, env.engine.Init())

	// Prime the cache before enrollment.
	assert.Empty(t, env.config.GetString(machinecredential.CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE))

	require.NoError(t, env.enroll(map[string]string{
		flagDeviceToken: env.server.IssueDeviceToken(env.server.RegisterMachine("SERIAL-CACHE")),
		flagScope:       string(auth.CredentialScopeSystem),
	}))

	// Cache on engine's config must be invalidated immediately.
	assert.Contains(t, env.config.GetString(machinecredential.CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE), env.server.URL)
}

func Test_machineEnroll_systemScopeWithTheEngineConfigLeavesItReadOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows system-scope enrollment fails closed until Windows ACL support lands")
	}
	systemDir := useTempSystemBaseDir(t)
	env := newEnrollEnv(t)
	enableSystemScope(env)
	nop := zerolog.Nop()
	machinecredential.RegisterSystemCredential(env.config, systemDir, &nop, machinecredential.SystemEnrollTrust...)
	env.config.Set(flagDeviceToken, env.server.IssueDeviceToken(env.server.RegisterMachine("SERIAL-ENGINE-CONFIG")))
	env.config.Set(flagScope, string(auth.CredentialScopeSystem))

	_, err := env.engine.Invoke(WORKFLOWID_MACHINE_ENROLL, workflow.WithConfig(env.engine.GetConfiguration()))
	require.NoError(t, err)

	systemFile := filepath.Join(systemDir, "snyk.json")
	stored, err := os.ReadFile(systemFile)
	require.NoError(t, err)
	assert.Error(t, env.config.SetWithError(t.Context(), machinecredential.CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE, "{}"))
	after, err := os.ReadFile(systemFile)
	require.NoError(t, err)
	assert.Equal(t, stored, after)
}

func Test_machineEnroll_systemScopeNamedProfileIsIsolated(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows system-scope enrollment fails closed until Windows ACL support lands")
	}
	systemDir := useTempSystemBaseDir(t)
	env := newEnrollEnv(t)
	enableSystemScope(env)
	userProfileDir := t.TempDir()
	env.config.Set(profile.DirKey, userProfileDir)

	deviceToken := env.server.IssueDeviceToken(env.server.RegisterMachine("SERIAL-PROF-1"))
	t.Setenv("INTERNAL_MANAGED_MODE_SYSTEM_SCOPE_ENABLED", "true")
	env.config.SetSupportedEnvVarPrefixes("snyk_", "internal_")
	env.config.Set(profile.ConfigKey, "work")
	env.config.AddDefaultValue(configuration.API_URL, configuration.ImmutableDefaultValueFunction(env.server.URL))
	fsFlags := pflag.NewFlagSet("test", pflag.ContinueOnError)
	fsFlags.String(flagDeviceToken, "", "")
	fsFlags.String(flagScope, string(auth.CredentialScopeUser), "")
	require.NoError(t, fsFlags.Parse([]string{"--" + flagDeviceToken, deviceToken, "--" + flagScope, string(auth.CredentialScopeSystem)}))
	require.NoError(t, env.config.AddFlagSet(fsFlags))

	_, err := env.engine.Invoke(WORKFLOWID_MACHINE_ENROLL)
	require.NoError(t, err)

	namedFile := filepath.Join(systemDir, "snyk_profiles", "work.json")
	assert.Equal(t, env.server.URL, loadSystemIdentity(t, namedFile).Origin)
	assert.NoFileExists(t, filepath.Join(systemDir, "snyk.json"))
	assert.NoFileExists(t, filepath.Join(userProfileDir, "work.json"))
}

func Test_machineEnroll_systemScopeInvalidInputsFailBeforeCallingServer(t *testing.T) {
	tests := []struct {
		name  string
		flags map[string]any
		setup func(t *testing.T, systemDir string)
	}{
		{name: "unknown_scope", flags: map[string]any{flagScope: "machine"}},
		{name: "explicit_empty_scope", flags: map[string]any{flagScope: ""}},
		{name: "non_string_scope", flags: map[string]any{flagScope: 123}},
		{name: "group_with_default_user_scope", flags: map[string]any{flagGroup: "staff"}},
		{name: "group_with_explicit_user_scope", flags: map[string]any{flagScope: string(auth.CredentialScopeUser), flagGroup: "staff"}},
		{name: "explicit_empty_group", flags: map[string]any{flagScope: string(auth.CredentialScopeSystem), flagGroup: ""}},
		{name: "non_string_group", flags: map[string]any{flagScope: string(auth.CredentialScopeSystem), flagGroup: true}},
		{name: "non_string_profile", flags: map[string]any{flagScope: string(auth.CredentialScopeSystem), profile.ConfigKey: 42}},
		{name: "invalid_profile", flags: map[string]any{flagScope: string(auth.CredentialScopeSystem), profile.ConfigKey: "../escape"}},
		{name: "invalid_api_url", flags: map[string]any{flagScope: string(auth.CredentialScopeSystem), configuration.API_URL: "not-a-url"}},
		{
			name:  "system_base_dir_unavailable",
			flags: map[string]any{flagScope: string(auth.CredentialScopeSystem)},
			setup: func(t *testing.T, _ string) {
				t.Helper()
				setTestSystemBaseDir(t, func() (string, error) { return "", errors.New("ProgramData unset") })
			},
		},
		{
			name:  "storage_preflight_failure",
			flags: map[string]any{flagScope: string(auth.CredentialScopeSystem)},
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
			enableSystemScope(env)
			if tc.setup != nil {
				tc.setup(t, systemDir)
			}
			cfg := env.config.Clone()
			cfg.Set(configuration.API_URL, env.server.URL)
			cfg.Set(flagDeviceToken, env.server.IssueDeviceToken(env.server.RegisterMachine("SERIAL-ERR")))
			for k, v := range tc.flags {
				cfg.Set(k, v)
			}

			_, err := env.engine.InvokeWithConfig(WORKFLOWID_MACHINE_ENROLL, cfg)
			require.Error(t, err)
			assert.Equal(t, 0, env.server.ClientCount(), "single-use device token must not be spent")
			_, userCredErr := machinecredential.Load(openFileBackedConfig())
			assert.ErrorIs(t, userCredErr, machinecredential.ErrNotEnrolled, "must never fall back to user storage")
		})
	}
}

func Test_machineEnroll_systemScopeFailedEnrolmentLeavesExistingStateIntact(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows system-scope enrollment fails closed until Windows ACL support lands")
	}
	systemDir := useTempSystemBaseDir(t)
	systemFile := filepath.Join(systemDir, "snyk.json")
	env := newEnrollEnv(t)
	enableSystemScope(env)

	// Failed first enrolment must not leave an empty snyk.json behind.
	require.Error(t, env.enroll(map[string]string{
		flagDeviceToken: "invalid-device-token",
		flagScope:       string(auth.CredentialScopeSystem),
	}))
	assert.NoFileExists(t, systemFile)

	// Enroll with --group (0640), then fail re-enrolment without --group and verify mode + contents stay intact.
	require.NoError(t, env.enroll(map[string]string{
		flagDeviceToken: env.server.IssueDeviceToken(env.server.RegisterMachine("SERIAL-GRP")),
		flagScope:       string(auth.CredentialScopeSystem),
		flagGroup:       currentGroupName(t),
	}))
	info, err := os.Stat(systemFile)
	require.NoError(t, err)
	assert.Equal(t, fs.FileMode(0o640), info.Mode().Perm())
	beforeContents, err := os.ReadFile(systemFile)
	require.NoError(t, err)

	require.Error(t, env.enroll(map[string]string{
		flagDeviceToken: "invalid-device-token",
		flagScope:       string(auth.CredentialScopeSystem),
	}))
	info, err = os.Stat(systemFile)
	require.NoError(t, err)
	assert.Equal(t, fs.FileMode(0o640), info.Mode().Perm())
	afterContents, err := os.ReadFile(systemFile)
	require.NoError(t, err)
	assert.Equal(t, beforeContents, afterContents)
}

func Test_machineEnroll_systemScopeIgnoresUserTokenRegionAndLogsSystemReplacement(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows system-scope enrollment fails closed until Windows ACL support lands")
	}
	systemDir := useTempSystemBaseDir(t)
	env := newEnrollEnv(t)
	enableSystemScope(env)
	var logs bytes.Buffer
	logger := zerolog.New(&logs).Level(zerolog.DebugLevel)
	env.engine.SetLogger(&logger)

	// Seed a user credential and a user OAuth token whose region would override API_URL.
	require.NoError(t, env.enroll(map[string]string{flagDeviceToken: env.server.IssueDeviceToken(env.server.RegisterMachine("SERIAL-USER"))}))
	userCred, err := machinecredential.Load(openFileBackedConfig())
	require.NoError(t, err)

	forbiddenServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("unexpected request to user-token region %s", r.URL.String())
		w.WriteHeader(http.StatusTeapot)
	}))
	t.Cleanup(forbiddenServer.Close)

	env.config.AddDefaultValue(configuration.API_URL, func(c configuration.Configuration, existing any) (any, error) {
		if c.GetString(auth.CONFIG_KEY_OAUTH_TOKEN) != "" {
			return forbiddenServer.URL, nil
		}
		return existing, nil
	})
	env.config.Set(auth.CONFIG_KEY_OAUTH_TOKEN, `{"access_token":"wrong-region-user-token"}`)
	env.config.Set(configuration.API_URL, env.server.URL+"/")

	systemFile := filepath.Join(systemDir, "snyk.json")
	logs.Reset()
	require.NoError(t, env.enroll(map[string]string{
		flagDeviceToken: env.server.IssueDeviceToken(env.server.RegisterMachine("SERIAL-SYS-A")),
		flagScope:       string(auth.CredentialScopeSystem),
	}))
	assert.NotContains(t, logs.String(), "replaced", "first system enrolment must not log replacement")
	sysCred1 := loadSystemIdentity(t, systemFile)
	assert.Equal(t, env.server.URL, sysCred1.Origin)

	// Reading the previous credential under a stricter mode leaves the file mode alone until the write.
	groupStorage, err := machinecredential.PrepareSystemStorage(t.Context(), systemDir, "", currentGroupName(t), machinecredential.SystemEnrollTrust...)
	require.NoError(t, err)
	groupConfig := env.config.Clone()
	require.NoError(t, configuration.SetScopedStorage(groupConfig, groupStorage, machinecredential.CONFIG_KEY_SYSTEM_MACHINE_IDENTITY_STORAGE))
	previous, err := loadPreviousIdentity(groupConfig, false)
	require.NoError(t, err)
	assert.Equal(t, sysCred1.ClientID, previous.ClientID)
	info, err := os.Stat(systemFile)
	require.NoError(t, err)
	assert.Equal(t, fs.FileMode(0o644), info.Mode().Perm())

	logs.Reset()
	require.NoError(t, env.enroll(map[string]string{
		flagDeviceToken: env.server.IssueDeviceToken(env.server.RegisterMachine("SERIAL-SYS-B")),
		flagScope:       string(auth.CredentialScopeSystem),
	}))
	sysCred2 := loadSystemIdentity(t, systemFile)

	assert.NotEqual(t, sysCred1.ClientID, sysCred2.ClientID)
	assert.Contains(t, logs.String(), "replaced the credential of client "+sysCred1.ClientID)
	assert.NotContains(t, logs.String(), userCred.ClientID)

	reopenedUserCred, err := machinecredential.Load(openFileBackedConfig())
	require.NoError(t, err)
	assert.Equal(t, userCred.ClientID, reopenedUserCred.ClientID)
}
