package localworkflows

import (
	"bytes"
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
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/machinecredential"
	"github.com/snyk/go-application-framework/pkg/auth"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/configuration/profile"
	"github.com/snyk/go-application-framework/pkg/runtimeinfo"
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
	identity, err := machinecredential.LoadIdentity(cfg)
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
		{name: "scope_system", flags: map[string]string{flagScope: scopeSystem}},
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
		flagScope:       scopeSystem,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "enrolled as client", "the system file is not checked before enrolling")
	assert.NoDirExists(t, systemDir)
	_, userCredErr := machinecredential.Load(openFileBackedConfig())
	assert.ErrorIs(t, userCredErr, machinecredential.ErrNotEnrolled, "must never fall back to user storage")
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
		flagScope:       scopeSystem,
	}))

	assert.Equal(t, env.server.URL, loadSystemIdentity(t, filepath.Join(systemDir, "snyk.json")).Origin)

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
	env.config.SetStorage(machinecredential.NewRouter(env.config.GetStorage()))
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

	assert.Empty(t, env.config.GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE))

	require.NoError(t, env.enroll(map[string]string{
		flagDeviceToken: env.server.IssueDeviceToken(env.server.RegisterMachine("SERIAL-CACHE")),
		flagScope:       scopeSystem,
	}))

	assert.Contains(t, env.config.GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE), env.server.URL)
}

func Test_machineEnroll_GivenNoCredentialWriter_WhenEnrollingInSystemScope_ThenItFailsBeforeAnyRequest(t *testing.T) {
	useTempSystemBaseDir(t)
	env := newEnrollEnv(t)
	env.config = openFileBackedConfig()
	env.config.Set(configuration.API_URL, env.server.URL)
	env.config.Set(configuration.FF_OAUTH_AUTH_FLOW_ENABLED, true)
	enableSystemScope(env)
	env.engine = workflow.NewWorkFlowEngine(env.config)
	env.engine.SetRuntimeInfo(runtimeinfo.New())
	require.NoError(t, InitMachineEnrollWorkflow(env.engine))
	require.NoError(t, env.engine.Init())

	err := env.enroll(map[string]string{
		flagDeviceToken: env.server.IssueDeviceToken(env.server.RegisterMachine("SERIAL-NO-WRITER")),
		flagScope:       scopeSystem,
	})

	require.ErrorContains(t, err, "cannot store a system scope credential")
	assert.Equal(t, 0, env.server.EnrollmentRequests())
	assert.Equal(t, 0, env.server.ClientCount())
	_, userCredErr := machinecredential.Load(openFileBackedConfig())
	assert.ErrorIs(t, userCredErr, machinecredential.ErrNotEnrolled)
}

func Test_machineEnroll_GivenAHostReplacedTheStorage_WhenEnrollingInSystemScope_ThenItFailsBeforeAnyRequest(t *testing.T) {
	systemDir := useTempSystemBaseDir(t)
	env := newEnrollEnv(t)
	enableSystemScope(env)
	env.config.SetStorage(configuration.NewJsonStorage(filepath.Join(t.TempDir(), "host.json")))

	err := env.enroll(map[string]string{
		flagDeviceToken: env.server.IssueDeviceToken(env.server.RegisterMachine("SERIAL-HOST-STORAGE")),
		flagScope:       scopeSystem,
	})

	require.ErrorContains(t, err, "cannot store a system scope credential")
	assert.Equal(t, 0, env.server.EnrollmentRequests())
	assert.NoDirExists(t, systemDir)
}

func Test_machineEnroll_systemScopeInvalidInputsFailWithoutUserStorage(t *testing.T) {
	tests := []struct {
		name  string
		flags map[string]any
		setup func(t *testing.T, systemDir string)
		// the system file is not checked before enrolling, so the error names the client the server created
		failsAfterEnrolling bool
	}{
		{name: "unknown_scope", flags: map[string]any{flagScope: "machine"}},
		{name: "explicit_empty_scope", flags: map[string]any{flagScope: ""}},
		{name: "non_string_scope", flags: map[string]any{flagScope: 123}},
		{name: "group_with_default_user_scope", flags: map[string]any{flagGroup: "staff"}},
		{name: "group_with_explicit_user_scope", flags: map[string]any{flagScope: scopeUser, flagGroup: "staff"}},
		{name: "explicit_empty_group", flags: map[string]any{flagScope: scopeSystem, flagGroup: ""}},
		{name: "non_string_group", flags: map[string]any{flagScope: scopeSystem, flagGroup: true}},
		{name: "non_string_profile", flags: map[string]any{flagScope: scopeSystem, profile.ConfigKey: 42}, failsAfterEnrolling: true},
		{name: "invalid_profile", flags: map[string]any{flagScope: scopeSystem, profile.ConfigKey: "../escape"}, failsAfterEnrolling: true},
		{name: "invalid_api_url", flags: map[string]any{flagScope: scopeSystem, configuration.API_URL: "not-a-url"}},
		{
			name:  "system_base_dir_unavailable",
			flags: map[string]any{flagScope: scopeSystem},
			setup: func(t *testing.T, _ string) {
				t.Helper()
				setTestSystemBaseDir(t, func() (string, error) { return "", errors.New("ProgramData unset") })
			},
			failsAfterEnrolling: true,
		},
		{
			name:  "storage_preflight_failure",
			flags: map[string]any{flagScope: scopeSystem},
			setup: func(t *testing.T, systemDir string) {
				t.Helper()
				require.NoError(t, os.MkdirAll(systemDir, 0o755))
				require.NoError(t, os.WriteFile(filepath.Join(systemDir, "snyk.json"), []byte("{corrupt"), 0o644))
			},
			failsAfterEnrolling: true,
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
			if tc.failsAfterEnrolling {
				assert.Equal(t, 1, env.server.ClientCount())
				assert.Contains(t, err.Error(), "enrolled as client")
			} else {
				assert.Equal(t, 0, env.server.ClientCount(), "single-use device token must not be spent")
			}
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
		flagScope:       scopeSystem,
	}))
	assert.NoFileExists(t, systemFile)

	// Enroll with --group (0640), then fail re-enrolment without --group and verify mode + contents stay intact.
	require.NoError(t, env.enroll(map[string]string{
		flagDeviceToken: env.server.IssueDeviceToken(env.server.RegisterMachine("SERIAL-GRP")),
		flagScope:       scopeSystem,
		flagGroup:       currentGroupName(t),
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

func Test_machineEnroll_systemScopeIgnoresUserTokenRegionAndUserCredential(t *testing.T) {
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
		flagScope:       scopeSystem,
	}))
	assert.NotContains(t, logs.String(), "replaced", "first system enrolment must not log replacement")
	assert.NotContains(t, logs.String(), userCred.ClientID)
	assert.Equal(t, env.server.URL, loadSystemIdentity(t, systemFile).Origin)

	reopenedUserCred, err := machinecredential.Load(openFileBackedConfig())
	require.NoError(t, err)
	assert.Equal(t, userCred.ClientID, reopenedUserCred.ClientID)
}

func Test_machineEnroll_logsOnlyTheReplacementOfACredentialOfTheSameScope(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows system-scope enrollment fails closed until Windows ACL support lands")
	}
	systemDir := useTempSystemBaseDir(t)
	env := newEnrollEnv(t)
	enableSystemScope(env)
	nop := zerolog.Nop()
	machinecredential.RegisterSystemCredential(env.config, systemDir, &nop, machinecredential.SystemEnrollTrust...)
	var logs bytes.Buffer
	logger := zerolog.New(&logs).Level(zerolog.DebugLevel)
	env.engine.SetLogger(&logger)
	require.NoError(t, env.enroll(map[string]string{
		flagDeviceToken: env.server.IssueDeviceToken(env.server.RegisterMachine("SERIAL-SYS-A")),
		flagScope:       scopeSystem,
	}))
	first := loadSystemIdentity(t, filepath.Join(systemDir, "snyk.json"))

	logs.Reset()
	require.NoError(t, env.enroll(map[string]string{
		flagDeviceToken: env.server.IssueDeviceToken(env.server.RegisterMachine("SERIAL-SYS-B")),
		flagScope:       scopeSystem,
	}))
	assert.Contains(t, logs.String(), "replaced the credential of client "+first.ClientID)

	logs.Reset()
	require.NoError(t, env.enroll(map[string]string{flagDeviceToken: env.server.IssueDeviceToken(env.server.RegisterMachine("SERIAL-USER"))}))
	assert.NotContains(t, logs.String(), "replaced", "a user enrolment does not replace the system scope credential")
}

func Test_machineEnroll_GivenAUserScopeCredential_WhenEnrollingInSystemScopeAgain_ThenTheReplacedSystemScopeClientIsNamed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows system-scope enrollment fails closed until Windows ACL support lands")
	}
	systemDir := useTempSystemBaseDir(t)
	env := newEnrollEnv(t)
	enableSystemScope(env)
	var logs bytes.Buffer
	logger := zerolog.New(&logs).Level(zerolog.DebugLevel)
	env.engine.SetLogger(&logger)
	require.NoError(t, env.enroll(map[string]string{flagDeviceToken: env.server.IssueDeviceToken(env.server.RegisterMachine("SERIAL-USER"))}))
	userCred, err := machinecredential.Load(openFileBackedConfig())
	require.NoError(t, err)
	require.NoError(t, env.enroll(map[string]string{
		flagDeviceToken: env.server.IssueDeviceToken(env.server.RegisterMachine("SERIAL-SYS-A")),
		flagScope:       scopeSystem,
	}))
	first := loadSystemIdentity(t, filepath.Join(systemDir, "snyk.json"))

	logs.Reset()
	require.NoError(t, env.enroll(map[string]string{
		flagDeviceToken: env.server.IssueDeviceToken(env.server.RegisterMachine("SERIAL-SYS-B")),
		flagScope:       scopeSystem,
	}))

	assert.Contains(t, logs.String(), "replaced the credential of client "+first.ClientID)
	assert.NotContains(t, logs.String(), userCred.ClientID)
}

func Test_machineEnroll_GivenASystemScopeFile_WhenEnrollingInSystemScope_ThenTheReplacementWarningFollowsItsContent(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows system-scope enrollment fails closed until Windows ACL support lands")
	}
	const unreadable = "replaced a stored machine credential that could not be read"
	tests := []struct {
		name    string
		content string
		want    string
	}{
		{name: "Given an empty file, Then nothing is reported", content: ""},
		{name: "Given a credential that cannot be decoded, Then an unreadable credential is reported", content: `{"INTERNAL_MACHINE_IDENTITY_STORAGE":"not a credential"}`, want: unreadable},
		{name: "Given a credential that is not a string, Then an unreadable credential is reported", content: `{"INTERNAL_MACHINE_IDENTITY_STORAGE":{"client_id":"not-a-string"}}`, want: unreadable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			systemDir := useTempSystemBaseDir(t)
			env := newEnrollEnv(t)
			enableSystemScope(env)
			var logs bytes.Buffer
			logger := zerolog.New(&logs).Level(zerolog.DebugLevel)
			env.engine.SetLogger(&logger)
			require.NoError(t, env.enroll(map[string]string{flagDeviceToken: env.server.IssueDeviceToken(env.server.RegisterMachine("SERIAL-USER"))}))
			require.NoError(t, os.Mkdir(systemDir, 0o755))
			require.NoError(t, os.Chmod(systemDir, 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(systemDir, "snyk.json"), []byte(tt.content), 0o644))

			logs.Reset()
			require.NoError(t, env.enroll(map[string]string{
				flagDeviceToken: env.server.IssueDeviceToken(env.server.RegisterMachine("SERIAL-SYS")),
				flagScope:       scopeSystem,
			}))

			if tt.want == "" {
				assert.NotContains(t, logs.String(), "replaced")
				return
			}
			assert.Contains(t, logs.String(), tt.want)
			assert.NotContains(t, logs.String(), "not a credential")
			assert.NotContains(t, logs.String(), "not-a-string")
		})
	}
}

func Test_machineEnroll_GivenACachedSystemScopeCredential_WhenEnrollingInUserScope_ThenNoReplacementIsLogged(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows system-scope enrollment fails closed until Windows ACL support lands")
	}
	systemDir := useTempSystemBaseDir(t)
	env := newEnrollEnv(t)
	enableSystemScope(env)
	configuration.WithCachingEnabled(time.Hour)(env.config)
	nop := zerolog.Nop()
	machinecredential.RegisterSystemCredential(env.config, systemDir, &nop, machinecredential.SystemEnrollTrust...)
	require.NoError(t, env.enroll(map[string]string{
		flagDeviceToken: env.server.IssueDeviceToken(env.server.RegisterMachine("SERIAL-SYS")),
		flagScope:       scopeSystem,
	}))
	systemClient := loadSystemIdentity(t, filepath.Join(systemDir, "snyk.json")).ClientID
	require.Equal(t, systemClient, machinecredential.StoredClientID(env.config.GetString(machinecredential.CONFIG_KEY_MACHINE_IDENTITY_STORAGE)), "precondition: the system scope credential is cached")
	var logs bytes.Buffer
	logger := zerolog.New(&logs).Level(zerolog.DebugLevel)
	env.engine.SetLogger(&logger)

	require.NoError(t, env.enroll(map[string]string{flagDeviceToken: env.server.IssueDeviceToken(env.server.RegisterMachine("SERIAL-USER"))}))

	assert.NotContains(t, logs.String(), "replaced", "a user enrolment does not replace the system scope credential")
}

func Test_machineEnroll_GivenAProfileTheEngineCannotLoad_WhenEnrolledInSystemScope_ThenItWarnsAndSucceeds(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows system-scope enrollment fails closed until Windows ACL support lands")
	}
	systemDir := useTempSystemBaseDir(t)
	env := newEnrollEnv(t)
	enableSystemScope(env)
	var logs bytes.Buffer
	logger := zerolog.New(&logs).Level(zerolog.DebugLevel)
	env.engine.SetLogger(&logger)

	require.NoError(t, env.enroll(map[string]string{
		flagDeviceToken:   env.server.IssueDeviceToken(env.server.RegisterMachine("SERIAL-SYS")),
		flagScope:         scopeSystem,
		profile.ConfigKey: "work",
	}))

	assert.FileExists(t, filepath.Join(systemDir, "snyk_profiles", "work.json"))
	assert.Contains(t, logs.String(), `"level":"warn"`)
	assert.Contains(t, logs.String(), "the configuration of profile work")
}
