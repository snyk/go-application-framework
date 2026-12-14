package workflow

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/rs/zerolog"
	"github.com/snyk/error-catalog-golang-public/cli"
	"github.com/snyk/error-catalog-golang-public/snyk_errors"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/pkg/auth"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/configuration/profile"
	"github.com/snyk/go-application-framework/pkg/networking"
)

const (
	profileTestKey        = "testkey"
	profileTestOnlyKey    = "onlydefault"
	profileTestScratchKey = "scratchkey"
	profileTestAltKey     = "altkey"

	// defaultPayload is what the leaf workflow reports on the configuration of the engine.
	defaultPayload = "default-value|default-value|default-value|only-default"
	// machinePayload is what the leaf workflow reports on the "machine" profile, which lacks the default-only key.
	machinePayload = "machine-value|machine-value|machine-value|"
)

// Codes come from the catalog constructors, so a renumbered entry does not fail the tests.
var (
	codeInvalidName = cli.NewInvalidConfigProfileNameError("").ErrorCode
	codeUnreadable  = cli.NewConfigProfileUnreadableError("").ErrorCode
	codeDirInvalid  = cli.NewConfigProfileDirectoryInvalidError("").ErrorCode
	codeUnavailable = cli.NewConfigProfilesUnavailableError("").ErrorCode
)

const (
	profileDirNotSetDetail = "The profile directory is not set. Set config_profile_dir to an absolute path."
)

type profileEnv struct {
	t       *testing.T
	dir     string
	base    configuration.Configuration
	engine  Engine
	leafMu  sync.Mutex
	leafCnt int

	// failureHook, when set before an invocation, runs in the post-invoke hook of a failed invocation.
	failureHook func(e Engine)
	// preInvokeHook runs in the pre-invoke hook of each root, if set.
	preInvokeHook PreInvokeHook

	hookMu    sync.Mutex
	hookErr   error
	hookValue string
	hookState hookState
}

// hookState is what a post-invoke hook sees of the engine.
type hookState struct {
	config       configuration.Configuration // the configuration of the hook engine
	value        string                      // profileTestKey in the configuration of the hook
	token        string                      // configuration.AUTHENTICATION_TOKEN in the configuration of the hook
	networkToken string                      // configuration.AUTHENTICATION_TOKEN in the configuration of the network access of the hook
	sameConfig   bool                        // the network access of the hook is bound to the configuration of the hook
	access       networking.NetworkAccess
}

func inspectHook(e Engine) hookState {
	cfg := e.GetConfiguration()
	netAccess := e.GetNetworkAccess()
	netCfg := netAccess.GetConfiguration()
	return hookState{
		config:       cfg,
		value:        cfg.GetString(profileTestKey),
		token:        cfg.GetString(configuration.AUTHENTICATION_TOKEN),
		networkToken: netCfg.GetString(configuration.AUTHENTICATION_TOKEN),
		sameConfig:   netCfg == cfg,
		access:       netAccess,
	}
}

// newProfileBase returns a configuration whose values come from a snyk.json file in dir. It has no profile directory,
// so a test that selects a profile sets profile.DirKey itself.
func newProfileBase(dir string) configuration.Configuration {
	base := configuration.NewWithOpts(
		configuration.WithFiles(filepath.Join(dir, "snyk.json")),
		configuration.WithCachingEnabled(configuration.NoCacheExpiration),
	)
	base.Set(profileTestKey, "default-value")
	base.Set(profileTestOnlyKey, "only-default")
	return base
}

// newProfileEnv returns an initialized engine whose profile files are in its temporary directory.
func newProfileEnv(t *testing.T) *profileEnv {
	t.Helper()
	dir := t.TempDir()
	base := newProfileBase(t.TempDir())
	base.Set(profile.DirKey, dir)
	return newProfileEnvWithBase(t, dir, base)
}

// newProfileEnvWithBase returns an initialized engine that runs on base, with the profile files in dir. Its "leaf"
// workflow reports "config|engineConfig|networkConfig|onlyKey" for the configurations it sees.
func newProfileEnvWithBase(t *testing.T, dir string, base configuration.Configuration) *profileEnv {
	t.Helper()
	env := &profileEnv{t: t, dir: dir, base: base, engine: NewWorkFlowEngine(base)}

	env.register("leaf", func(ictx InvocationContext, _ []Data) ([]Data, error) {
		env.leafMu.Lock()
		env.leafCnt++
		env.leafMu.Unlock()
		payload := fmt.Sprintf("%s|%s|%s|%s",
			ictx.GetConfiguration().GetString(profileTestKey),
			ictx.GetEngine().GetConfiguration().GetString(profileTestKey),
			ictx.GetNetworkAccess().GetConfiguration().GetString(profileTestKey),
			ictx.GetConfiguration().GetString(profileTestOnlyKey),
		)
		return []Data{NewData(NewTypeIdentifier(NewWorkflowIdentifier("leaf"), "observed"), "text/plain", payload)}, nil
	})
	env.register("bound", func(ictx InvocationContext, _ []Data) ([]Data, error) {
		state := "detached"
		if ictx.GetEngine().GetNetworkAccess().GetConfiguration() == ictx.GetConfiguration() {
			state = "bound"
		}
		return []Data{NewData(NewTypeIdentifier(NewWorkflowIdentifier("bound"), "observed"), "text/plain", state)}, nil
	})
	env.register("outer", func(ictx InvocationContext, _ []Data) ([]Data, error) {
		return ictx.GetEngine().Invoke(NewWorkflowIdentifier("leaf"))
	})
	// scratch reports the scratch key it sees, then sets it on its configuration.
	env.register("scratch", func(ictx InvocationContext, _ []Data) ([]Data, error) {
		seen := ictx.GetConfiguration().GetString(profileTestScratchKey)
		ictx.GetConfiguration().Set(profileTestScratchKey, "dirty")
		return []Data{NewData(NewTypeIdentifier(NewWorkflowIdentifier("scratch"), "observed"), "text/plain", seen)}, nil
	})
	// switcher selects a profile that does not exist, then invokes the leaf workflow as a nested invocation.
	env.register("switcher", func(ictx InvocationContext, _ []Data) ([]Data, error) {
		env.selectProfile("missing")
		return ictx.GetEngine().Invoke(NewWorkflowIdentifier("leaf"))
	})

	require.NoError(t, AddPreInvokeHook(env.engine, func(ctx context.Context, e Engine, setup InvokeSetup) {
		if env.preInvokeHook != nil {
			env.preInvokeHook(ctx, e, setup)
		}
	}))
	require.NoError(t, AddPostInvokeHook(env.engine, func(_ context.Context, e Engine, result InvokeOutput) {
		if env.failureHook != nil && result.GetError() != nil {
			env.failureHook(e)
		}
		env.hookMu.Lock()
		defer env.hookMu.Unlock()
		env.hookErr = result.GetError()
		env.hookValue = e.GetConfiguration().GetString(profileTestKey)
		env.hookState = inspectHook(e)
	}))
	require.NoError(t, env.engine.Init())
	return env
}

// register adds a workflow to the engine of the environment.
func (env *profileEnv) register(name string, cb Callback) {
	env.t.Helper()
	_, err := env.engine.Register(NewWorkflowIdentifier(name), ConfigurationOptionsFromFlagset(pflag.NewFlagSet(name, pflag.ContinueOnError)), cb)
	require.NoError(env.t, err)
}

// writeProfileFile writes the profile name, holding the value of profileTestKey, to profileDir/name.json.
func writeProfileFile(t *testing.T, profileDir, name, value string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(profileDir, 0o755))
	content := fmt.Sprintf(`{%q:%q}`, profileTestKey, value)
	require.NoError(t, os.WriteFile(filepath.Join(profileDir, name+".json"), []byte(content), 0o600))
}

func (env *profileEnv) writeProfile(name, value string) {
	env.t.Helper()
	writeProfileFile(env.t, env.dir, name, value)
}

func (env *profileEnv) selectProfile(name string) {
	env.base.Set(profile.ConfigKey, name)
}

// impl returns the engine implementation, to reach the profile registry of the engine.
func (env *profileEnv) impl() *EngineImpl {
	env.t.Helper()
	impl, ok := env.engine.(*EngineImpl)
	require.True(env.t, ok)
	return impl
}

// setRegistry makes the engine use reg as its profile registry for the profile directory that is set now.
func (env *profileEnv) setRegistry(reg profile.Registry) {
	env.t.Helper()
	impl := env.impl()
	impl.profiles, impl.profilesDir = reg, env.base.GetString(profile.DirKey)
}

func (env *profileEnv) leafRuns() int {
	env.leafMu.Lock()
	defer env.leafMu.Unlock()
	return env.leafCnt
}

// report returns the payload of the single output of an invocation.
func report(t *testing.T, output []Data, err error) string {
	t.Helper()
	require.NoError(t, err)
	require.Len(t, output, 1)
	payload, ok := output[0].GetPayload().(string)
	require.True(t, ok)
	return payload
}

// assertCatalogCode asserts that err is the catalog error itself, not a wrapper of one, with the code. The registry tests
// own the detail of the errors that the registry returns.
func assertCatalogCode(t *testing.T, err error, code string) {
	t.Helper()
	// IsType fails for a wrapper, which errors.As would still find
	if !assert.IsType(t, snyk_errors.Error{}, err, "the error must not be wrapped") {
		return
	}
	var catalogErr snyk_errors.Error
	require.ErrorAs(t, err, &catalogErr)
	assert.Equal(t, code, catalogErr.ErrorCode)
}

// assertCatalogError asserts that err is the catalog error itself, not a wrapper of one, with the code and detail, and
// that it has no upstream cause. The engine creates these errors without a cause.
func assertCatalogError(t *testing.T, err error, code, detail string) {
	t.Helper()
	if !assert.IsType(t, snyk_errors.Error{}, err, "the error must not be wrapped") {
		return
	}
	var catalogErr snyk_errors.Error
	require.ErrorAs(t, err, &catalogErr)
	assert.Equal(t, code, catalogErr.ErrorCode)
	assert.Equal(t, detail, catalogErr.Detail)
	assert.Nil(t, errors.Unwrap(catalogErr), "the engine has no cause to wrap")
}

func assertFailedInvocation(t *testing.T, env *profileEnv, output []Data, err error) {
	t.Helper()
	assert.Error(t, err)
	assert.Empty(t, output)
	assert.Equal(t, 0, env.leafRuns(), "the workflow must not run")

	env.hookMu.Lock()
	defer env.hookMu.Unlock()
	assert.Empty(t, env.hookValue, "post-invoke hooks must not see the default configuration")
	assert.Empty(t, env.hookState.token, "the hook configuration must not read the environment")
	assert.Empty(t, env.hookState.networkToken, "the hook network access must not read the environment")
	assert.True(t, env.hookState.sameConfig, "the hook network access must be bound to the hook configuration")
	assert.NotSame(t, env.engine.GetNetworkAccess(), env.hookState.access, "the hook must not get the network access of the engine")
}

// Test_Engine_Profile_NetworkAccessIsBoundToTheInvocationConfiguration checks that the network access an invocation reaches
// through its engine is bound to the configuration of the invocation, for the default profile and for a selected one.
func Test_Engine_Profile_NetworkAccessIsBoundToTheInvocationConfiguration(t *testing.T) {
	env := newProfileEnv(t)
	env.writeProfile("machine", "machine-value")

	for _, name := range []string{"", "machine"} {
		env.selectProfile(name)
		output, err := env.engine.Invoke(NewWorkflowIdentifier("bound"))
		assert.Equal(t, "bound", report(t, output, err), "profile %q", name)
	}
}

// Test_Engine_Profile_RootRunsOnSelectedProfile checks that a root invocation runs on the selected profile, and that a
// later selection makes the next root invocation run on the other profile.
func Test_Engine_Profile_RootRunsOnSelectedProfile(t *testing.T) {
	env := newProfileEnv(t)
	env.writeProfile("first", "first-value")
	env.writeProfile("second", "second-value")

	env.selectProfile("first")
	output, err := env.engine.Invoke(NewWorkflowIdentifier("leaf"))
	// the profile file holds the value, and the default-only key is not part of the profile
	assert.Equal(t, "first-value|first-value|first-value|", report(t, output, err))

	env.selectProfile("second")
	output, err = env.engine.Invoke(NewWorkflowIdentifier("leaf"))
	assert.Equal(t, "second-value|second-value|second-value|", report(t, output, err))
}

// Test_Engine_Profile_FailedSelectionFailsTheInvocation checks each way a root invocation can fail to select its profile.
func Test_Engine_Profile_FailedSelectionFailsTheInvocation(t *testing.T) {
	t.Setenv("SNYK_TOKEN", "token-from-environment") // no failed selection may read the environment

	tests := []struct {
		name  string
		setup func(env *profileEnv)
		// wantDetail is set only for errors that the engine creates
		wantDetail   string
		wantCode     string
		fix          func(env *profileEnv)
		wantAfterFix string
	}{
		{
			name: "corrupt_profile_file_fails_the_invocation",
			setup: func(env *profileEnv) {
				require.NoError(env.t, os.WriteFile(filepath.Join(env.dir, "broken.json"), []byte("{not json"), 0o600))
				env.selectProfile("broken")
			},
			wantCode: codeUnreadable,
		},
		{
			name:     "name_with_a_path_separator_is_rejected",
			setup:    func(env *profileEnv) { env.selectProfile("../escape") },
			wantCode: codeInvalidName,
		},
		{
			name:       "nil_profile_fails_the_invocation",
			setup:      func(env *profileEnv) { env.setRegistry(nilProfileRegistry{}); env.selectProfile("anything") },
			wantCode:   codeUnavailable,
			wantDetail: `Profiles are unavailable: profile "anything" has no configuration.`,
		},
		{
			name:       "profile_without_configuration_fails_the_invocation",
			setup:      func(env *profileEnv) { env.setRegistry(nilConfigRegistry{}); env.selectProfile("machine") },
			wantCode:   codeUnavailable,
			wantDetail: `Profiles are unavailable: profile "machine" has no configuration.`,
		},
		{
			name: "relative_base_dir_fails_the_selection_and_is_retried_after_the_fix",
			setup: func(env *profileEnv) {
				env.base.Set(profile.DirKey, "relative-profiles")
				env.selectProfile("machine")
			},
			wantCode:     codeDirInvalid,
			fix:          func(env *profileEnv) { env.base.Set(profile.DirKey, env.dir) },
			wantAfterFix: machinePayload,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := newProfileEnv(t)
			env.writeProfile("machine", "machine-value")
			tc.setup(env)

			output, err := env.engine.Invoke(NewWorkflowIdentifier("leaf"))
			assertFailedInvocation(t, env, output, err)
			env.hookMu.Lock()
			hookErr := env.hookErr
			env.hookMu.Unlock()
			for _, got := range []error{err, hookErr} {
				if tc.wantDetail != "" {
					assertCatalogError(t, got, tc.wantCode, tc.wantDetail)
				} else {
					assertCatalogCode(t, got, tc.wantCode)
				}
			}

			if tc.fix != nil {
				tc.fix(env)
				output, err = env.engine.Invoke(NewWorkflowIdentifier("leaf"))
				assert.Equal(t, tc.wantAfterFix, report(t, output, err), "the failure must not be cached")
			}
		})
	}
}

// Test_Engine_Profile_PersistedWriteCreatesTheSelectedProfileFile checks that a selected profile without a file runs
// empty, and that a value persisted by a workflow on the configuration it reaches creates the profile file.
func Test_Engine_Profile_PersistedWriteCreatesTheSelectedProfileFile(t *testing.T) {
	profileDir := filepath.Join(t.TempDir(), "not-yet")
	base := newProfileBase(t.TempDir())
	base.Set(profile.DirKey, profileDir)
	env := newProfileEnvWithBase(t, profileDir, base)
	// as the auth workflow does, the workflow registers the key on the configuration it reaches, because a clone does
	// not inherit the persisted keys
	env.register("persist", func(ictx InvocationContext, _ []Data) ([]Data, error) {
		ictx.GetConfiguration().PersistInStorage(profileTestKey)
		ictx.GetConfiguration().Set(profileTestKey, "persisted-value")
		return []Data{NewData(NewTypeIdentifier(NewWorkflowIdentifier("persist"), "observed"), "text/plain", "ok")}, nil
	})
	env.selectProfile("new")

	output, err := env.engine.Invoke(NewWorkflowIdentifier("leaf"))
	assert.Equal(t, "|||", report(t, output, err), "a profile without a file is empty")
	_, statErr := os.Stat(profileDir)
	assert.ErrorIs(t, statErr, os.ErrNotExist, "reading must create nothing")

	output, err = env.engine.Invoke(NewWorkflowIdentifier("persist"))
	assert.Equal(t, "ok", report(t, output, err))
	content, err := os.ReadFile(filepath.Join(profileDir, "new.json"))
	require.NoError(t, err)
	assert.JSONEq(t, `{"testkey":"persisted-value"}`, string(content))

	// an engine that starts after the write, as a later process does, reads the value from the file
	base = newProfileBase(t.TempDir())
	base.Set(profile.DirKey, profileDir)
	later := newProfileEnvWithBase(t, profileDir, base)
	later.selectProfile("new")
	output, err = later.engine.Invoke(NewWorkflowIdentifier("leaf"))
	assert.Equal(t, "persisted-value|persisted-value|persisted-value|", report(t, output, err))
}

// Test_Engine_Profile_InvocationWithoutSelectionKeepsItsConfiguration checks the invocations that do not select a profile:
// a root without a key or with the default name, an invocation with its own configuration, and nested invocations.
func Test_Engine_Profile_InvocationWithoutSelectionKeepsItsConfiguration(t *testing.T) {
	custom := configuration.NewInMemory()
	custom.Set(profileTestKey, "custom-value")

	tests := []struct {
		name     string
		key      string
		workflow string
		opts     []EngineInvokeOption
		want     string
	}{
		{name: "empty_key_uses_the_engine_configuration", key: "", workflow: "leaf", want: defaultPayload},
		{name: "default_name_uses_the_engine_configuration", key: profile.DefaultName, workflow: "leaf", want: defaultPayload},
		{name: "invocation_with_its_own_configuration_replaces_the_selection", key: "missing", workflow: "leaf",
			opts: []EngineInvokeOption{WithConfig(custom)}, want: "custom-value|default-value|custom-value|"},
		{name: "nested_invocation_keeps_the_profile_of_its_root", key: "machine", workflow: "outer", want: machinePayload},
		{name: "nested_invocation_ignores_a_later_selection", key: "machine", workflow: "switcher", want: machinePayload},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := newProfileEnv(t)
			env.writeProfile("machine", "machine-value")
			env.selectProfile(tc.key)

			output, err := env.engine.Invoke(NewWorkflowIdentifier(tc.workflow), tc.opts...)
			assert.Equal(t, tc.want, report(t, output, err))
		})
	}
}

// Test_Engine_Profile_NoRegistryIsBuiltForTheDefaultProfile checks that selecting the default profile neither reads the
// profile directory nor builds a registry.
func Test_Engine_Profile_NoRegistryIsBuiltForTheDefaultProfile(t *testing.T) {
	base := newProfileBase(t.TempDir())
	var dirReads atomic.Int32
	base.AddDefaultValue(profile.DirKey, func(_ configuration.Configuration, existing interface{}) (interface{}, error) {
		dirReads.Add(1)
		return existing, nil
	})
	env := newProfileEnvWithBase(t, t.TempDir(), base)

	for _, name := range []string{"", profile.DefaultName} {
		env.selectProfile(name)
		output, err := env.engine.Invoke(NewWorkflowIdentifier("leaf"))
		assert.Equal(t, defaultPayload, report(t, output, err), "profile %q", name)
	}
	assert.Equal(t, int32(0), dirReads.Load(), "the default profile must not read the profile directory")
	assert.Nil(t, env.impl().profiles, "the default profile must not build a registry")
}

// Test_Engine_Profile_ConcurrentInvocations checks that concurrent nested invocations on a selected profile all see it.
func Test_Engine_Profile_ConcurrentInvocations(t *testing.T) {
	env := newProfileEnv(t)
	env.writeProfile("machine", "machine-value")
	env.selectProfile("machine")

	const workers = 16
	var wg sync.WaitGroup
	reports := make([]string, workers)
	errs := make([]error, workers)
	for i := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var output []Data
			output, errs[i] = env.engine.Invoke(NewWorkflowIdentifier("outer"))
			if errs[i] == nil && len(output) == 1 {
				payload, ok := output[0].GetPayload().(string)
				assert.True(t, ok, "payload of worker %d is a string", i)
				reports[i] = payload
			}
		}()
	}
	wg.Wait()
	for i := range workers {
		require.NoError(t, errs[i])
		assert.Equal(t, machinePayload, reports[i])
	}
}

type nilProfileRegistry struct{}

//nolint:nilnil // the registry breaks its contract on purpose: the engine must fail the invocation, not run it
func (nilProfileRegistry) Profile(string) (profile.Profile, error) { return nil, nil }

func (nilProfileRegistry) SetIgnoredEnvVars(...string) error { return nil }

// nilConfigRegistry finds profiles that have no configuration.
type nilConfigRegistry struct{}

func (nilConfigRegistry) Profile(name string) (profile.Profile, error) {
	return nilConfigProfile{name: name}, nil
}

func (nilConfigRegistry) SetIgnoredEnvVars(...string) error { return nil }

type nilConfigProfile struct{ name string }

func (p nilConfigProfile) Name() string                             { return p.name }
func (nilConfigProfile) Configuration() configuration.Configuration { return nil }

// Test_Engine_Profile_HookSeesAndIsBoundToSelectedProfile checks that the post-invoke hooks see the configuration of a
// selected profile, and that their network access is bound to it.
func Test_Engine_Profile_HookSeesAndIsBoundToSelectedProfile(t *testing.T) {
	env := newProfileEnv(t)
	env.writeProfile("machine", "machine-value")
	env.selectProfile("machine")

	_, err := env.engine.Invoke(NewWorkflowIdentifier("leaf"))
	require.NoError(t, err)

	env.hookMu.Lock()
	defer env.hookMu.Unlock()
	assert.NoError(t, env.hookErr)
	assert.Equal(t, "machine-value", env.hookValue, "the hook must see the configuration of the selected profile")
	assert.Equal(t, "machine-value", env.hookState.value)
	assert.True(t, env.hookState.sameConfig, "the hook network access must be bound to the hook configuration")
}

// Test_Engine_Profile_NestedInvocationFromHookAfterFailedSelectionStaysEmpty checks that a nested invocation that a
// post-invoke hook starts after a failed selection runs on the empty configuration, not on the default profile.
func Test_Engine_Profile_NestedInvocationFromHookAfterFailedSelectionStaysEmpty(t *testing.T) {
	env := newProfileEnv(t)
	env.selectProfile("../escape")

	var nestedPayload string
	var nestedErr error
	env.failureHook = func(e Engine) {
		output, err := e.Invoke(NewWorkflowIdentifier("leaf"))
		nestedErr = err
		if err == nil && len(output) == 1 {
			if payload, ok := output[0].GetPayload().(string); ok {
				nestedPayload = payload
			}
		}
	}

	output, err := env.engine.Invoke(NewWorkflowIdentifier("leaf"))
	assertCatalogCode(t, err, codeInvalidName)
	assert.Empty(t, output)

	// Invoke returns once the hooks completed, so the hook's writes are visible here
	require.NoError(t, nestedErr)
	assert.Equal(t, "|||", nestedPayload, "the nested invocation must not read the default profile")
}

// Test_Engine_Profile_ChangedDirKeyRebuildsTheRegistry checks that a profile directory set after the first lookup on the
// same configuration is the one that later selections read, and that an unchanged directory keeps the registry and its
// profile instances.
func Test_Engine_Profile_ChangedDirKeyRebuildsTheRegistry(t *testing.T) {
	env := newProfileEnv(t)
	env.writeProfile("machine", "machine-value")
	otherDir := t.TempDir()
	writeProfileFile(t, otherDir, "machine", "other-value")
	env.selectProfile("machine")

	first, err := GetProfileRegistry(env.engine)
	require.NoError(t, err)
	firstMachine, err := first.Profile("machine")
	require.NoError(t, err)
	output, err := env.engine.Invoke(NewWorkflowIdentifier("leaf"))
	assert.Equal(t, machinePayload, report(t, output, err))

	same, err := GetProfileRegistry(env.engine)
	require.NoError(t, err)
	assert.Same(t, first, same, "an unchanged directory must keep the registry")
	sameMachine, err := same.Profile("machine")
	require.NoError(t, err)
	assert.Same(t, firstMachine, sameMachine, "a profile must keep its instance")

	env.base.Set(profile.DirKey, otherDir)
	output, err = env.engine.Invoke(NewWorkflowIdentifier("leaf"))
	assert.Equal(t, "other-value|other-value|other-value|", report(t, output, err), "the invocation must read the new directory")

	rebuilt, err := GetProfileRegistry(env.engine)
	require.NoError(t, err)
	assert.NotSame(t, first, rebuilt, "a changed directory must replace the registry")

	env.base.Set(profile.DirKey, "")
	_, err = GetProfileRegistry(env.engine)
	require.Error(t, err, "an emptied directory must not keep the registry")
	assertCatalogError(t, err, codeDirInvalid, profileDirNotSetDetail)
}

// Test_Engine_Profile_UnknownProfileNameRunsEmptyAndIsLoggedOnce checks that a selected profile without a file runs on an
// empty profile, creates no file, and is logged at debug level once, with the path of the file it would be stored in.
func Test_Engine_Profile_UnknownProfileNameRunsEmptyAndIsLoggedOnce(t *testing.T) {
	env := newProfileEnv(t)
	var logs bytes.Buffer
	logger := zerolog.New(&logs).Level(zerolog.DebugLevel)
	env.engine.SetLogger(&logger)
	env.selectProfile("nonexistent")

	for range 2 {
		output, err := env.engine.Invoke(NewWorkflowIdentifier("leaf"))
		assert.Equal(t, "|||", report(t, output, err), "a profile without a file is empty")
	}

	_, statErr := os.Stat(filepath.Join(env.dir, "nonexistent.json"))
	assert.ErrorIs(t, statErr, os.ErrNotExist, "the typo must not create a profile file")
	want := fmt.Sprintf("profile %q has no file yet, using an empty profile (%s)", "nonexistent", filepath.Join(env.dir, "nonexistent.json"))
	var profileMessages []string
	for _, message := range debugMessages(t, logs.String()) {
		if strings.HasPrefix(message, "profile ") {
			profileMessages = append(profileMessages, message)
		}
	}
	assert.Equal(t, []string{want}, profileMessages)
}

// debugMessages returns the messages of the debug entries in the JSON log output.
func debugMessages(t *testing.T, logOutput string) []string {
	t.Helper()
	var messages []string
	for line := range strings.SplitSeq(strings.TrimSpace(logOutput), "\n") {
		if line == "" {
			continue
		}
		var entry struct {
			Level   string `json:"level"`
			Message string `json:"message"`
		}
		require.NoError(t, json.Unmarshal([]byte(line), &entry))
		if entry.Level == zerolog.DebugLevel.String() {
			messages = append(messages, entry.Message)
		}
	}
	return messages
}

// Test_Engine_Profile_EnvironmentSelectsTheProfile pins which environment variables select the profile of an engine whose
// configuration comes from configuration.New, which reads the environment without a prefix. The unprefixed variables
// select the profile and its directory, and a prefixed variable is not read unless the application registers it.
func Test_Engine_Profile_EnvironmentSelectsTheProfile(t *testing.T) {
	dir := t.TempDir()
	writeProfileFile(t, dir, "machine", "machine-value")

	t.Run("unprefixed_variables_select_the_profile_and_its_directory", func(t *testing.T) {
		t.Setenv("CONFIG_PROFILE", "machine")
		t.Setenv("CONFIG_PROFILE_DIR", dir)
		base := configuration.New()
		base.Set(profileTestKey, "default-value")
		env := newProfileEnvWithBase(t, dir, base)

		output, err := env.engine.Invoke(NewWorkflowIdentifier("leaf"))
		assert.Equal(t, machinePayload, report(t, output, err))
	})

	t.Run("prefixed_variables_are_not_read", func(t *testing.T) {
		t.Setenv("CONFIG_PROFILE", "")
		t.Setenv("CONFIG_PROFILE_DIR", "")
		t.Setenv("SNYK_CONFIG_PROFILE", "machine")
		t.Setenv("SNYK_CONFIG_PROFILE_DIR", dir)
		base := configuration.New()
		base.Set(profileTestKey, "default-value")
		env := newProfileEnvWithBase(t, dir, base)

		output, err := env.engine.Invoke(NewWorkflowIdentifier("leaf"))
		assert.Equal(t, "default-value|default-value|default-value|", report(t, output, err))
	})
}

// Test_Engine_Profile_InvocationChangesStayInItsConfiguration checks that a change a workflow makes to its configuration
// neither reaches the profile nor the invocations that follow.
func Test_Engine_Profile_InvocationChangesStayInItsConfiguration(t *testing.T) {
	env := newProfileEnv(t)
	env.writeProfile("machine", "machine-value")
	env.selectProfile("machine")

	for range 2 {
		output, err := env.engine.Invoke(NewWorkflowIdentifier("scratch"))
		assert.Empty(t, report(t, output, err), "a later invocation must not see the change of an earlier one")
	}

	registry, err := env.impl().profileRegistry()
	require.NoError(t, err)
	p, err := registry.Profile("machine")
	require.NoError(t, err)
	assert.Empty(t, p.Configuration().GetString(profileTestScratchKey), "the profile must not see the change")
}

// Test_Engine_Profile_RegistryFollowsSetConfiguration checks that the registry is kept while the configuration stays the
// same, and that SetConfiguration replaces it with one that derives from the new configuration.
func Test_Engine_Profile_RegistryFollowsSetConfiguration(t *testing.T) {
	env := newProfileEnv(t)
	env.writeProfile("machine", "machine-value")
	env.selectProfile("machine")
	env.register("probe", func(ictx InvocationContext, _ []Data) ([]Data, error) {
		cfg := ictx.GetConfiguration()
		payload := cfg.GetString(profileTestKey) + "|" + cfg.GetString(profileTestAltKey)
		return []Data{NewData(NewTypeIdentifier(NewWorkflowIdentifier("probe"), "observed"), "text/plain", payload)}, nil
	})

	first, err := GetProfileRegistry(env.engine)
	require.NoError(t, err)
	second, err := GetProfileRegistry(env.engine)
	require.NoError(t, err)
	assert.Same(t, first, second, "the registry must be kept while the configuration stays the same")

	output, err := env.engine.Invoke(NewWorkflowIdentifier("probe"))
	assert.Equal(t, "machine-value|", report(t, output, err), "the first configuration has no registration for the key")

	configB := newProfileBase(t.TempDir())
	configB.Set(profile.DirKey, env.dir)
	configB.Set(profile.ConfigKey, "machine")
	configB.AddDefaultValue(profileTestAltKey, configuration.ImmutableDefaultValueFunction("from-b"))
	env.engine.SetConfiguration(configB)

	third, err := GetProfileRegistry(env.engine)
	require.NoError(t, err)
	assert.NotSame(t, first, third, "SetConfiguration must replace the registry")
	p, err := third.Profile("machine")
	require.NoError(t, err)
	assert.Equal(t, "from-b", p.Configuration().GetString(profileTestAltKey), "the profiles must derive from the new configuration")

	output, err = env.engine.Invoke(NewWorkflowIdentifier("probe"))
	assert.Equal(t, "machine-value|from-b", report(t, output, err), "the profile must derive from the new configuration")
}

// Test_Engine_Profile_WithoutDirKeyFailsSelection checks that an engine without a profile directory fails the selection of
// a profile, and that the failure reads and creates nothing in the home directory, which is a temporary directory here.
// The application sets the default directory, see the application tests.
func Test_Engine_Profile_WithoutDirKeyFailsSelection(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	env := newProfileEnvWithBase(t, t.TempDir(), newProfileBase(t.TempDir()))
	env.selectProfile("machine")

	output, err := env.engine.Invoke(NewWorkflowIdentifier("leaf"))
	assertFailedInvocation(t, env, output, err)
	assertCatalogError(t, err, codeDirInvalid, profileDirNotSetDetail)
	entries, err := os.ReadDir(home)
	require.NoError(t, err)
	assert.Empty(t, entries, "the home directory must not be touched")
}

// Test_Engine_Profile_FailedDirDefaultIsReportedWithItsCause checks that when the default of the profile directory fails,
// for example because the home directory is unknown, the selection fails with the cause instead of "not set".
func Test_Engine_Profile_FailedDirDefaultIsReportedWithItsCause(t *testing.T) {
	cause := errors.New("home directory could not be determined")
	base := newProfileBase(t.TempDir())
	base.AddDefaultValue(profile.DirKey, func(_ configuration.Configuration, _ interface{}) (interface{}, error) {
		return "", cause
	})
	env := newProfileEnvWithBase(t, t.TempDir(), base)
	env.selectProfile("machine")

	output, err := env.engine.Invoke(NewWorkflowIdentifier("leaf"))
	assertFailedInvocation(t, env, output, err)
	var catalogErr snyk_errors.Error
	require.ErrorAs(t, err, &catalogErr)
	assert.Equal(t, codeDirInvalid, catalogErr.ErrorCode)
	assert.Equal(t, "The profile directory is not set and has no default: home directory could not be determined. Set config_profile_dir to an absolute path.", catalogErr.Detail)
	assert.ErrorIs(t, err, cause)
}

// Test_GetProfileRegistry_IsTheRegistryOfTheSelection checks that a value set on a profile through the registry is seen by
// a root invocation that selects that profile.
func Test_GetProfileRegistry_IsTheRegistryOfTheSelection(t *testing.T) {
	env := newProfileEnv(t)
	env.writeProfile("x", "x-value")

	registry, err := GetProfileRegistry(env.engine)
	require.NoError(t, err)
	p, err := registry.Profile("x")
	require.NoError(t, err)
	p.Configuration().Set(profileTestKey, "marker")

	env.selectProfile("x")
	output, err := env.engine.Invoke(NewWorkflowIdentifier("leaf"))
	assert.Equal(t, "marker|marker|marker|", report(t, output, err), "the invocation must clone the instance the registry returns")
}

// foreignEngine is an engine that is not an EngineImpl, so it owns no profile registry.
type foreignEngine struct{ Engine }

// Test_GetProfileRegistry_IsSharedWithTheInvocationEngine checks that a workflow reaches the registry of the engine
// through the engine of its invocation context.
func Test_GetProfileRegistry_IsSharedWithTheInvocationEngine(t *testing.T) {
	env := newProfileEnv(t)
	var fromWorkflow profile.Registry
	var workflowErr error
	env.register("registry", func(ictx InvocationContext, _ []Data) ([]Data, error) {
		fromWorkflow, workflowErr = GetProfileRegistry(ictx.GetEngine())
		return nil, nil
	})

	direct, err := GetProfileRegistry(env.engine)
	require.NoError(t, err)
	_, err = env.engine.Invoke(NewWorkflowIdentifier("registry"))
	require.NoError(t, err)
	require.NoError(t, workflowErr)
	assert.Same(t, direct, fromWorkflow, "the invocation engine must expose the registry of the engine")
}

// Test_GetProfileRegistry_FailsForAnEngineWithoutProfiles checks that an engine without profiles is an error that names
// the cause, rather than a nil registry.
func Test_GetProfileRegistry_FailsForAnEngineWithoutProfiles(t *testing.T) {
	env := newProfileEnv(t)

	registry, err := GetProfileRegistry(foreignEngine{Engine: env.engine})
	assertCatalogError(t, err, codeUnavailable, "Profiles are unavailable: the engine does not support profiles.")
	assert.Nil(t, registry)
}

// Test_Engine_ProfileIgnoredEnvVarsAreSetOnTheRegistry checks that names set with SetIgnoredEnvVars on the registry of
// the engine apply to named profiles only.
func Test_Engine_ProfileIgnoredEnvVarsAreSetOnTheRegistry(t *testing.T) {
	t.Setenv("SNYK_TOKEN", "ambient")

	dir := t.TempDir()
	base := configuration.NewWithOpts(
		configuration.WithFiles(filepath.Join(t.TempDir(), "snyk.json")),
		configuration.WithSupportedEnvVarPrefixes("snyk_"),
	)
	base.Set(profile.DirKey, dir)
	env := newProfileEnvWithBase(t, dir, base)
	env.writeProfile("machine", "machine-value")

	registry, err := GetProfileRegistry(env.engine)
	require.NoError(t, err)
	require.NoError(t, registry.SetIgnoredEnvVars("SNYK_TOKEN"))
	named, err := registry.Profile("machine")
	require.NoError(t, err)
	assert.Empty(t, named.Configuration().GetString("snyk_token"))

	def, err := registry.Profile(profile.DefaultName)
	require.NoError(t, err)
	assert.Equal(t, "ambient", def.Configuration().GetString("snyk_token"))
}

// Test_Engine_ProfileIgnoredEnvVarsAreDroppedWhenTheRegistryIsRebuilt checks the contract of GetProfileRegistry: a
// registry that the engine rebuilds on SetConfiguration no longer has the names, so the caller sets them again.
func Test_Engine_ProfileIgnoredEnvVarsAreDroppedWhenTheRegistryIsRebuilt(t *testing.T) {
	t.Setenv("SNYK_TOKEN", "ambient")

	dir := t.TempDir()
	base := configuration.NewWithOpts(
		configuration.WithFiles(filepath.Join(t.TempDir(), "snyk.json")),
		configuration.WithSupportedEnvVarPrefixes("snyk_"),
	)
	base.Set(profile.DirKey, dir)
	env := newProfileEnvWithBase(t, dir, base)
	env.writeProfile("machine", "machine-value")

	registry, err := GetProfileRegistry(env.engine)
	require.NoError(t, err)
	require.NoError(t, registry.SetIgnoredEnvVars("SNYK_TOKEN"))

	env.impl().SetConfiguration(base)
	rebuilt, err := GetProfileRegistry(env.engine)
	require.NoError(t, err)
	assert.NotSame(t, registry, rebuilt)
	named, err := rebuilt.Profile("machine")
	require.NoError(t, err)
	assert.Equal(t, "ambient", named.Configuration().GetString("snyk_token"))
}

// Test_Engine_Profile_NetworkStackAndAccessorsAgreeForDefaultAndNamedRoots checks that the default profile and a named
// profile give the same network stack to a root and to a workflow it invokes, and that the engine accessor of each reports
// the configuration of its own profile, with a network access bound to the configuration of the invocation.
func Test_Engine_Profile_NetworkStackAndAccessorsAgreeForDefaultAndNamedRoots(t *testing.T) {
	env := newProfileEnv(t)
	env.writeProfile("machine", "machine-value")
	server, probes := newProbeServer(t)
	addNetworkProbes(env.engine)

	// seen maps each workflow to the profile value that its engine accessor reports; tree is the profile value that the
	// network stack of the tree is bound to, which the root and the nested workflow share
	seen := map[string]string{}
	var tree string
	record := func(ictx InvocationContext, name string, isRoot bool) {
		if isRoot {
			assert.Same(t, ictx.GetConfiguration(), ictx.GetEngine().GetNetworkAccess().GetConfiguration())
		}
		assert.Equal(t, tree, ictx.GetEngine().GetNetworkAccess().GetConfiguration().GetString(profileTestKey), name)
		seen[name] = ictx.GetEngine().GetConfiguration().GetString(profileTestKey)
	}
	env.register("probe-root", func(ictx InvocationContext, _ []Data) ([]Data, error) {
		record(ictx, "probe-root", true)
		assert.NoError(t, probeFetch(ictx, server.URL, "/root"))
		return ictx.GetEngine().Invoke(NewWorkflowIdentifier("probe-nested"))
	})
	env.register("probe-nested", func(ictx InvocationContext, _ []Data) ([]Data, error) {
		record(ictx, "probe-nested", false)
		assert.NoError(t, probeFetch(ictx, server.URL, "/nested"))
		return nil, nil
	})

	for _, tc := range []struct{ profile, value string }{{"", "default-value"}, {"machine", "machine-value"}} {
		env.selectProfile(tc.profile)
		tree = tc.value
		probes.reset()
		clear(seen)

		_, err := env.engine.Invoke(NewWorkflowIdentifier("probe-root"))

		require.NoError(t, err, "profile %q", tc.profile)
		assert.Equal(t, probeSeenWithoutLocal(), probes.get("/root"), "profile %q", tc.profile)
		assert.Equal(t, probeSeenWithoutLocal(), probes.get("/nested"), "profile %q", tc.profile)
		assert.Equal(t, map[string]string{"probe-root": tc.value, "probe-nested": tc.value}, seen, "profile %q", tc.profile)
	}
}

// Test_Engine_Profile_NestedInvocationFromHookAfterFailedSelectionKeepsTheEngineNetworkStack checks that a nested invocation
// that a post-invoke hook starts after a failed selection still reaches the requests with the header and middleware of the
// engine network access.
func Test_Engine_Profile_NestedInvocationFromHookAfterFailedSelectionKeepsTheEngineNetworkStack(t *testing.T) {
	env := newProfileEnv(t)
	env.selectProfile("../escape")
	server, probes := newProbeServer(t)
	addNetworkProbes(env.engine)
	env.register("probe-nested", func(ictx InvocationContext, _ []Data) ([]Data, error) {
		return nil, probeFetch(ictx, server.URL, "/nested")
	})

	var nestedErr error
	env.failureHook = func(e Engine) {
		_, nestedErr = e.Invoke(NewWorkflowIdentifier("probe-nested"))
	}

	output, err := env.engine.Invoke(NewWorkflowIdentifier("leaf"))

	assertCatalogCode(t, err, codeInvalidName)
	assert.Empty(t, output)
	require.NoError(t, nestedErr)
	assert.Equal(t, probeSeenWithoutLocal(), probes.get("/nested"))
}

// Test_Engine_Profile_NestedWorkflowOfNamedRootSeesHeaderAddedThroughTheEngineAccessor checks that a header that a named root
// adds through the engine accessor reaches the workflows it invokes. The accessor reports the base network stack of the
// root, which the nested workflows derive from, and not the network access of the engine. The root also fetches through the
// accessor itself, a positive control: the header must reach that request too.
func Test_Engine_Profile_NestedWorkflowOfNamedRootSeesHeaderAddedThroughTheEngineAccessor(t *testing.T) {
	env := newProfileEnv(t)
	env.writeProfile("machine", "machine-value")
	env.selectProfile("machine")
	server, probes := newProbeServer(t)
	addNetworkProbes(env.engine)
	env.register("probe-root", func(ictx InvocationContext, _ []Data) ([]Data, error) {
		accessor := ictx.GetEngine().GetNetworkAccess()
		accessor.AddHeaderField(probeLateHeader, "late-value")
		res, err := accessor.GetUnauthorizedHttpClient().Get(server.URL + "/root")
		if res != nil {
			_ = res.Body.Close()
		}
		assert.NoError(t, err)
		return ictx.GetEngine().Invoke(NewWorkflowIdentifier("probe-nested"))
	})
	env.register("probe-nested", func(ictx InvocationContext, _ []Data) ([]Data, error) {
		return nil, probeFetch(ictx, server.URL, "/nested")
	})

	_, err := env.engine.Invoke(NewWorkflowIdentifier("probe-root"))

	require.NoError(t, err)
	assert.Equal(t, probeSeen{Engine: "engine-value", Late: "late-value", Middleware: "yes"}, probes.get("/root"), "positive control")
	assert.Equal(t, probeSeen{Engine: "engine-value", Late: "late-value", Middleware: "yes"}, probes.get("/nested"))
}

// Test_Engine_Profile_NestedWorkflowUsesTheRootBaseStack checks, for each kind of root, that the nested workflows derive
// their network access from the base stack that the root took at its start: a header that the root adds to the network
// access of the engine object itself, while it runs, does not reach them. The header added through the engine accessor of
// the root does reach them, see Test_Engine_Profile_NestedWorkflowOfNamedRootSeesHeaderAddedThroughTheEngineAccessor.
func Test_Engine_Profile_NestedWorkflowUsesTheRootBaseStack(t *testing.T) {
	tests := []struct {
		name    string
		profile string
		opts    []EngineInvokeOption
		// failed is set for a selection that fails: the root runs no workflow, and a post-invoke hook invokes the nested one.
		failed bool
	}{
		{name: "default profile"},
		{name: "named profile", profile: "machine"},
		{name: "WithConfig root", opts: []EngineInvokeOption{WithConfig(configuration.NewInMemory())}},
		{name: "failed selection", profile: "../escape", failed: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := newProfileEnv(t)
			env.writeProfile("machine", "machine-value")
			env.selectProfile(tc.profile)
			server, probes := newProbeServer(t)
			addNetworkProbes(env.engine)
			env.register("probe-nested", func(ictx InvocationContext, _ []Data) ([]Data, error) {
				return nil, probeFetch(ictx, server.URL, "/nested")
			})
			addLateHeader := func() {
				env.engine.GetNetworkAccess().AddHeaderField(probeLateHeader, "late-value")
			}

			var nestedErr error
			root := "probe-root"
			if tc.failed {
				root = "leaf"
				env.failureHook = func(e Engine) {
					addLateHeader()
					_, nestedErr = e.Invoke(NewWorkflowIdentifier("probe-nested"))
				}
			} else {
				env.register("probe-root", func(ictx InvocationContext, _ []Data) ([]Data, error) {
					addLateHeader()
					return ictx.GetEngine().Invoke(NewWorkflowIdentifier("probe-nested"))
				})
			}

			_, err := env.engine.Invoke(NewWorkflowIdentifier(root), tc.opts...)

			if tc.failed {
				assertCatalogCode(t, err, codeInvalidName)
				require.NoError(t, nestedErr)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, probeSeenWithoutLocal(), probes.get("/nested"))
		})
	}
}

func Test_PreInvokeHook_NotFiredWhenProfileSelectionFails(t *testing.T) {
	env := newProfileEnv(t)
	require.NoError(t, os.WriteFile(filepath.Join(env.dir, "broken.json"), []byte("{not json"), 0o600))
	env.selectProfile("broken")
	var preCalls int
	env.preInvokeHook = func(context.Context, Engine, InvokeSetup) { preCalls++ }

	output, err := env.engine.Invoke(NewWorkflowIdentifier("leaf"))

	assertFailedInvocation(t, env, output, err)
	assertCatalogCode(t, err, codeUnreadable)
	assert.Zero(t, preCalls, "the pre-invoke hooks must not run when the profile selection fails")
}

func Test_PreInvokeHook_SeesTheConfigurationOfTheSelectedProfile(t *testing.T) {
	env := newProfileEnv(t)
	env.writeProfile("machine", "machine-value")
	env.selectProfile("machine")
	var seen []string
	env.preInvokeHook = func(_ context.Context, e Engine, setup InvokeSetup) {
		seen = append(seen,
			setup.GetConfiguration().GetString(profileTestKey),
			setup.GetConfiguration().GetString(profileTestOnlyKey),
			e.GetConfiguration().GetString(profileTestKey),
			e.GetNetworkAccess().GetConfiguration().GetString(profileTestKey),
		)
	}

	_, err := env.engine.Invoke(NewWorkflowIdentifier("leaf"))

	require.NoError(t, err)
	assert.Equal(t, []string{"machine-value", "", "machine-value", "machine-value"}, seen)
}

func Test_PreInvokeHook_SetupNetworkAccessIsBoundToTheInvocation(t *testing.T) {
	t.Run("named profile", func(t *testing.T) {
		env := newProfileEnv(t)
		env.writeProfile("machine", "machine-value")
		env.selectProfile("machine")
		var got string
		env.preInvokeHook = func(_ context.Context, _ Engine, setup InvokeSetup) {
			got = setup.GetNetworkAccess().GetConfiguration().GetString(profileTestKey)
		}

		_, err := env.engine.Invoke(NewWorkflowIdentifier("leaf"))

		require.NoError(t, err)
		assert.Equal(t, "machine-value", got)
	})
	t.Run("WithConfig root token", func(t *testing.T) {
		env := newProfileEnv(t)
		env.base.Set(configuration.AUTHENTICATION_TOKEN, "default-token")
		var header string
		env.preInvokeHook = func(_ context.Context, _ Engine, setup InvokeSetup) {
			req, err := http.NewRequest(http.MethodGet, "http://localhost/", nil)
			require.NoError(t, err)
			require.NoError(t, setup.GetNetworkAccess().GetAuthenticator().AddAuthenticationHeader(req))
			header = req.Header.Get("Authorization")
		}
		given := configuration.NewWithOpts()
		require.NoError(t, auth.RegisterActiveCredential(given))
		given.Set(configuration.AUTHENTICATION_TOKEN, "profile-token")

		_, err := env.engine.Invoke(NewWorkflowIdentifier("leaf"), WithConfig(given))

		require.NoError(t, err)
		assert.Equal(t, "token profile-token", header)
	})
}

func Test_PreInvokeHook_SetupMutationsReachTheRootAndItsNestedWorkflows(t *testing.T) {
	tests := []struct {
		name    string
		profile string
		opts    []EngineInvokeOption
	}{
		{name: "default profile"},
		{name: "named profile", profile: "machine"},
		{name: "WithConfig root", opts: []EngineInvokeOption{WithConfig(configuration.NewInMemory())}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := newProfileEnv(t)
			env.writeProfile("machine", "machine-value")
			env.selectProfile(tc.profile)
			server, probes := newProbeServer(t)
			addNetworkProbes(env.engine)
			env.preInvokeHook = func(_ context.Context, _ Engine, setup InvokeSetup) {
				setup.GetNetworkAccess().AddHeaderField(probeSetupHeader, "setup-value")
				setup.GetNetworkAccess().AddMiddleware(probeSetupMiddleware)
			}
			env.register("probe-root", func(ictx InvocationContext, _ []Data) ([]Data, error) {
				assert.NoError(t, probeFetch(ictx, server.URL, "/root"))
				return ictx.GetEngine().Invoke(NewWorkflowIdentifier("probe-nested"))
			})
			env.register("probe-nested", func(ictx InvocationContext, _ []Data) ([]Data, error) {
				return nil, probeFetch(ictx, server.URL, "/nested")
			})

			_, err := env.engine.Invoke(NewWorkflowIdentifier("probe-root"), tc.opts...)

			require.NoError(t, err)
			want := probeSeenWithSetup("setup-value")
			want.SetupMiddleware = "yes"
			assert.Equal(t, want, probes.get("/root"))
			assert.Equal(t, want, probes.get("/nested"))
		})
	}
}

// Test_Engine_Profile_HooksAndTheWorkflowShareTheInvocationConfiguration checks that the pre-invoke hooks, the workflow and
// the post-invoke hooks of a root invocation see its configuration, for the default profile, a named profile and WithConfig.
// The engine that the workflow reaches through its context is not part of it.
func Test_Engine_Profile_HooksAndTheWorkflowShareTheInvocationConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name, profile, value string
		withConfig           bool
	}{
		{name: "default profile", value: "default-value"},
		{name: "named profile", profile: "machine", value: "machine-value"},
		{name: "WithConfig root", withConfig: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newProfileEnv(t)
			env.writeProfile("machine", "machine-value")
			env.selectProfile(tc.profile)
			given := configuration.NewInMemory()
			var opts []EngineInvokeOption
			if tc.withConfig {
				opts = append(opts, WithConfig(given))
			}

			var hookCfg, setupCfg, setupNetworkCfg configuration.Configuration
			env.preInvokeHook = func(_ context.Context, e Engine, setup InvokeSetup) {
				hookCfg, setupCfg, setupNetworkCfg = e.GetConfiguration(), setup.GetConfiguration(), setup.GetNetworkAccess().GetConfiguration()
			}
			var workflowCfgs []configuration.Configuration
			env.register("config-probe", func(ictx InvocationContext, _ []Data) ([]Data, error) {
				workflowCfgs = append(workflowCfgs, ictx.GetConfiguration(), ictx.GetNetworkAccess().GetConfiguration())
				return nil, nil
			})

			_, err := env.engine.Invoke(NewWorkflowIdentifier("config-probe"), opts...)

			require.NoError(t, err)
			if tc.withConfig {
				assert.Same(t, given, setupCfg, "the invocation configuration is the one given with WithConfig")
			}
			assert.Same(t, setupCfg, hookCfg, "the pre-invoke hook engine")
			assert.Same(t, setupCfg, setupNetworkCfg, "the network access of the setup")
			for _, cfg := range workflowCfgs {
				assert.Same(t, setupCfg, cfg, "the workflow")
			}
			env.hookMu.Lock()
			defer env.hookMu.Unlock()
			assert.Same(t, setupCfg, env.hookState.config, "the post-invoke hook engine")
			assert.Equal(t, tc.value, setupCfg.GetString(profileTestKey), "the invocation configuration holds the selected profile")
		})
	}
}

// Test_PreInvokeHook_EngineNetworkAccessIsTheInvocationsOwn checks that a middleware that a pre-invoke hook adds through its
// engine runs for the requests of its own invocation only: each root runs the middleware of its own hook once, and the engine network access
// keeps none of it. The hook engine also keeps the AddErrorHandler guard of setup.GetNetworkAccess().
func Test_PreInvokeHook_EngineNetworkAccessIsTheInvocationsOwn(t *testing.T) {
	for _, tc := range []struct {
		name, profile string
		withConfig    bool
	}{
		{name: "default profile"},
		{name: "named profile", profile: "machine"},
		{name: "WithConfig root", withConfig: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newProfileEnv(t)
			env.writeProfile("machine", "machine-value")
			env.selectProfile(tc.profile)
			server, probes := newProbeServer(t)
			addNetworkProbes(env.engine)
			var runs atomic.Int32
			env.preInvokeHook = func(_ context.Context, e Engine, _ InvokeSetup) {
				assert.PanicsWithValue(t, "AddErrorHandler is not supported in an invoke hook: it replaces the error handler of the invocation", func() {
					e.GetNetworkAccess().AddErrorHandler(func(err error, _ context.Context) error { return err })
				}, "the hook engine must keep the guard of setup.GetNetworkAccess()")
				e.GetNetworkAccess().AddMiddleware(func(next http.RoundTripper) http.RoundTripper {
					return probeRoundTripFunc(func(r *http.Request) (*http.Response, error) {
						runs.Add(1)
						return next.RoundTrip(r)
					})
				})
			}
			env.register("probe-root", func(ictx InvocationContext, _ []Data) ([]Data, error) {
				return nil, probeFetch(ictx, server.URL, "/root")
			})
			var opts []EngineInvokeOption
			if tc.withConfig {
				opts = append(opts, WithConfig(configuration.NewInMemory()))
			}

			for i := 1; i <= 3; i++ {
				before := runs.Load()
				_, err := env.engine.Invoke(NewWorkflowIdentifier("probe-root"), opts...)
				require.NoError(t, err)
				assert.Equal(t, int32(1), runs.Load()-before, "root %d runs the middleware of its own hook only", i)
			}

			before := runs.Load()
			res, err := env.engine.GetNetworkAccess().GetUnauthorizedHttpClient().Get(server.URL + "/engine")
			require.NoError(t, err)
			_ = res.Body.Close()
			assert.Equal(t, int32(0), runs.Load()-before, "the engine network access keeps no middleware of the hooks")
			assert.Equal(t, probeSeenWithoutLocal(), probes.get("/engine"), "positive control: the request went through the engine network access")
		})
	}
}
