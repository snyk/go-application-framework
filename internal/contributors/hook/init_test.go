package hook

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang/mock/gomock"
	"github.com/google/uuid"
	"github.com/rs/zerolog"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/internal/contributors"
	"github.com/snyk/go-application-framework/pkg/analytics"
	"github.com/snyk/go-application-framework/pkg/auth"
	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/configuration/profile"
	"github.com/snyk/go-application-framework/pkg/mocks"
	"github.com/snyk/go-application-framework/pkg/networking"
	"github.com/snyk/go-application-framework/pkg/workflow"
)

const (
	testOrg         = "3f2a1c4e-8b7d-4e9f-a1b2-c3d4e5f60718"
	testProjectID   = "9c8b7a65-4321-4fed-8cba-0987654321ab"
	monitorPath     = "/v1/monitor/npm/left-pad"
	testsPath       = "/hidden/orgs/" + testOrg + "/tests"
	resultKeySuffix = "contributors.collection_result"

	outcomeNoInputDirectory = "no_input_directory"
	outcomeNoRelevantReq    = "no_relevant_request"
)

// contributorPost is one contributor upload that reached a fake API.
type contributorPost struct {
	path          string
	authorization string
	entityID      string
}

// fakeAPI serves the feature flag evaluation, the monitor endpoint and the contributor upload, and counts what reaches it.
type fakeAPI struct {
	server       *httptest.Server
	flagOn       *atomic.Bool
	requests     atomic.Int32
	flagCalls    atomic.Int32
	monitorCalls atomic.Int32

	// projectID and beforeMonitor are set before the first request.
	projectID     string
	beforeMonitor func()

	mu    sync.Mutex
	posts []contributorPost
}

func newFakeAPI(t *testing.T, flagOn *atomic.Bool) *fakeAPI {
	t.Helper()
	api := &fakeAPI{flagOn: flagOn, projectID: testProjectID}
	api.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		api.requests.Add(1)
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/feature_flags/evaluation"):
			api.flagCalls.Add(1)
			w.Header().Set("Content-Type", "application/vnd.api+json")
			fmt.Fprintf(w, `{"data":{"type":"feature_flags_evaluation","attributes":{"evaluations":[{"key":%q,"value":%t}]}}}`,
				featureFlagEnableEntityContributorsPublish, api.flagOn.Load())
		case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/v1/monitor/"):
			api.monitorCalls.Add(1)
			if api.beforeMonitor != nil {
				api.beforeMonitor()
			}
			fmt.Fprintf(w, `{"uri":"/project/%s/"}`, api.projectID)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/contributing_devs"):
			var body struct {
				Data struct {
					Attributes struct {
						EntityID string `json:"contributors_entity_id"`
					} `json:"attributes"`
				} `json:"data"`
			}
			assert.NoError(t, json.NewDecoder(r.Body).Decode(&body))
			api.mu.Lock()
			api.posts = append(api.posts, contributorPost{
				path: r.URL.Path, authorization: r.Header.Get("Authorization"), entityID: body.Data.Attributes.EntityID,
			})
			api.mu.Unlock()
			w.WriteHeader(http.StatusCreated)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(api.server.Close)
	return api
}

// contributorPosts returns the contributor uploads that reached the API so far.
func (api *fakeAPI) contributorPosts() []contributorPost {
	api.mu.Lock()
	defer api.mu.Unlock()
	return append([]contributorPost(nil), api.posts...)
}

// hookEnv holds the default API, the profiles and the engines of one test.
type hookEnv struct {
	t          *testing.T
	dir        string
	flagOn     *atomic.Bool
	defaultAPI *fakeAPI
}

func newHookEnv(t *testing.T, flagOn bool) *hookEnv {
	t.Helper()
	on := &atomic.Bool{}
	on.Store(flagOn)
	return &hookEnv{t: t, dir: t.TempDir(), flagOn: on, defaultAPI: newFakeAPI(t, on)}
}

// addProfile writes a profile whose API URL is a new fake API, and returns that API.
func (env *hookEnv) addProfile(name string) *fakeAPI {
	env.t.Helper()
	return env.addProfileWith(name, env.flagOn.Load(), nil)
}

// addProfileWith writes a profile with its own fake API, flag value and extra keys, which override the defaults.
func (env *hookEnv) addProfileWith(name string, flagOn bool, extra map[string]any) *fakeAPI {
	env.t.Helper()
	on := &atomic.Bool{}
	on.Store(flagOn)
	api := newFakeAPI(env.t, on)
	keys := map[string]any{configuration.API_URL: api.server.URL, configuration.ORGANIZATION: testOrg}
	for key, value := range extra {
		keys[key] = value
	}
	content, err := json.Marshal(keys)
	require.NoError(env.t, err)
	require.NoError(env.t, os.WriteFile(filepath.Join(env.dir, name+".json"), content, 0o600))
	return api
}

// newEngine returns an initialized engine whose roots run on the named profile, or on the default one when name is empty.
func (env *hookEnv) newEngine(name string) workflow.Engine {
	env.t.Helper()
	base := configuration.NewWithOpts()
	require.NoError(env.t, auth.RegisterActiveCredential(base))
	base.Set(configuration.API_URL, env.defaultAPI.server.URL)
	base.Set(configuration.ORGANIZATION, testOrg)
	base.Set(profile.DirKey, env.dir)
	if name != "" {
		base.Set(profile.ConfigKey, name)
	}

	engine := workflow.NewWorkFlowEngine(base)
	register := func(id string, cb workflow.Callback) {
		_, err := engine.Register(workflow.NewWorkflowIdentifier(id),
			workflow.ConfigurationOptionsFromFlagset(pflag.NewFlagSet(id, pflag.ContinueOnError)), cb)
		require.NoError(env.t, err)
	}
	// profile-monitor reports to the API of the configuration it runs on, default-monitor always to the default API.
	register("profile-monitor", func(ictx workflow.InvocationContext, _ []workflow.Data) ([]workflow.Data, error) {
		return nil, putMonitor(ictx, ictx.GetConfiguration().GetString(configuration.API_URL))
	})
	register("default-monitor", func(ictx workflow.InvocationContext, _ []workflow.Data) ([]workflow.Data, error) {
		return nil, putMonitor(ictx, env.defaultAPI.server.URL)
	})
	register("outer", func(ictx workflow.InvocationContext, _ []workflow.Data) ([]workflow.Data, error) {
		return ictx.GetEngine().Invoke(workflow.NewWorkflowIdentifier("profile-monitor"))
	})
	// postBody posts a body to path and reports how often anything copied the request body through GetBody.
	postBody := func(path string) workflow.Callback {
		return func(ictx workflow.InvocationContext, _ []workflow.Data) ([]workflow.Data, error) {
			body := []byte(`{"publish_report":true}`)
			req, err := http.NewRequestWithContext(ictx.Context(), http.MethodPost, env.defaultAPI.server.URL+path, bytes.NewReader(body))
			if err != nil {
				return nil, err
			}
			var copies atomic.Int32
			req.GetBody = func() (io.ReadCloser, error) {
				copies.Add(1)
				return io.NopCloser(bytes.NewReader(body)), nil
			}
			res, err := ictx.GetNetworkAccess().GetHttpClient().Do(req)
			if err != nil {
				return nil, err
			}
			if err := res.Body.Close(); err != nil {
				return nil, err
			}
			observed := workflow.NewData(workflow.NewTypeIdentifier(ictx.GetWorkflowIdentifier(), "copies"), "text/plain", strconv.Itoa(int(copies.Load())))
			return []workflow.Data{observed}, nil
		}
	}
	register("post-tests", postBody(testsPath))
	register("post-other", postBody("/hidden/orgs/"+testOrg+"/other"))

	engine.AddExtensionInitializer(Init)
	require.NoError(env.t, engine.Init())
	return engine
}

// putMonitor sends a monitor request to apiURL through the network stack of the invocation.
func putMonitor(ictx workflow.InvocationContext, apiURL string) error {
	req, err := http.NewRequestWithContext(ictx.Context(), http.MethodPut, apiURL+monitorPath, http.NoBody)
	if err != nil {
		return err
	}
	res, err := ictx.GetNetworkAccess().GetHttpClient().Do(req)
	if err != nil {
		return err
	}
	return res.Body.Close()
}

// collectionOutcome returns the outcome the engine recorded under the contributors result key, if it recorded one.
func collectionOutcome(t *testing.T, engine workflow.Engine) (string, bool) {
	t.Helper()
	obj, err := analytics.GetV2InstrumentationObject(engine.GetAnalytics().GetInstrumentation())
	require.NoError(t, err)
	extension := obj.Data.Attributes.Interaction.Extension
	if extension == nil {
		return "", false
	}
	for key, value := range *extension {
		if outcome, isString := value.(string); isString && strings.HasSuffix(key, resultKeySuffix) {
			return outcome, true
		}
	}
	return "", false
}

func TestInit_ReportsContributorAnalyticsOnlyWhenTheFlagIsOn(t *testing.T) {
	tests := map[string]bool{"flag off": false, "flag on": true}
	for name, flagOn := range tests {
		t.Run(name, func(t *testing.T) {
			env := newHookEnv(t, flagOn)
			engine := env.newEngine("")

			_, err := engine.Invoke(workflow.NewWorkflowIdentifier("profile-monitor"))
			require.NoError(t, err)

			outcome, recorded := collectionOutcome(t, engine)
			if !flagOn {
				assert.False(t, recorded, "a flag that is off must record no contributor analytics")
				return
			}
			require.True(t, recorded, "a flag that is on must record the existing contributor analytics")
			assert.Equal(t, outcomeNoInputDirectory, outcome, "the entity captured on the request is recorded")
		})
	}
}

func TestInit_ReadsNoFlagAndMakesNoRequest(t *testing.T) {
	env := newHookEnv(t, true)

	env.newEngine("")

	assert.Zero(t, env.defaultAPI.requests.Load(), "initializing the engine must not reach the API")
	assert.Zero(t, env.defaultAPI.flagCalls.Load(), "initializing the engine must not read the flag")
}

// bodyCopies invokes a workflow that posts a body and returns how many times the request body was copied.
func bodyCopies(t *testing.T, engine workflow.Engine, name string) int {
	t.Helper()
	output, err := engine.Invoke(workflow.NewWorkflowIdentifier(name))
	require.NoError(t, err)
	require.Len(t, output, 1)
	payload, isString := output[0].GetPayload().(string)
	require.True(t, isString)
	copies, err := strconv.Atoi(payload)
	require.NoError(t, err)
	return copies
}

// TestCapture_RequestBodyIsNotReadWhileTheFlagIsOff compares a matched request with an unmatched one. GAF's own logging
// and retry middleware copy request bodies too, so the unmatched request is the baseline.
func TestCapture_RequestBodyIsNotReadWhileTheFlagIsOff(t *testing.T) {
	tests := map[string]bool{"flag off": false, "flag on": true}
	for name, flagOn := range tests {
		t.Run(name, func(t *testing.T) {
			env := newHookEnv(t, flagOn)
			engine := env.newEngine("")

			baseline := bodyCopies(t, engine, "post-other")
			matched := bodyCopies(t, engine, "post-tests")

			if flagOn {
				assert.Greater(t, matched, baseline, "a matched request with the flag on is scanned from a copy of its body")
			} else {
				assert.Equal(t, baseline, matched, "a matched request with the flag off must not copy its body for capture")
			}
		})
	}
}

func TestCapture_UsesTheHostOfTheInvocationsProfile(t *testing.T) {
	tests := map[string]struct {
		root    string
		outcome string
	}{
		"root on the profile host":            {root: "profile-monitor", outcome: outcomeNoInputDirectory},
		"root on the default host":            {root: "default-monitor", outcome: outcomeNoRelevantReq},
		"nested workflow on the profile host": {root: "outer", outcome: outcomeNoInputDirectory},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			env := newHookEnv(t, true)
			env.addProfile("machine")
			engine := env.newEngine("machine")

			_, err := engine.Invoke(workflow.NewWorkflowIdentifier(tc.root))
			require.NoError(t, err)

			outcome, recorded := collectionOutcome(t, engine)
			require.True(t, recorded)
			assert.Equal(t, tc.outcome, outcome)
		})
	}
}

func TestCapture_TwoProfilesInOneProcessCaptureOnTheirOwnHosts(t *testing.T) {
	env := newHookEnv(t, true)
	alpha := env.addProfile("alpha")
	beta := env.addProfile("beta")

	for name, api := range map[string]*fakeAPI{"alpha": alpha, "beta": beta} {
		engine := env.newEngine(name)

		_, err := engine.Invoke(workflow.NewWorkflowIdentifier("profile-monitor"))
		require.NoError(t, err)

		outcome, recorded := collectionOutcome(t, engine)
		require.True(t, recorded)
		assert.Equal(t, outcomeNoInputDirectory, outcome, "profile %s must capture its own host", name)
		assert.Equal(t, int32(1), api.monitorCalls.Load(), "profile %s must reach its own API", name)
		assert.Equal(t, int32(1), api.flagCalls.Load(), "profile %s must read the flag once from its own API", name)
	}
	assert.Zero(t, env.defaultAPI.monitorCalls.Load(), "no profile root may reach the default API")
}

// fakeSetup is the invocation a pre-invoke hook prepares, with the configuration and network access a test picks.
type fakeSetup struct {
	config  configuration.Configuration
	network networking.NetworkAccess
	values  map[any]any
}

func (s *fakeSetup) GetWorkflowIdentifier() workflow.Identifier    { return nil }
func (s *fakeSetup) GetConfiguration() configuration.Configuration { return s.config }
func (s *fakeSetup) GetNetworkAccess() networking.NetworkAccess    { return s.network }
func (s *fakeSetup) SetContextValue(key, value any)                { s.values[key] = value }

// TestAttachCapture_AddsTheMiddlewareOnlyWhenTheFlagIsOn: with the flag off no middleware reaches the network stack,
// so no request is looked at or has its body touched for capture. The mock fails on any unexpected AddMiddleware call.
func TestAttachCapture_AddsTheMiddlewareOnlyWhenTheFlagIsOn(t *testing.T) {
	tests := map[string]bool{"flag off": false, "flag on": true}
	for name, flagOn := range tests {
		t.Run(name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			network := mocks.NewMockNetworkAccess(ctrl)
			config := configuration.NewInMemory()
			config.Set(configEnableEntityContributorsPublish, flagOn)
			logger := zerolog.Nop()
			setups := []*fakeSetup{
				{config: config, network: network, values: map[any]any{}},
				{config: config, network: network, values: map[any]any{}},
			}
			if flagOn {
				network.EXPECT().AddMiddleware(gomock.Any()).Times(len(setups))
			}

			for _, setup := range setups {
				attachCapture(setup, &logger)
			}

			sink0, hasSink0 := setups[0].values[sinkKey{}].(*contributors.Sink)
			sink1, hasSink1 := setups[1].values[sinkKey{}].(*contributors.Sink)
			assert.Equal(t, flagOn, hasSink0, "a sink is handed to the post-invoke hooks only when capture is attached")
			assert.Equal(t, flagOn, hasSink1)
			if flagOn {
				assert.NotSame(t, sink0, sink1, "each invocation gets a sink of its own")
			}
		})
	}
}

func TestCapture_ConcurrentInvocationsReadTheFlagOnce(t *testing.T) {
	env := newHookEnv(t, true)
	engine := env.newEngine("")

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := engine.Invoke(workflow.NewWorkflowIdentifier("profile-monitor"))
			assert.NoError(t, err)
		}()
	}
	wg.Wait()

	assert.Equal(t, int32(1), env.defaultAPI.flagCalls.Load(), "the flag must be read once per engine")
	outcome, recorded := collectionOutcome(t, engine)
	require.True(t, recorded)
	assert.Equal(t, outcomeNoInputDirectory, outcome)
}

// The three kinds of root invocation.
const (
	rootDefault    = "default profile"
	rootNamed      = "named profile"
	rootWithConfig = "WithConfig"

	outcomeEmitted = "emitted"
)

func flagValue(on bool) *atomic.Bool {
	value := &atomic.Bool{}
	value.Store(on)
	return value
}

// TestHooksAgreeWithTheInvocationOnTheFlag checks that the pre-invoke hook, which attaches capture, and the post-invoke
// hook, which reports, decide from the invocation's configuration whatever the engine's configuration says. For a
// default-profile root the two configurations are the same flag, so only the agreeing rows are meaningful there.
func TestHooksAgreeWithTheInvocationOnTheFlag(t *testing.T) {
	tests := map[string]struct {
		kind         string
		invocationOn bool
		engineOn     bool
		wantOutcome  string // empty: no contributor analytics at all
	}{
		"default profile, flag on":                       {kind: rootDefault, invocationOn: true, engineOn: true, wantOutcome: outcomeNoInputDirectory},
		"default profile, flag off":                      {kind: rootDefault, invocationOn: false, engineOn: false},
		"named profile, flag on for the invocation only": {kind: rootNamed, invocationOn: true, engineOn: false, wantOutcome: outcomeNoInputDirectory},
		"named profile, flag on for the engine only":     {kind: rootNamed, invocationOn: false, engineOn: true},
		"WithConfig, flag on for the invocation only":    {kind: rootWithConfig, invocationOn: true, engineOn: false, wantOutcome: outcomeNoInputDirectory},
		"WithConfig, flag on for the engine only":        {kind: rootWithConfig, invocationOn: false, engineOn: true},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			env := newHookEnv(t, tc.engineOn)
			var engine workflow.Engine
			var options []workflow.EngineInvokeOption
			var invocationAPI *fakeAPI
			switch tc.kind {
			case rootDefault:
				engine = env.newEngine("")
			case rootNamed:
				invocationAPI = env.addProfileWith("machine", tc.invocationOn, nil)
				engine = env.newEngine("machine")
			case rootWithConfig:
				engine = env.newEngine("")
				invocationAPI = newFakeAPI(t, flagValue(tc.invocationOn))
				cfg := engine.GetConfiguration().Clone()
				cfg.Set(configuration.API_URL, invocationAPI.server.URL)
				options = append(options, workflow.WithConfig(cfg))
			}

			_, err := engine.Invoke(workflow.NewWorkflowIdentifier("profile-monitor"), options...)
			require.NoError(t, err)

			outcome, recorded := collectionOutcome(t, engine)
			if tc.wantOutcome == "" {
				assert.False(t, recorded, "a flag that is off for the invocation must record no contributor analytics")
				return
			}
			require.True(t, recorded, "a flag that is on for the invocation must report the capture")
			assert.Equal(t, tc.wantOutcome, outcome)
			if invocationAPI != nil {
				assert.Equal(t, int32(1), invocationAPI.monitorCalls.Load(), "the request must reach the invocation's API")
			}
		})
	}
}

// newContributorRepo returns a git repository with one commit by one author, dated yesterday so that it falls inside the
// contributor window.
func newContributorRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	yesterday := time.Now().AddDate(0, 0, -1).Format(time.RFC3339)
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "commit.gpgsign=false"}, args...)...)
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Alice", "GIT_AUTHOR_EMAIL=alice@example.com", "GIT_AUTHOR_DATE="+yesterday,
			"GIT_COMMITTER_NAME=Alice", "GIT_COMMITTER_EMAIL=alice@example.com", "GIT_COMMITTER_DATE="+yesterday)
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, string(out))
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "README"), []byte("hello\n"), 0o600))
	git("init", "-q")
	git("add", "README")
	git("commit", "-q", "-m", "init")
	return dir
}

// TestReportUploadsWithTheInvocationsOrganizationHostAndToken checks that the upload of a report started with the flag on
// for the invocation goes to the invocation's organization, API and token, not to the engine's.
func TestReportUploadsWithTheInvocationsOrganizationHostAndToken(t *testing.T) {
	const (
		invocationOrg   = "b0a1c2d3-e4f5-4a6b-8c7d-9e0f1a2b3c4d"
		invocationToken = "invocation-token-0001"
		engineToken     = "engine-token-0002"
	)
	for _, kind := range []string{rootNamed, rootWithConfig} {
		t.Run(kind, func(t *testing.T) {
			env := newHookEnv(t, false)
			repo := newContributorRepo(t)
			var engine workflow.Engine
			var options []workflow.EngineInvokeOption
			var invocationAPI *fakeAPI
			switch kind {
			case rootNamed:
				invocationAPI = env.addProfileWith("machine", true, map[string]any{
					configuration.ORGANIZATION:         invocationOrg,
					configuration.AUTHENTICATION_TOKEN: invocationToken,
					configuration.INPUT_DIRECTORY:      []string{repo},
				})
				engine = env.newEngine("machine")
			case rootWithConfig:
				engine = env.newEngine("")
				invocationAPI = newFakeAPI(t, flagValue(true))
				cfg := engine.GetConfiguration().Clone()
				cfg.Set(configuration.API_URL, invocationAPI.server.URL)
				cfg.Set(configuration.ORGANIZATION, invocationOrg)
				cfg.Set(configuration.AUTHENTICATION_TOKEN, invocationToken)
				cfg.Set(configuration.INPUT_DIRECTORY, []string{repo})
				options = append(options, workflow.WithConfig(cfg))
			}
			engine.GetConfiguration().Set(configuration.AUTHENTICATION_TOKEN, engineToken)

			_, err := engine.Invoke(workflow.NewWorkflowIdentifier("profile-monitor"), options...)
			require.NoError(t, err)

			outcome, recorded := collectionOutcome(t, engine)
			require.True(t, recorded)
			require.Equal(t, outcomeEmitted, outcome, "the report must be uploaded")

			posts := invocationAPI.contributorPosts()
			require.Len(t, posts, 1)
			assert.Equal(t, "/hidden/orgs/"+invocationOrg+"/contributing_devs", posts[0].path)
			assert.Contains(t, posts[0].authorization, invocationToken)
			assert.NotContains(t, posts[0].authorization, engineToken)
			assert.Empty(t, env.defaultAPI.contributorPosts(), "the engine's API must receive no upload")
		})
	}
}

// rootOnOwnAPI returns the option of a root that runs on a clone of the engine's configuration pointing at a new fake
// API, and that API. The API answers monitor requests with a project of its own.
func rootOnOwnAPI(t *testing.T, engine workflow.Engine, repo string) (workflow.EngineInvokeOption, *fakeAPI) {
	t.Helper()
	api := newFakeAPI(t, flagValue(true))
	api.projectID = uuid.NewString()
	cfg := engine.GetConfiguration().Clone()
	cfg.Set(configuration.API_URL, api.server.URL)
	cfg.Set(configuration.INPUT_DIRECTORY, []string{repo})
	return workflow.WithConfig(cfg), api
}

func assertUploadedOnlyItsOwnEntity(t *testing.T, api *fakeAPI) {
	t.Helper()
	posts := api.contributorPosts()
	if assert.Len(t, posts, 1, "each root must upload exactly one capture to its own API") {
		assert.Equal(t, api.projectID, posts[0].entityID, "the upload must carry the entity its own root captured")
	}
}

func TestReport_ConsecutiveRootsOnOneEngineUploadTheirOwnCapture(t *testing.T) {
	engine := newHookEnv(t, true).newEngine("")
	repo := newContributorRepo(t)

	for range 2 {
		option, api := rootOnOwnAPI(t, engine, repo)
		_, err := engine.Invoke(workflow.NewWorkflowIdentifier("profile-monitor"), option)
		require.NoError(t, err)
		assertUploadedOnlyItsOwnEntity(t, api)
	}
}

func TestReport_ConcurrentRootsOnOneEngineUploadTheirOwnCapture(t *testing.T) {
	engine := newHookEnv(t, true).newEngine("")
	repo := newContributorRepo(t)

	const roots = 6
	var arrived sync.WaitGroup
	arrived.Add(roots)
	release := make(chan struct{})
	go func() {
		arrived.Wait()
		close(release)
	}()
	apis := make([]*fakeAPI, roots)
	options := make([]workflow.EngineInvokeOption, roots)
	for i := range roots {
		options[i], apis[i] = rootOnOwnAPI(t, engine, repo)
		apis[i].beforeMonitor = sync.OnceFunc(func() {
			arrived.Done()
			select {
			case <-release:
			case <-time.After(10 * time.Second): // a bug must not hang the suite
			}
		})
	}
	var wg sync.WaitGroup
	for i := range roots {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := engine.Invoke(workflow.NewWorkflowIdentifier("profile-monitor"), options[i])
			assert.NoError(t, err)
		}()
	}
	wg.Wait()

	select {
	case <-release:
	default:
		t.Error("the roots did not overlap")
	}
	for _, api := range apis {
		assertUploadedOnlyItsOwnEntity(t, api)
	}
}

func TestReport_RootWithoutPreInvokeHooksReportsNothing(t *testing.T) {
	env := newHookEnv(t, true)
	engine := env.newEngine("")
	engine.GetConfiguration().Set(configuration.INPUT_DIRECTORY, []string{newContributorRepo(t)})

	_, err := engine.Invoke(workflow.NewWorkflowIdentifier("profile-monitor"), workflow.WithoutPreInvokeHooks())
	require.NoError(t, err)

	_, recorded := collectionOutcome(t, engine)
	assert.False(t, recorded, "no capture was attached, so nothing is reported")
	assert.Empty(t, env.defaultAPI.contributorPosts())
}
