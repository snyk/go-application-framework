package workflow

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/snyk/go-application-framework/pkg/configuration"
	"github.com/snyk/go-application-framework/pkg/networking"
)

// rootKind is a kind of root invocation that the network stack tests run: the default profile, a named profile, or a root
// given its own configuration with WithConfig.
type rootKind struct {
	name       string
	profile    string
	withConfig bool
}

var rootKinds = []rootKind{
	{name: "default profile"},
	{name: "named profile", profile: "machine"},
	{name: "WithConfig root", withConfig: true},
}

// newReplicaEnv returns an initialized engine on the profile of the kind, with its own workflow registry.
func newReplicaEnv(t *testing.T, kind rootKind) *profileEnv {
	t.Helper()
	env := newProfileEnv(t)
	env.writeProfile("machine", "machine-value")
	env.selectProfile(kind.profile)
	return env
}

// invoke runs the root workflow with the kind of root: a WithConfig root brings its own configuration.
func (k rootKind) invoke(env *profileEnv, root string) ([]Data, error) {
	var opts []EngineInvokeOption
	if k.withConfig {
		opts = append(opts, WithConfig(configuration.NewInMemory()))
	}
	return env.engine.Invoke(NewWorkflowIdentifier(root), opts...)
}

// headerLog holds the request headers that a recording server received, per request path.
type headerLog struct {
	mu   sync.Mutex
	seen map[string]http.Header
}

func newHeaderRecorder(t *testing.T) (*httptest.Server, *headerLog) {
	t.Helper()
	log := &headerLog{seen: map[string]http.Header{}}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.mu.Lock()
		log.seen[r.URL.Path] = r.Header.Clone()
		log.mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(server.Close)
	return server, log
}

func (h *headerLog) get(path string) http.Header {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.seen[path]
}

// must returns the headers of the request for path, and fails the test if the server did not receive one.
func (h *headerLog) must(t *testing.T, path string) http.Header {
	t.Helper()
	got := h.get(path)
	require.NotNil(t, got, "no request for %s", path)
	return got
}

// all returns the headers of every request that the server received, per request path. The map is a copy; the header values
// are shared, which is safe because the recorder never changes them after it stores them.
func (h *headerLog) all() map[string]http.Header {
	h.mu.Lock()
	defer h.mu.Unlock()
	copied := make(map[string]http.Header, len(h.seen))
	for path, header := range h.seen {
		copied[path] = header
	}
	return copied
}

// sandboxEngineHeader is added to the engine network access between two roots.
const sandboxEngineHeader = "X-Sandbox-Engine"

// getWith sends a GET request for url through the unauthorized client of the given network access.
func getWith(access networking.NetworkAccess, url string) error {
	res, err := access.GetUnauthorizedHttpClient().Get(url)
	if res != nil {
		_ = res.Body.Close()
	}
	return err
}

// lockedBuffer is a bytes.Buffer that the engine loggers may write to from several goroutines.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// Test_Replica_SnykLS_HeadersAddedDuringRootReachNestedScans replicates snyk-ls, which runs as one long-lived root. The root
// takes the engine when it starts. Later, on the initialize request, it adds x-snyk-ide and User-Agent to the network access
// of the engine. Each scan is a nested invocation through the engine that it took. The scans must carry both headers.
func Test_Replica_SnykLS_HeadersAddedDuringRootReachNestedScans(t *testing.T) {
	for _, kind := range rootKinds {
		t.Run(kind.name, func(t *testing.T) {
			env := newReplicaEnv(t, kind)
			server, headers := newHeaderRecorder(t)
			var scans atomic.Int32
			env.register("scan", func(ictx InvocationContext, _ []Data) ([]Data, error) {
				return nil, probeFetch(ictx, server.URL, fmt.Sprintf("/scan-%d", scans.Add(1)))
			})
			env.register("lsroot", func(ictx InvocationContext, _ []Data) ([]Data, error) {
				engine := ictx.GetEngine()
				engine.GetNetworkAccess().AddHeaderField("x-snyk-ide", "snyk-ls-test")
				engine.GetNetworkAccess().AddHeaderField("User-Agent", "snyk-ls-ua")
				for range 2 {
					if _, err := engine.InvokeWithConfig(NewWorkflowIdentifier("scan"), ictx.GetConfiguration()); err != nil {
						return nil, err
					}
				}
				return nil, nil
			})

			_, err := kind.invoke(env, "lsroot")

			require.NoError(t, err)
			for _, path := range []string{"/scan-1", "/scan-2"} {
				h := headers.get(path)
				require.NotNil(t, h, path)
				assert.Equal(t, []string{"snyk-ls-test"}, h.Values("X-Snyk-Ide"), path)
				assert.Equal(t, []string{"snyk-ls-ua"}, h.Values("User-Agent"), path)
			}
		})
	}
}

// Test_Replica_StudioMCP_UserAgentIsReplacedOnEachToolCall replicates studio-mcp, which runs as one long-lived root with a
// tool call per request. Each call replaces the User-Agent on its own network access and on the network access of the
// engine, swaps the logger of the engine, and runs a whoami-like nested invocation through the engine. The nested request
// must carry exactly the User-Agent of its own call: no older value, and no duplicate.
func Test_Replica_StudioMCP_UserAgentIsReplacedOnEachToolCall(t *testing.T) {
	const calls = 3
	for _, kind := range rootKinds {
		t.Run(kind.name, func(t *testing.T) {
			env := newReplicaEnv(t, kind)
			server, headers := newHeaderRecorder(t)
			var whoamis atomic.Int32
			env.register("whoami", func(ictx InvocationContext, _ []Data) ([]Data, error) {
				return nil, probeFetch(ictx, server.URL, fmt.Sprintf("/whoami-%d", whoamis.Add(1)))
			})
			env.register("mcproot", func(ictx InvocationContext, _ []Data) ([]Data, error) {
				for call := 1; call <= calls; call++ {
					ua := fmt.Sprintf("studio-mcp/%d", call)
					ictx.GetNetworkAccess().RemoveHeaderField("User-Agent")
					ictx.GetNetworkAccess().AddHeaderField("User-Agent", ua)
					engineAccess := ictx.GetEngine().GetNetworkAccess()
					engineAccess.RemoveHeaderField("User-Agent")
					engineAccess.AddHeaderField("User-Agent", ua)

					oldLogger := ictx.GetEngine().GetLogger()
					newLogger := oldLogger.Output(io.Discard)
					ictx.GetEngine().SetLogger(&newLogger)

					if _, err := ictx.GetEngine().Invoke(NewWorkflowIdentifier("whoami")); err != nil {
						return nil, err
					}
				}
				return nil, nil
			})

			_, err := kind.invoke(env, "mcproot")

			require.NoError(t, err)
			for call := 1; call <= calls; call++ {
				h := headers.get(fmt.Sprintf("/whoami-%d", call))
				require.NotNil(t, h, "call %d", call)
				assert.Equal(t, []string{fmt.Sprintf("studio-mcp/%d", call)}, h.Values("User-Agent"), "call %d", call)
			}
		})
	}
}

// Test_Replica_LoggerSetDuringRootReachesNestedNetworkLogs replicates the logger part of snyk-ls and studio-mcp. The root
// gives the engine a new logger, and a nested workflow makes a request. The request is logged to the new logger, not to the
// logger that the engine had when the root started.
func Test_Replica_LoggerSetDuringRootReachesNestedNetworkLogs(t *testing.T) {
	for _, kind := range rootKinds {
		t.Run(kind.name, func(t *testing.T) {
			env := newReplicaEnv(t, kind)
			server, _ := newHeaderRecorder(t)
			var startBuf, laterBuf lockedBuffer
			startLogger := zerolog.New(&startBuf).Level(zerolog.TraceLevel)
			laterLogger := zerolog.New(&laterBuf).Level(zerolog.TraceLevel)
			env.engine.SetLogger(&startLogger)
			env.register("nested", func(ictx InvocationContext, _ []Data) ([]Data, error) {
				return nil, probeFetch(ictx, server.URL, "/rest/self")
			})
			env.register("logroot", func(ictx InvocationContext, _ []Data) ([]Data, error) {
				ictx.GetEngine().SetLogger(&laterLogger)
				return ictx.GetEngine().InvokeWithConfig(NewWorkflowIdentifier("nested"), ictx.GetConfiguration())
			})

			_, err := kind.invoke(env, "logroot")

			require.NoError(t, err)
			assert.Contains(t, laterBuf.String(), "GET "+server.URL+"/rest/self")
			assert.NotContains(t, startBuf.String(), "/rest/self")
		})
	}
}

// Test_Sandbox_HeadersAddedThroughEngineAccessorStayInTheirRoot checks the boundary of a root's network stack. A header that
// a root adds through the engine accessor reaches the requests of that root, but not the engine network access, and not a
// root that runs later.
func Test_Sandbox_HeadersAddedThroughEngineAccessorStayInTheirRoot(t *testing.T) {
	for _, kind := range rootKinds {
		t.Run(kind.name, func(t *testing.T) {
			env := newReplicaEnv(t, kind)
			server, headers := newHeaderRecorder(t)
			var probes atomic.Int32
			env.register("probe", func(ictx InvocationContext, _ []Data) ([]Data, error) {
				return nil, probeFetch(ictx, server.URL, fmt.Sprintf("/probe-%d", probes.Add(1)))
			})
			env.register("first", func(ictx InvocationContext, _ []Data) ([]Data, error) {
				ictx.GetEngine().GetNetworkAccess().AddHeaderField(probeLateHeader, "first-root")
				// positive control: the header reaches the request that the root makes through the accessor
				if err := getWith(ictx.GetEngine().GetNetworkAccess(), server.URL+"/first-root"); err != nil {
					return nil, err
				}
				return ictx.GetEngine().InvokeWithConfig(NewWorkflowIdentifier("probe"), ictx.GetConfiguration())
			})
			env.register("second", func(ictx InvocationContext, _ []Data) ([]Data, error) {
				if err := getWith(ictx.GetEngine().GetNetworkAccess(), server.URL+"/second-root"); err != nil {
					return nil, err
				}
				return ictx.GetEngine().InvokeWithConfig(NewWorkflowIdentifier("probe"), ictx.GetConfiguration())
			})

			_, err := kind.invoke(env, "first")
			require.NoError(t, err)
			// a change to the engine network access between the roots reaches the later root, not the earlier one
			env.engine.GetNetworkAccess().AddHeaderField(sandboxEngineHeader, "engine-late")
			_, err = kind.invoke(env, "second")
			require.NoError(t, err)

			assert.Equal(t, []string{"first-root"}, headers.must(t, "/first-root").Values(probeLateHeader), "positive control")
			assert.Equal(t, []string{"first-root"}, headers.must(t, "/probe-1").Values(probeLateHeader), "nested request of the root that set it")
			assert.Empty(t, headers.must(t, "/probe-1").Values(sandboxEngineHeader), "nested request of the root that ran before the change")
			assert.Empty(t, headers.must(t, "/second-root").Values(probeLateHeader), "later root")
			assert.Empty(t, headers.must(t, "/probe-2").Values(probeLateHeader), "nested request of the later root")
			assert.Equal(t, []string{"engine-late"}, headers.must(t, "/second-root").Values(sandboxEngineHeader), "later root sees the engine change")
			assert.Equal(t, []string{"engine-late"}, headers.must(t, "/probe-2").Values(sandboxEngineHeader), "nested request of the later root sees the engine change")

			require.NoError(t, getWith(env.engine.GetNetworkAccess(), server.URL+"/engine"))
			assert.Equal(t, []string{"engine-late"}, headers.must(t, "/engine").Values(sandboxEngineHeader), "engine network access, outside any root")
			assert.Empty(t, headers.must(t, "/engine").Values(probeLateHeader), "a root's header stays out of the engine network access")
		})
	}
}

// Test_Sandbox_OverlappingRootsKeepTheirHeadersAndLoggers runs two roots that overlap. Each root sets its own header and
// its own logger through the engine accessor, and waits until the other root has done the same. Each nested request carries
// the header of its own root, and its network logs go to the logger of its own root. The test runs under the race detector.
func Test_Sandbox_OverlappingRootsKeepTheirHeadersAndLoggers(t *testing.T) {
	for _, kind := range rootKinds {
		t.Run(kind.name, func(t *testing.T) {
			env := newReplicaEnv(t, kind)
			server, headers := newHeaderRecorder(t)
			names := []string{"a", "b"}
			bufs := map[string]*lockedBuffer{"a": {}, "b": {}}
			var arrived atomic.Int32
			bothSet := make(chan struct{})
			for _, name := range names {
				env.register("nested-"+name, func(ictx InvocationContext, _ []Data) ([]Data, error) {
					return nil, probeFetch(ictx, server.URL, "/nested-"+name)
				})
				env.register("root-"+name, func(ictx InvocationContext, _ []Data) ([]Data, error) {
					logger := zerolog.New(bufs[name]).Level(zerolog.TraceLevel)
					ictx.GetEngine().GetNetworkAccess().AddHeaderField(probeLateHeader, name)
					ictx.GetEngine().SetLogger(&logger)
					if arrived.Add(1) == int32(len(names)) {
						close(bothSet)
					}
					select {
					case <-bothSet:
					case <-time.After(5 * time.Second):
						return nil, errors.New("other root never started")
					}
					return ictx.GetEngine().InvokeWithConfig(NewWorkflowIdentifier("nested-"+name), ictx.GetConfiguration())
				})
			}

			var wg sync.WaitGroup
			errs := make([]error, len(names))
			for i, name := range names {
				wg.Add(1)
				go func() {
					defer wg.Done()
					_, errs[i] = kind.invoke(env, "root-"+name)
				}()
			}
			wg.Wait()

			require.NoError(t, errors.Join(errs...))
			for _, name := range names {
				assert.Equal(t, []string{name}, headers.must(t, "/nested-"+name).Values(probeLateHeader), name)
				other := "b"
				if name == "b" {
					other = "a"
				}
				assert.Contains(t, bufs[name].String(), "/nested-"+name, name)
				assert.NotContains(t, bufs[name].String(), "/nested-"+other, name)
			}
		})
	}
}

// Test_Sandbox_ParallelNestedWorkflowsSeeTheHeadersOfTheirPhase runs nested workflows in parallel goroutines. The root sets a
// header through the engine accessor before each fan-out, and changes it only after the fan-out has finished. Every parallel
// nested request carries the value of its own phase. The test runs under the race detector.
func Test_Sandbox_ParallelNestedWorkflowsSeeTheHeadersOfTheirPhase(t *testing.T) {
	const phases, workersPerPhase = 2, 4
	for _, kind := range rootKinds {
		t.Run(kind.name, func(t *testing.T) {
			env := newReplicaEnv(t, kind)
			server, headers := newHeaderRecorder(t)
			var workers atomic.Int32
			env.register("worker", func(ictx InvocationContext, _ []Data) ([]Data, error) {
				return nil, probeFetch(ictx, server.URL, fmt.Sprintf("/worker-%d", workers.Add(1)))
			})
			env.register("fanout", func(ictx InvocationContext, _ []Data) ([]Data, error) {
				for phase := 1; phase <= phases; phase++ {
					accessor := ictx.GetEngine().GetNetworkAccess()
					accessor.RemoveHeaderField(probeLateHeader)
					accessor.AddHeaderField(probeLateHeader, fmt.Sprintf("phase-%d", phase))

					var wg sync.WaitGroup
					errs := make([]error, workersPerPhase)
					for i := range workersPerPhase {
						wg.Add(1)
						go func() {
							defer wg.Done()
							_, errs[i] = ictx.GetEngine().Invoke(NewWorkflowIdentifier("worker"))
						}()
					}
					wg.Wait()
					if err := errors.Join(errs...); err != nil {
						return nil, err
					}
				}
				return nil, nil
			})

			_, err := kind.invoke(env, "fanout")

			require.NoError(t, err)
			for n := 1; n <= phases*workersPerPhase; n++ {
				phase := (n-1)/workersPerPhase + 1
				assert.Equal(t, []string{fmt.Sprintf("phase-%d", phase)}, headers.must(t, fmt.Sprintf("/worker-%d", n)).Values(probeLateHeader), "worker %d", n)
			}
		})
	}
}

// Test_Sandbox_ConfigurationWrittenThroughEngineReachesNestedInvocationsNotTheRootNetworkStack checks where a value that a
// root writes into the configuration of its engine goes. The engine configuration is the engine's, or the profile's, and the
// network stack of the invocation is bound to the configuration of the invocation, which is a clone of it. So the root does
// not find the value through the network access of its engine, while a nested invocation that starts after the write does,
// because it takes a clone of the engine configuration. The auth workflow publishes its credential this way.
func Test_Sandbox_ConfigurationWrittenThroughEngineReachesNestedInvocationsNotTheRootNetworkStack(t *testing.T) {
	for _, kind := range rootKinds {
		t.Run(kind.name, func(t *testing.T) {
			env := newReplicaEnv(t, kind)
			var before, after, nestedSeen string
			env.register("nested", func(ictx InvocationContext, _ []Data) ([]Data, error) {
				nestedSeen = ictx.GetConfiguration().GetString(probeConfigKey)
				return nil, nil
			})
			env.register("root", func(ictx InvocationContext, _ []Data) ([]Data, error) {
				before = ictx.GetEngine().GetNetworkAccess().GetConfiguration().GetString(probeConfigKey)
				ictx.GetEngine().GetConfiguration().Set(probeConfigKey, "written-by-root")
				after = ictx.GetEngine().GetNetworkAccess().GetConfiguration().GetString(probeConfigKey)
				_, err := ictx.GetEngine().Invoke(NewWorkflowIdentifier("nested"))
				return nil, err
			})

			_, err := kind.invoke(env, "root")

			require.NoError(t, err)
			assert.Equal(t, before, after, "the network stack of the root")
			assert.NotEqual(t, "written-by-root", after)
			assert.Equal(t, "written-by-root", nestedSeen)
		})
	}
}

// sandboxConfigPanic is the panic of SetConfiguration through the engine of an invocation.
const sandboxConfigPanic = "configuration cannot be replaced during an invocation"

// Test_Sandbox_SetConfigurationThroughEngineOfInvocationPanics checks that a root which calls SetConfiguration on the engine of
// its invocation panics, and that the engine, the root and a nested workflow keep the configuration they had. Each view is read
// before the call and again after it, and a nested workflow is run before and after the call, so every comparison is between
// the same view of the same kind of invocation.
func Test_Sandbox_SetConfigurationThroughEngineOfInvocationPanics(t *testing.T) {
	for _, kind := range rootKinds {
		t.Run(kind.name, func(t *testing.T) {
			env := newReplicaEnv(t, kind)
			env.engine.GetConfiguration().Set(probeConfigKey, "engine-base")
			replacement := configuration.NewInMemory()
			replacement.Set(probeConfigKey, "replacement")
			engineConfig := env.engine.GetConfiguration()
			var nestedSeen string
			var panicValue any
			var rootBefore, rootAfter, engineBefore, engineAfter, nestedBefore, nestedAfter string
			env.register("nested", func(ictx InvocationContext, _ []Data) ([]Data, error) {
				nestedSeen = ictx.GetConfiguration().GetString(probeConfigKey)
				return nil, nil
			})
			env.register("root", func(ictx InvocationContext, _ []Data) ([]Data, error) {
				rootBefore = ictx.GetConfiguration().GetString(probeConfigKey)
				engineBefore = ictx.GetEngine().GetConfiguration().GetString(probeConfigKey)
				engineConfigBefore := ictx.GetEngine().GetConfiguration()
				if _, err := ictx.GetEngine().Invoke(NewWorkflowIdentifier("nested")); err != nil {
					return nil, err
				}
				nestedBefore = nestedSeen

				func() {
					defer func() { panicValue = recover() }()
					ictx.GetEngine().SetConfiguration(replacement)
				}()

				rootAfter = ictx.GetConfiguration().GetString(probeConfigKey)
				engineAfter = ictx.GetEngine().GetConfiguration().GetString(probeConfigKey)
				assert.Same(t, engineConfigBefore, ictx.GetEngine().GetConfiguration(), "engine configuration of the invocation")
				if _, err := ictx.GetEngine().Invoke(NewWorkflowIdentifier("nested")); err != nil {
					return nil, err
				}
				nestedAfter = nestedSeen
				return nil, nil
			})

			_, err := kind.invoke(env, "root")

			require.NoError(t, err)
			assert.Equal(t, sandboxConfigPanic, panicValue)
			assert.Equal(t, rootBefore, rootAfter, "root configuration")
			assert.Equal(t, engineBefore, engineAfter, "engine configuration seen by the root")
			assert.Equal(t, nestedBefore, nestedAfter, "nested configuration")
			for _, seen := range []string{rootAfter, engineAfter, nestedAfter} {
				assert.NotEqual(t, "replacement", seen)
			}
			assert.Same(t, engineConfig, env.engine.GetConfiguration(), "engine configuration")
			assert.Equal(t, "engine-base", env.engine.GetConfiguration().GetString(probeConfigKey))
		})
	}
}

// assertInvokePanicsWithConfigPanic asserts that the invocation of the root fails with the panic of SetConfiguration.
func assertInvokePanicsWithConfigPanic(t *testing.T, kind rootKind, env *profileEnv, root string) {
	t.Helper()
	assert.PanicsWithValue(t, sandboxConfigPanic, func() {
		_, err := kind.invoke(env, root)
		assert.NoError(t, err) // not reached: the panic propagates first
	})
}

// Test_Sandbox_SetConfigurationThroughEngineOfInvocationPanicsOutOfRoot checks that a panic of SetConfiguration that no workflow
// recovers fails the Invoke that called the root, whether the root calls it itself or a nested workflow does, and that the
// engine keeps its configuration.
func Test_Sandbox_SetConfigurationThroughEngineOfInvocationPanicsOutOfRoot(t *testing.T) {
	for _, kind := range rootKinds {
		t.Run(kind.name, func(t *testing.T) {
			env := newReplicaEnv(t, kind)
			engineConfig := env.engine.GetConfiguration()
			env.register("direct", func(ictx InvocationContext, _ []Data) ([]Data, error) {
				ictx.GetEngine().SetConfiguration(configuration.NewInMemory())
				return nil, nil
			})
			env.register("set-nested", func(ictx InvocationContext, _ []Data) ([]Data, error) {
				ictx.GetEngine().SetConfiguration(configuration.NewInMemory())
				return nil, nil
			})
			env.register("via-nested", func(ictx InvocationContext, _ []Data) ([]Data, error) {
				return ictx.GetEngine().Invoke(NewWorkflowIdentifier("set-nested"))
			})

			assertInvokePanicsWithConfigPanic(t, kind, env, "direct")
			assertInvokePanicsWithConfigPanic(t, kind, env, "via-nested")
			assert.Same(t, engineConfig, env.engine.GetConfiguration(), "engine configuration")
		})
	}
}

// Test_Sandbox_HeaderReplacedWhileParallelNestedWorkflowsRun runs a root that replaces a header through the engine accessor
// while nested workflows run in parallel goroutines and make requests. Each change waits until a nested request has
// completed, so the requests and the changes overlap. A nested request carries at most one value, and it is one that the
// root set. It can carry none: the API has no atomic replace, so a request may snapshot between a removal and the add that
// follows it. A request started after the final change carries the final value. The test runs under the race detector.
func Test_Sandbox_HeaderReplacedWhileParallelNestedWorkflowsRun(t *testing.T) {
	const changes, workers = 25, 4
	values := make([]string, changes)
	for i := range values {
		values[i] = fmt.Sprintf("root-value-%d", i)
	}
	for _, kind := range rootKinds {
		t.Run(kind.name, func(t *testing.T) {
			env := newReplicaEnv(t, kind)
			server, headers := newHeaderRecorder(t)
			var requests, completed, shared atomic.Int32
			env.register("worker", func(ictx InvocationContext, _ []Data) ([]Data, error) {
				err := probeFetch(ictx, server.URL, fmt.Sprintf("/racing-%d", requests.Add(1)))
				completed.Add(1)
				return nil, err
			})
			env.register("final", func(ictx InvocationContext, _ []Data) ([]Data, error) {
				return nil, probeFetch(ictx, server.URL, "/final")
			})
			env.register("root", func(ictx InvocationContext, _ []Data) ([]Data, error) {
				access := ictx.GetEngine().GetNetworkAccess()
				stop := make(chan struct{})
				// the shared network access is read by a goroutine of its own, so its header snapshot races with the changes
				wait := startLoops(workers, stop, func() error {
					_, err := ictx.GetEngine().Invoke(NewWorkflowIdentifier("worker"))
					return err
				})
				waitShared := startLoops(1, stop, func() error {
					return getWith(access, fmt.Sprintf("%s/shared-%d", server.URL, shared.Add(1)))
				})
				changeErr := replaceHeaderWhileRequestsComplete(access, values, &completed)
				close(stop)
				errSharedRequests := waitShared()
				if err := errors.Join(wait(), errSharedRequests); err != nil {
					return nil, err
				}
				if changeErr != nil {
					return nil, changeErr
				}
				_, err := ictx.GetEngine().Invoke(NewWorkflowIdentifier("final"))
				return nil, err
			})

			_, err := kind.invoke(env, "root")

			require.NoError(t, err)
			racing := assertRacingHeaders(t, headers, values)
			assert.GreaterOrEqual(t, racing, changes, "requests that ran alongside the changes")
			assert.Equal(t, []string{values[changes-1]}, headers.must(t, "/final").Values(probeLateHeader), "request after the final change")
		})
	}
}

// startLoops runs n goroutines that call step until stop is closed. The returned function waits for them and returns their
// first error. If they do not stop within a timeout, it fails without waiting for them.
func startLoops(n int, stop <-chan struct{}, step func() error) func() error {
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if err := step(); err != nil && errs[i] == nil {
					errs[i] = err
				}
			}
		}()
	}
	return func() error {
		done := make(chan struct{})
		go func() {
			wg.Wait()
			close(done)
		}()
		select {
		case <-done:
			return errors.Join(errs...)
		case <-time.After(10 * time.Second):
			return errors.New("nested workers did not stop")
		}
	}
}

// replaceHeaderWhileRequestsComplete sets each value in turn on the header. After each change it waits for the completed count
// to grow, so the changes are interleaved with the requests; a request that started before a change may be the one counted.
// It fails if no request completes in time.
func replaceHeaderWhileRequestsComplete(access networking.NetworkAccess, values []string, completed *atomic.Int32) error {
	for _, value := range values {
		before := completed.Load()
		access.RemoveHeaderField(probeLateHeader)
		access.AddHeaderField(probeLateHeader, value)
		if !awaitAtLeast(completed, before+1, 10*time.Second) {
			return errors.New("no nested request completed after a change")
		}
	}
	return nil
}

// assertRacingHeaders checks the requests that ran during the changes, and returns how many there were. Each carries at most
// one value, and a value is one that the root set. At least one carries a value, so that the nested requests do see the
// changes. The count of requests without a value is logged.
func assertRacingHeaders(t *testing.T, headers *headerLog, values []string) int {
	t.Helper()
	racing, none, withValue := 0, 0, 0
	for path, header := range headers.all() {
		if !strings.HasPrefix(path, "/racing-") && !strings.HasPrefix(path, "/shared-") {
			continue
		}
		racing++
		got := header.Values(probeLateHeader)
		assert.LessOrEqual(t, len(got), 1, "duplicate values on %s: %v", path, got)
		switch len(got) {
		case 0:
			// RemoveHeaderField and AddHeaderField are separate calls, so a request can snapshot between them
			none++
		case 1:
			withValue++
			assert.Contains(t, values, got[0], path)
		}
	}
	assert.Positive(t, withValue, "nested requests that carried a value of the root")
	t.Logf("%d of %d nested requests carried no value, between a removal and the following add", none, racing)
	return racing
}

// awaitAtLeast waits until counter reaches n, and reports false if that takes longer than timeout.
func awaitAtLeast(counter *atomic.Int32, n int32, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for counter.Load() < n {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(50 * time.Microsecond)
	}
	return true
}
