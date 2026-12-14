package auth

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// controlledCache returns a cache whose clock the test moves by hand.
func controlledCache() (*failureCache, *testClock) {
	clock := &testClock{now: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	cache := newFailureCache(machineSourceFailureTTL)
	cache.now = clock.Now
	return cache, clock
}

// testClock is a clock the test moves by hand.
type testClock struct{ now time.Time }

func (c *testClock) Now() time.Time { return c.now }

// countingFetch returns a fetch that counts its calls and answers with err, or with a fixed assertion when err is nil.
type countingFetch struct {
	mu    sync.Mutex
	calls int
	err   error
}

func (f *countingFetch) fetch(context.Context) (MachineAssertion, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.err != nil {
		return MachineAssertion{}, f.err
	}
	return MachineAssertion{ClientID: "machine-client-1", Assertion: "fake-assertion"}, nil
}

func (f *countingFetch) set(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

func (f *countingFetch) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// An unavailable answer is reused for its TTL without asking again, and the cached error is the original one.
func Test_FailureCache_UnavailableIsCachedWithinTTL(t *testing.T) {
	cache, _ := controlledCache()
	source := &countingFetch{err: ErrMachineSourceUnavailable}

	var first error
	for i := 0; i < 5; i++ {
		_, err := cache.call(context.Background(), "aud", source.fetch)
		require.ErrorIs(t, err, ErrMachineSourceUnavailable)
		if first == nil {
			first = err
		}
		assert.Equal(t, first, err, "the cached error is the original error")
	}
	assert.Equal(t, 1, source.count(), "the source is asked once within the TTL")
}

func Test_FailureCache_UnavailableIsAskedAgainAtTheTTL(t *testing.T) {
	cache, clock := controlledCache()
	source := &countingFetch{err: ErrMachineSourceUnavailable}

	_, err := cache.call(context.Background(), "aud", source.fetch)
	require.ErrorIs(t, err, ErrMachineSourceUnavailable)

	clock.now = clock.now.Add(machineSourceFailureTTL - time.Nanosecond)
	_, err = cache.call(context.Background(), "aud", source.fetch)
	require.ErrorIs(t, err, ErrMachineSourceUnavailable)
	assert.Equal(t, 1, source.count(), "still within the TTL")

	clock.now = clock.now.Add(time.Nanosecond)
	_, err = cache.call(context.Background(), "aud", source.fetch)
	require.ErrorIs(t, err, ErrMachineSourceUnavailable)
	assert.Equal(t, 2, source.count(), "at the TTL the source is asked again")
}

// A success is never cached: after the TTL a recovered source is used, and each call asks it.
func Test_FailureCache_RecoveryIsNotBlockedAfterTTL(t *testing.T) {
	cache, clock := controlledCache()
	source := &countingFetch{err: ErrMachineSourceUnavailable}
	_, err := cache.call(context.Background(), "aud", source.fetch)
	require.ErrorIs(t, err, ErrMachineSourceUnavailable)

	source.set(nil)
	clock.now = clock.now.Add(machineSourceFailureTTL)
	assertion, err := cache.call(context.Background(), "aud", source.fetch)
	require.NoError(t, err)
	assert.Equal(t, "machine-client-1", assertion.ClientID)

	_, err = cache.call(context.Background(), "aud", source.fetch)
	require.NoError(t, err)
	assert.Equal(t, 3, source.count(), "the success is not cached, so each call asks the source")
}

// A failure caused by the caller's own context ending is not a fact about the source, so it is not cached.
func Test_FailureCache_CallerContextEnd_IsNotCached(t *testing.T) {
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	expired, expire := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer expire()

	for name, ctx := range map[string]context.Context{"canceled": canceled, "deadline exceeded": expired} {
		t.Run(name, func(t *testing.T) {
			cache, _ := controlledCache()
			source := &countingFetch{err: ErrMachineSourceUnavailable}

			_, err := cache.call(ctx, "aud", source.fetch)
			require.ErrorIs(t, err, ErrMachineSourceUnavailable)

			source.set(nil)
			// WithoutCancel keeps ctx values but not its cancellation or deadline, so this call is live.
			_, err = cache.call(context.WithoutCancel(ctx), "aud", source.fetch)
			require.NoError(t, err)
			assert.Equal(t, 2, source.count(), "the next call with a live context asks the source again")
		})
	}
}

// Denied, unsupported and not-enrolled answers are fast and mean something else, so they are not cached, and a
// newer answer of that kind clears a cached unavailable answer for its audience.
func Test_FailureCache_OtherFailuresAreNotCached(t *testing.T) {
	for _, sentinel := range []error{ErrMachineSourceDenied, ErrMachineSourceUnsupported, ErrMachineSourceNotEnrolled} {
		t.Run(sentinel.Error(), func(t *testing.T) {
			cache, _ := controlledCache()
			source := &countingFetch{err: sentinel}

			for i := 0; i < 3; i++ {
				_, err := cache.call(context.Background(), "aud", source.fetch)
				require.ErrorIs(t, err, sentinel)
			}
			assert.Equal(t, 3, source.count(), "each call asks the source")
		})
	}

	cache, clock := controlledCache()
	unavailable := &countingFetch{err: ErrMachineSourceUnavailable}
	_, err := cache.call(context.Background(), "aud", unavailable.fetch)
	require.ErrorIs(t, err, ErrMachineSourceUnavailable)
	clock.now = clock.now.Add(machineSourceFailureTTL)
	denied := &countingFetch{err: ErrMachineSourceDenied}
	_, err = cache.call(context.Background(), "aud", denied.fetch)
	require.ErrorIs(t, err, ErrMachineSourceDenied)
	assert.NotContains(t, cache.failures, "aud", "a newer denial clears the cached failure")
}

// A cached failure for one audience is never returned for another.
func Test_FailureCache_FailureIsKeyedByAudience(t *testing.T) {
	cache, _ := controlledCache()
	failing := &countingFetch{err: ErrMachineSourceUnavailable}
	_, err := cache.call(context.Background(), "https://a.example.test/oauth2/token", failing.fetch)
	require.ErrorIs(t, err, ErrMachineSourceUnavailable)

	other := &countingFetch{}
	assertion, err := cache.call(context.Background(), "https://b.example.test/oauth2/token", other.fetch)

	require.NoError(t, err, "audience B must ask the source, not reuse audience A's failure")
	assert.Equal(t, "machine-client-1", assertion.ClientID)
	assert.Equal(t, 1, other.count())
}

// A call that started before a newer answer completed must not overwrite it: its failure is returned to its
// caller, but the success is what the cache holds afterwards. The gate makes the interleaving deterministic.
func Test_FailureCache_StaleFailureDoesNotOverwriteNewerSuccess(t *testing.T) {
	cache, _ := controlledCache()
	gate := make(chan struct{})
	entered := make(chan struct{})
	staleDone := make(chan error, 1)

	go func() {
		_, err := cache.call(context.Background(), "aud", func(context.Context) (MachineAssertion, error) {
			close(entered)
			<-gate
			return MachineAssertion{}, ErrMachineSourceUnavailable
		})
		staleDone <- err
	}()
	<-entered

	_, err := cache.call(context.Background(), "aud", (&countingFetch{}).fetch)
	require.NoError(t, err, "the newer call succeeds while the stale one is still in flight")

	close(gate)
	require.ErrorIs(t, <-staleDone, ErrMachineSourceUnavailable, "the stale caller still gets its own answer")

	fresh := &countingFetch{}
	_, err = cache.call(context.Background(), "aud", fresh.fetch)
	require.NoError(t, err, "the stale failure was not cached over the newer success")
	assert.Equal(t, 1, fresh.count(), "the source is asked, so the cache holds no failure")
}

// Many callers race against a source that blocks and then recovers. Under -race, the synchronized fake and the
// cache must agree: no caller panics or reads torn state, and after the race no failure is cached.
func Test_FailureCache_ConcurrentCallersAgainstABlockingThenRecoveringSource(t *testing.T) {
	cache, _ := controlledCache()
	source := newBlockingThenRecoveringSource()
	const callers = 32

	var wg sync.WaitGroup
	errs := make(chan error, callers)
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := cache.call(context.Background(), "aud", source.fetch)
			errs <- err
		}()
	}
	source.waitForBlockedCallers(t, callers)

	source.recover()
	_, err := cache.call(context.Background(), "aud", source.fetch)
	require.NoError(t, err, "a call after recovery succeeds")
	source.releaseBlockedCallers()
	wg.Wait()
	close(errs)

	for err := range errs {
		if err != nil {
			require.ErrorIs(t, err, ErrMachineSourceUnavailable, "a blocked caller gets the answer it started with")
		}
	}
	_, err = cache.call(context.Background(), "aud", source.fetch)
	require.NoError(t, err, "no stale failure was cached over the recovery")
}

// blockingThenRecoveringSource blocks each call until the test releases it, then fails it, until recover is
// called. Calls after recover succeed at once.
type blockingThenRecoveringSource struct {
	mu        sync.Mutex
	gate      chan struct{}
	recovered bool
	enteredCh chan struct{}
}

func newBlockingThenRecoveringSource() *blockingThenRecoveringSource {
	return &blockingThenRecoveringSource{gate: make(chan struct{}), enteredCh: make(chan struct{}, 1024)}
}

func (s *blockingThenRecoveringSource) ClientAssertion(_ context.Context, _ string) (MachineAssertion, error) {
	s.mu.Lock()
	if s.recovered {
		s.mu.Unlock()
		return MachineAssertion{ClientID: "machine-client-1", Assertion: "fake-assertion"}, nil
	}
	gate := s.gate
	s.enteredCh <- struct{}{}
	s.mu.Unlock()

	<-gate
	return MachineAssertion{}, ErrMachineSourceUnavailable
}

// fetch is ClientAssertion for the cache, which keys the call by audience itself.
func (s *blockingThenRecoveringSource) fetch(ctx context.Context) (MachineAssertion, error) {
	return s.ClientAssertion(ctx, "aud")
}

func (s *blockingThenRecoveringSource) waitForBlockedCallers(t *testing.T, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		select {
		case <-s.enteredCh:
		case <-time.After(10 * time.Second):
			require.FailNow(t, "callers did not reach the source")
		}
	}
}

func (s *blockingThenRecoveringSource) recover() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recovered = true
}

func (s *blockingThenRecoveringSource) releaseBlockedCallers() {
	s.mu.Lock()
	gate := s.gate
	s.mu.Unlock()
	close(gate)
}

// The cache is not shared between two instances: each source has its own state.
func Test_FailureCache_InstancesDoNotShareState(t *testing.T) {
	first, _ := controlledCache()
	second, _ := controlledCache()
	failing := &countingFetch{err: ErrMachineSourceUnavailable}
	_, err := first.call(context.Background(), "aud", failing.fetch)
	require.ErrorIs(t, err, ErrMachineSourceUnavailable)

	ok := &countingFetch{}
	_, err = second.call(context.Background(), "aud", ok.fetch)
	require.NoError(t, err)
	assert.Equal(t, 1, ok.count())
}

// A call that started before a failure was cached, and that then succeeds, proves the source answers: it must
// clear the cached failure even though another answer completed while it was in flight.
func Test_FailureCache_OverlappingSuccessClearsFailureCachedMeanwhile(t *testing.T) {
	cache, _ := controlledCache()
	gate := make(chan struct{})
	entered := make(chan struct{})
	slowDone := make(chan error, 1)

	go func() {
		_, err := cache.call(context.Background(), "aud", func(context.Context) (MachineAssertion, error) {
			close(entered)
			<-gate
			return MachineAssertion{ClientID: "machine-client-1"}, nil
		})
		slowDone <- err
	}()
	<-entered

	_, err := cache.call(context.Background(), "aud", (&countingFetch{err: ErrMachineSourceUnavailable}).fetch)
	require.ErrorIs(t, err, ErrMachineSourceUnavailable)

	close(gate)
	require.NoError(t, <-slowDone)

	fresh := &countingFetch{}
	_, err = cache.call(context.Background(), "aud", fresh.fetch)
	require.NoError(t, err)
	assert.Equal(t, 1, fresh.count(), "the success cleared the failure, so the source is asked again")
}

// Expired entries are dropped whenever a failure is added, so audiences that are never asked again do not stay.
func Test_FailureCache_ExpiredFailuresArePruned(t *testing.T) {
	cache, clock := controlledCache()
	failing := &countingFetch{err: ErrMachineSourceUnavailable}
	_, err := cache.call(context.Background(), "old", failing.fetch)
	require.ErrorIs(t, err, ErrMachineSourceUnavailable)

	clock.now = clock.now.Add(machineSourceFailureTTL + time.Second)
	_, err = cache.call(context.Background(), "new", failing.fetch)
	require.ErrorIs(t, err, ErrMachineSourceUnavailable)

	cache.mu.Lock()
	defer cache.mu.Unlock()
	assert.Len(t, cache.failures, 1)
	assert.Contains(t, cache.failures, "new")
}

// The number of cached failures is bounded; the oldest entry is dropped first.
func Test_FailureCache_SizeIsBounded(t *testing.T) {
	cache, clock := controlledCache()
	failing := &countingFetch{err: ErrMachineSourceUnavailable}
	total := machineSourceFailureMaxEntries + 5
	for i := 0; i < total; i++ {
		_, err := cache.call(context.Background(), fmt.Sprintf("aud-%d", i), failing.fetch)
		require.ErrorIs(t, err, ErrMachineSourceUnavailable)
		clock.now = clock.now.Add(time.Millisecond)
	}

	cache.mu.Lock()
	defer cache.mu.Unlock()
	assert.Len(t, cache.failures, machineSourceFailureMaxEntries)
	assert.NotContains(t, cache.failures, "aud-0", "the oldest entry is dropped")
	assert.Contains(t, cache.failures, fmt.Sprintf("aud-%d", total-1), "the newest entry is kept")
}
