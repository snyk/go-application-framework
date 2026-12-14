package auth

import (
	"context"
	"errors"
	"sync"
	"time"
)

// machineSourceFailureTTL is how long an ErrMachineSourceUnavailable answer is reused for one audience.
const machineSourceFailureTTL = 5 * time.Second

// failureCache reuses ErrMachineSourceUnavailable answers, per audience, for ttl. A source that is not reachable
// answers every request in the same way, and each unanswered request would otherwise wait for its own deadline.
//
// Only ErrMachineSourceUnavailable is cached, and only when the caller's own context is still live: a failure
// caused by the caller ending the request says nothing about the source. A success or any other answer clears the
// cached failure for its audience.
//
// Answers are ordered by a generation counter. A call that started before another answer completed may return
// its result, but it does not change the cache, so a stale failure never overwrites a newer success.
//
// The lock is never held while fetch runs, so concurrent callers may each ask the source once; that is accepted.
// A cache is per instance: it lives with the source that owns it, not in a package variable.
type failureCache struct {
	now func() time.Time
	ttl time.Duration

	mu       sync.Mutex
	gen      uint64
	failures map[string]cachedFailure
}

type cachedFailure struct {
	err   error
	until time.Time
}

func newFailureCache(ttl time.Duration) *failureCache {
	return &failureCache{now: time.Now, ttl: ttl, failures: map[string]cachedFailure{}}
}

// call returns the cached failure for key while it is fresh, and otherwise the result of fetch.
func (c *failureCache) call(ctx context.Context, key string, fetch func(context.Context) (MachineAssertion, error)) (MachineAssertion, error) {
	c.mu.Lock()
	if cached, ok := c.failures[key]; ok && c.now().Before(cached.until) {
		c.mu.Unlock()
		return MachineAssertion{}, cached.err
	}
	start := c.gen
	c.mu.Unlock()

	assertion, err := fetch(ctx)
	if err != nil && ctx.Err() != nil {
		return MachineAssertion{}, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gen != start {
		return assertion, err
	}
	c.gen++
	delete(c.failures, key)
	if err != nil && errors.Is(err, ErrMachineSourceUnavailable) {
		c.failures[key] = cachedFailure{err: err, until: c.now().Add(c.ttl)}
	}
	return assertion, err
}
