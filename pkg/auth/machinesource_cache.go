package auth

import (
	"context"
	"errors"
	"sync"
	"time"
)

// machineSourceFailureTTL is how long an ErrMachineSourceUnavailable answer is reused for one audience.
const machineSourceFailureTTL = 5 * time.Second

// machineSourceFailureMaxEntries bounds the cached failures; audiences come from configuration, so the map must not grow without limit.
const machineSourceFailureMaxEntries = 64

// failureCache reuses ErrMachineSourceUnavailable answers, per audience, for ttl. A source that is not reachable
// answers every request in the same way, and each unanswered request would otherwise wait for its own deadline.
//
// Only ErrMachineSourceUnavailable is cached, and only when the caller's own context is still live: a failure
// caused by the caller ending the request says nothing about the source. A success or any other answer clears the
// cached failure for its audience.
//
// Answers are ordered by a generation counter. A success or other non-cacheable answer always clears the cached
// failure, since it proves the source answered. A failure that started before another answer completed is returned
// to its caller but not cached, so a stale failure never overwrites a newer answer. Expired entries are pruned when
// a failure is added, and the number of entries is bounded, dropping the oldest first.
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
	if err == nil || !errors.Is(err, ErrMachineSourceUnavailable) {
		c.gen++
		delete(c.failures, key)
		return assertion, err
	}
	if c.gen != start {
		return assertion, err
	}
	c.gen++
	c.addFailure(key, err)
	return assertion, err
}

// addFailure stores a failure for key. The caller holds c.mu.
func (c *failureCache) addFailure(key string, err error) {
	now := c.now()
	for k, f := range c.failures {
		if !now.Before(f.until) {
			delete(c.failures, k)
		}
	}
	delete(c.failures, key)
	for len(c.failures) >= machineSourceFailureMaxEntries {
		oldestKey, oldest, found := "", time.Time{}, false
		for k, f := range c.failures {
			if !found || f.until.Before(oldest) {
				oldestKey, oldest, found = k, f.until, true
			}
		}
		delete(c.failures, oldestKey)
	}
	c.failures[key] = cachedFailure{err: err, until: now.Add(c.ttl)}
}
