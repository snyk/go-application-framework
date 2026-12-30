//go:build linux || darwin

package signingd

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func knownPeer(uid uint32) peerKey { return peerKey{uid: uid, known: true} }

func TestConnLimiter_PerPeerCapDoesNotTakeAGlobalSlot(t *testing.T) {
	l := newConnLimiter(10, 2)

	r1, ok := l.acquire(knownPeer(1))
	require.True(t, ok)
	_, ok = l.acquire(knownPeer(1))
	require.True(t, ok)
	_, ok = l.acquire(knownPeer(1))
	assert.False(t, ok, "a third connection of one uid is over its cap")
	assert.Equal(t, 2, l.total(), "a refused connection must not hold a global slot")

	_, ok = l.acquire(knownPeer(2))
	assert.True(t, ok, "another uid is not affected")

	r1()
	_, ok = l.acquire(knownPeer(1))
	assert.True(t, ok, "a released slot can be taken again")
}

func TestConnLimiter_GlobalCapStillApplies(t *testing.T) {
	l := newConnLimiter(2, 8)

	_, ok1 := l.acquire(knownPeer(1))
	_, ok2 := l.acquire(knownPeer(2))
	_, ok3 := l.acquire(knownPeer(3))

	assert.True(t, ok1)
	assert.True(t, ok2)
	assert.False(t, ok3)
	assert.Equal(t, 2, l.total())
}

func TestConnLimiter_UnknownPeersShareOneBucket(t *testing.T) {
	l := newConnLimiter(10, 2)
	unknown := peerKey{}

	_, ok1 := l.acquire(unknown)
	_, ok2 := l.acquire(unknown)
	_, ok3 := l.acquire(unknown)

	assert.True(t, ok1)
	assert.True(t, ok2)
	assert.False(t, ok3, "unknown peers share the per-peer cap")
	_, ok := l.acquire(knownPeer(0))
	assert.True(t, ok, "uid 0 is a different bucket from the unknown one")
}

func TestConnLimiter_ReleaseReturnsAccountingToZeroAndIsIdempotent(t *testing.T) {
	l := newConnLimiter(10, 3)
	var releases []func()
	for _, uid := range []uint32{1, 1, 2, 3} {
		release, ok := l.acquire(knownPeer(uid))
		require.True(t, ok)
		releases = append(releases, release)
	}
	require.Equal(t, 4, l.total())

	for _, release := range releases {
		release()
		release()
	}

	assert.Zero(t, l.total())
	assert.Zero(t, l.buckets(), "empty buckets must not accumulate")
}
