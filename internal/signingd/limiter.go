//go:build linux || darwin

package signingd

import "sync"

// peerKey identifies who a connection is counted against. Connections whose peer uid cannot be read share
// the one bucket whose key is the zero value, which no real uid maps to because known is false.
type peerKey struct {
	uid   uint32
	known bool
}

// connLimiter bounds concurrent connections in total and per peer. A peer over its cap is refused without
// taking a global slot, so one peer cannot use the global cap up by retrying.
type connLimiter struct {
	mu      sync.Mutex
	global  int
	perPeer int
	active  int
	byPeer  map[peerKey]int
}

func newConnLimiter(global, perPeer int) *connLimiter {
	return &connLimiter{global: global, perPeer: perPeer, byPeer: make(map[peerKey]int)}
}

// acquire takes a slot for peer. The returned release gives it back and is safe to call more than once.
func (l *connLimiter) acquire(peer peerKey) (release func(), ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.byPeer[peer] >= l.perPeer || l.active >= l.global {
		return nil, false
	}
	l.byPeer[peer]++
	l.active++
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.active--
			if l.byPeer[peer]--; l.byPeer[peer] <= 0 {
				delete(l.byPeer, peer)
			}
		})
	}, true
}

// total is the number of slots held.
func (l *connLimiter) total() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.active
}

// buckets is the number of peers that hold at least one slot.
func (l *connLimiter) buckets() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.byPeer)
}
