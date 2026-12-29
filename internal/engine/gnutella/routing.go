// SPDX-License-Identifier: GPL-3.0-or-later

package gnutella

// Query routing for Gnutella 0.6: a mutex-guarded forwarding table that
// remembers, for every forwarded QUERY descriptor ID, which peer it came
// from (the reverse path a QUERYHIT must follow back), which peer delivered
// a QUERYHIT for each responding servent GUID (the path a PUSH for that
// servent must follow), plus a short-lived seen-set that drops
// duplicate/looped descriptors by ID. TTL and Hops accounting helpers live
// here too, so the forwarding steps in peer.go stay single call sites.
//
// The table is per engine: every peer connection shares one instance,
// handed out through Options like the search registry.

import (
	"sync"
	"time"
)

// seenTTL is how long a descriptor ID stays in the loop-suppression
// set. It only needs to cover the lifetime of one query's traversal,
// which is bounded by the query TTL; a couple of minutes is generous
// and keeps memory bounded on a busy node. The reverse and servent
// routes use the same lifetime: a route that outlives the traversal it
// was learned from can only misdirect a later descriptor.
const seenTTL = 2 * time.Minute

// route is one table entry: the peer to send to, and when the entry
// stops being valid.
type route struct {
	pc      *peerConn
	expires time.Time
}

// routingTable is the per-engine forwarding state.
type routingTable struct {
	mu sync.Mutex

	// now is the clock. It is a field so the expiry of entries can be
	// tested without sleeping for two minutes.
	now func() time.Time

	// reverse maps a forwarded query's descriptor ID to the peer it
	// arrived from, so the matching QUERYHIT can be sent back along
	// the same path.
	reverse map[[idSize]byte]route

	// servents maps a responding servent's GUID to the peer that
	// delivered its QUERYHIT, so a PUSH naming that servent can be sent
	// back the way the hit came. The most recent hit wins.
	servents map[[16]byte]route

	// seen suppresses duplicate/looped descriptors. The value is the
	// expiry time; entries are evicted lazily on access.
	seen map[[idSize]byte]time.Time
}

func newRoutingTable() *routingTable {
	return &routingTable{
		now:      time.Now,
		reverse:  make(map[[idSize]byte]route),
		servents: make(map[[16]byte]route),
		seen:     make(map[[idSize]byte]time.Time),
	}
}

// evictLocked drops every expired entry from all three maps. Callers
// hold rt.mu.
func (rt *routingTable) evictLocked(now time.Time) {
	for k, r := range rt.reverse {
		if !now.Before(r.expires) {
			delete(rt.reverse, k)
		}
	}
	for k, r := range rt.servents {
		if !now.Before(r.expires) {
			delete(rt.servents, k)
		}
	}
	for k, expiry := range rt.seen {
		if !now.Before(expiry) {
			delete(rt.seen, k)
		}
	}
}

// markSeen reports whether id has been seen before. The first call for an
// id records it and returns false; later calls within seenTTL return true
// so the caller can drop the duplicate. Expired entries are evicted.
func (rt *routingTable) markSeen(id [idSize]byte) bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()

	now := rt.now()
	rt.evictLocked(now)
	if expiry, ok := rt.seen[id]; ok && now.Before(expiry) {
		return true
	}
	rt.seen[id] = now.Add(seenTTL)
	return false
}

// setReverse records the upstream peer for a forwarded query. It does not
// overwrite a live entry, so the first arrival wins on a loop.
func (rt *routingTable) setReverse(id [idSize]byte, pc *peerConn) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	now := rt.now()
	rt.evictLocked(now)
	if _, ok := rt.reverse[id]; ok {
		return
	}
	rt.reverse[id] = route{pc: pc, expires: now.Add(seenTTL)}
}

// getReverse returns the upstream peer for id, if a live entry exists.
func (rt *routingTable) getReverse(id [idSize]byte) (*peerConn, bool) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	now := rt.now()
	r, ok := rt.reverse[id]
	if !ok || !now.Before(r.expires) {
		return nil, false
	}
	return r.pc, true
}

// setServent records that the servent guid answers through pc, learned
// from a QUERYHIT that pc delivered. A zero GUID means the hit carried no
// servent trailer and names no route, so it is not recorded.
func (rt *routingTable) setServent(guid [16]byte, pc *peerConn) {
	if guid == ([16]byte{}) {
		return
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	now := rt.now()
	rt.evictLocked(now)
	rt.servents[guid] = route{pc: pc, expires: now.Add(seenTTL)}
}

// getServent returns the peer a PUSH for guid should be sent to, if a
// live route for that servent is known.
func (rt *routingTable) getServent(guid [16]byte) (*peerConn, bool) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	now := rt.now()
	r, ok := rt.servents[guid]
	if !ok || !now.Before(r.expires) {
		return nil, false
	}
	return r.pc, true
}

// forwardTTL decrements ttl for one hop and reports whether the message
// should still be forwarded (ttl > 1 on arrival). The returned value is
// the TTL to put on the forwarded frame.
func forwardTTL(ttl byte) (byte, bool) {
	if ttl <= 1 {
		return 0, false
	}
	return ttl - 1, true
}

// forwardHops increments the hop counter for one hop.
func forwardHops(hops byte) byte {
	return hops + 1
}
