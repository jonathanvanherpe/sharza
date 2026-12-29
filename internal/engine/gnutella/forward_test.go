// SPDX-License-Identifier: GPL-3.0-or-later

package gnutella

import (
	"bufio"
	"bytes"
	"net"
	"sync"
	"testing"
	"time"
)

// gotMsg is one message a scripted peer read off its connection.
type gotMsg struct {
	hdr     Header
	payload []byte
}

// readUntil reads messages from r until one satisfies match, and returns
// every message read, the match last. Messages arrive in the order the
// engine wrote them on this connection, so the returned slice is the exact
// sequence the scripted peer saw.
func readUntil(t *testing.T, r *bufio.Reader, match func(Header, []byte) bool) []gotMsg {
	t.Helper()
	var out []gotMsg
	for {
		hdr, payload := readMsg(t, r)
		out = append(out, gotMsg{hdr, payload})
		if match(hdr, payload) {
			return out
		}
	}
}

// expectSilence fails if a message arrives on r within d, and otherwise
// restores the connection's deadline so later reads still work.
func expectSilence(t *testing.T, r *bufio.Reader, conn net.Conn, d time.Duration) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(d)); err != nil {
		t.Fatal(err)
	}
	hdr, _, err := readMsgErr(r)
	if err == nil {
		t.Fatalf("unexpected message %s id %x ttl %d", typeName(hdr.Type), hdr.ID, hdr.TTL)
	}
	assertTimeout(t, err)
	if err := conn.SetReadDeadline(time.Now().Add(testDeadline)); err != nil {
		t.Fatal(err)
	}
}

// isMsg matches one message type under one descriptor ID.
func isMsg(typ byte, id [idSize]byte) func(Header, []byte) bool {
	return func(h Header, _ []byte) bool { return h.Type == typ && h.ID == id }
}

func TestForwardTTLAndHopsArithmetic(t *testing.T) {
	cases := []struct {
		ttl     byte
		wantTTL byte
		wantOK  bool
	}{
		{7, 6, true},
		{2, 1, true},
		{1, 0, false}, // arrives with its last hop: must not be forwarded
		{0, 0, false},
	}
	for _, c := range cases {
		got, ok := forwardTTL(c.ttl)
		if got != c.wantTTL || ok != c.wantOK {
			t.Errorf("forwardTTL(%d) = (%d, %v), want (%d, %v)", c.ttl, got, ok, c.wantTTL, c.wantOK)
		}
	}
	if got := forwardHops(0); got != 1 {
		t.Errorf("forwardHops(0) = %d, want 1", got)
	}
	if got := forwardHops(3); got != 4 {
		t.Errorf("forwardHops(3) = %d, want 4", got)
	}
}

// newRelay starts B, the middle node, and connects two scripted peers to
// it over real TCP: a (the querier) and c (the far side). The engine
// has no outbound peers of its own, so everything it forwards goes to c.
func newRelay(t *testing.T, opts Options) (*Engine, *bufio.Reader, net.Conn, *bufio.Reader, net.Conn) {
	t.Helper()
	opts.KeepAliveInterval = time.Hour
	opts.IdleTimeout = 10 * time.Second
	eng, _ := startEngine(t, opts)
	ra, ca := dialEngine(t, eng.Addr().String())
	rc, cc := dialEngine(t, eng.Addr().String())
	waitForPeers(t, eng, 2)
	// Let both inbound handshakes finish registering before any write.
	time.Sleep(100 * time.Millisecond)
	return eng, ra, ca, rc, cc
}

// TestQueryForwardedWithTTLDecrementAndHopsIncrement is the wire-level
// A -> B -> C check: C receives the query one hop further on, with TTL
// down by one and hops up by one, and the payload untouched.
func TestQueryForwardedWithTTLDecrementAndHopsIncrement(t *testing.T) {
	_, ra, ca, rc, _ := newRelay(t, Options{})

	payload := EncodeQuery(Query{MinSpeed: QueryFlagMark, Search: "forward me"})
	id := testID(0x11)
	sendMsg(t, ca, Header{ID: id, Type: MsgQuery, TTL: 5, Hops: 2, Length: uint32(len(payload))}, payload)

	hdr, got := readMsg(t, rc)
	if hdr.Type != MsgQuery || hdr.ID != id {
		t.Fatalf("far peer got %s id %x, want the forwarded query", typeName(hdr.Type), hdr.ID)
	}
	if hdr.TTL != 4 {
		t.Errorf("forwarded TTL = %d, want 4 (5 minus one)", hdr.TTL)
	}
	if hdr.Hops != 3 {
		t.Errorf("forwarded hops = %d, want 3 (2 plus one)", hdr.Hops)
	}
	if !bytes.Equal(got, payload) {
		t.Errorf("forwarded payload changed: got %x want %x", got, payload)
	}

	// The querier still gets the direct-link reply, at TTL minus one.
	reply := readUntil(t, ra, isMsg(MsgQueryHit, id))
	last := reply[len(reply)-1].hdr
	if last.TTL != 4 {
		t.Errorf("direct reply TTL = %d, want 4", last.TTL)
	}
}

// TestQueryAtTTLOneIsAnsweredButNotForwarded checks the horizon: a query
// with one hop left is answered for the direct link but goes no further.
func TestQueryAtTTLOneIsAnsweredButNotForwarded(t *testing.T) {
	_, ra, ca, rc, cc := newRelay(t, Options{})

	payload := EncodeQuery(Query{MinSpeed: QueryFlagMark, Search: "last hop"})
	id := testID(0x21)
	sendMsg(t, ca, Header{ID: id, Type: MsgQuery, TTL: 1, Length: uint32(len(payload))}, payload)

	readUntil(t, ra, isMsg(MsgQueryHit, id))
	expectSilence(t, rc, cc, 400*time.Millisecond)
}

// TestQueryAtTTLZeroIsDropped checks that a TTL-0 query is neither
// answered nor forwarded. A live query sent after it proves the
// connection is still up, and it must be the first thing either side sees.
func TestQueryAtTTLZeroIsDropped(t *testing.T) {
	_, ra, ca, rc, _ := newRelay(t, Options{})

	payload := EncodeQuery(Query{MinSpeed: QueryFlagMark, Search: "dead"})
	dead := testID(0x31)
	sendMsg(t, ca, Header{ID: dead, Type: MsgQuery, TTL: 0, Length: uint32(len(payload))}, payload)

	live := testID(0x32)
	sendMsg(t, ca, Header{ID: live, Type: MsgQuery, TTL: 3, Length: uint32(len(payload))}, payload)

	first, _ := readMsg(t, ra)
	if first.Type != MsgQueryHit || first.ID != live {
		t.Fatalf("querier's first message = %s id %x, want the reply to the live query", typeName(first.Type), first.ID)
	}
	first, _ = readMsg(t, rc)
	if first.Type != MsgQuery || first.ID != live {
		t.Fatalf("far peer's first message = %s id %x, want the forwarded live query", typeName(first.Type), first.ID)
	}
}

// TestQueryHitReturnsAlongReverseRoute is A -> B -> C with the hit coming
// back C -> B -> A. It also proves the reverse lookup is by descriptor ID:
// a hit under an ID that was never forwarded must not reach A.
func TestQueryHitReturnsAlongReverseRoute(t *testing.T) {
	_, ra, ca, rc, cc := newRelay(t, Options{})

	payload := EncodeQuery(Query{MinSpeed: QueryFlagMark, Search: "reverse"})
	id := testID(0x41)
	sendMsg(t, ca, Header{ID: id, Type: MsgQuery, TTL: 4, Length: uint32(len(payload))}, payload)
	readMsg(t, rc) // the forwarded query, so B has recorded the reverse route

	// A hit under an ID B never forwarded. It must be dropped by B.
	strayPayload := EncodeQueryHit(QueryHit{Port: 6347, IP: [4]byte{127, 0, 0, 1}, Hits: []FileHit{{FileIndex: 9, FileSize: 1, FileName: "stray.bin"}}})
	stray := testID(0x49)
	sendMsg(t, cc, Header{ID: stray, Type: MsgQueryHit, TTL: 3, Length: uint32(len(strayPayload))}, strayPayload)

	hitPayload := EncodeQueryHit(QueryHit{Port: 6346, IP: [4]byte{127, 0, 0, 1}, Hits: []FileHit{{FileIndex: 1, FileSize: 42, FileName: "relay.mp3"}}})
	sendMsg(t, cc, Header{ID: id, Type: MsgQueryHit, TTL: 3, Hops: 0, Length: uint32(len(hitPayload))}, hitPayload)

	// B answers the query itself first, so match on the far peer's
	// payload, not just the ID.
	seq := readUntil(t, ra, func(h Header, p []byte) bool {
		return h.Type == MsgQueryHit && h.ID == id && bytes.Equal(p, hitPayload)
	})
	for _, m := range seq {
		if m.hdr.ID == stray {
			t.Fatal("hit under a never-forwarded ID reached the querier")
		}
	}
	back := seq[len(seq)-1].hdr
	if back.TTL != 2 {
		t.Errorf("relayed hit TTL = %d, want 2 (3 minus one)", back.TTL)
	}
	if back.Hops != 1 {
		t.Errorf("relayed hit hops = %d, want 1 (0 plus one)", back.Hops)
	}
}

// servent GUID shared by the far peer's hit and the PUSH that follows.
var testServent = [16]byte{0xde, 0xad, 0xbe, 0xef, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}

// TestPushRoutedAlongServentRoute checks that a PUSH follows the route
// its servent's QUERYHIT made. The hit comes C -> B -> A and teaches B that
// the servent is behind C, so a PUSH from A for that servent is forwarded
// to C and not delivered to B's OnPush. A PUSH for a servent with no route
// still reaches OnPush.
func TestPushRoutedAlongServentRoute(t *testing.T) {
	var (
		mu       sync.Mutex
		local    [][16]byte
		localCh  = make(chan [16]byte, 4)
		callback = func(_ net.Addr, p Push) {
			mu.Lock()
			local = append(local, p.ServentID)
			mu.Unlock()
			localCh <- p.ServentID
		}
	)
	_, ra, ca, rc, cc := newRelay(t, Options{OnPush: callback})

	query := EncodeQuery(Query{MinSpeed: QueryFlagMark, Search: "push me"})
	qid := testID(0x51)
	sendMsg(t, ca, Header{ID: qid, Type: MsgQuery, TTL: 4, Length: uint32(len(query))}, query)
	readMsg(t, rc)

	// The far peer's hit, carrying its servent GUID in the QUERYHIT
	// trailer (the same bytes gtk-gnutella writes).
	hit := EncodeQueryHit(QueryHit{Port: 6346, IP: [4]byte{127, 0, 0, 1}, Hits: []FileHit{{FileIndex: 1, FileSize: 7, FileName: "pushed.bin"}}})
	hit = append(hit, []byte("GTKG\x02\x00\x00")...)
	hit = append(hit, testServent[:]...)
	sendMsg(t, cc, Header{ID: qid, Type: MsgQueryHit, TTL: 3, Length: uint32(len(hit))}, hit)
	// Reading the hit back at A means B has already recorded the route.
	readUntil(t, ra, func(h Header, p []byte) bool {
		return h.Type == MsgQueryHit && h.ID == qid && bytes.Equal(p, hit)
	})

	pushPayload := EncodePush(Push{ServentID: testServent, FileIndex: 1, IP: [4]byte{127, 0, 0, 1}, Port: 9999})
	pid := testID(0x52)
	sendMsg(t, ca, Header{ID: pid, Type: MsgPush, TTL: 5, Hops: 1, Length: uint32(len(pushPayload))}, pushPayload)

	fwd, got := readMsg(t, rc)
	if fwd.Type != MsgPush || fwd.ID != pid {
		t.Fatalf("far peer got %s id %x, want the routed PUSH", typeName(fwd.Type), fwd.ID)
	}
	if fwd.TTL != 4 || fwd.Hops != 2 {
		t.Errorf("routed PUSH ttl=%d hops=%d, want ttl=4 hops=2", fwd.TTL, fwd.Hops)
	}
	if !bytes.Equal(got, pushPayload) {
		t.Errorf("routed PUSH payload changed")
	}

	// A PUSH for a servent nobody routed through is ours to deliver.
	unknown := [16]byte{0xaa, 0xbb}
	sendMsg(t, ca, Header{ID: testID(0x53), Type: MsgPush, TTL: 5, Length: uint32(len(EncodePush(Push{ServentID: unknown})))}, EncodePush(Push{ServentID: unknown}))
	select {
	case id := <-localCh:
		if id != unknown {
			t.Errorf("OnPush got servent %x, want the unrouted %x", id, unknown)
		}
	case <-time.After(testDeadline):
		t.Fatal("PUSH with no route was not delivered to OnPush")
	}
	mu.Lock()
	defer mu.Unlock()
	for _, id := range local {
		if id == testServent {
			t.Error("a routed PUSH was also delivered locally")
		}
	}
}

// TestRoutingTableExpiresEntries checks the reverse and servent routes,
// and the seen set, all lapse after seenTTL and are evicted, so the
// table does not grow with every query ever forwarded.
func TestRoutingTableExpiresEntries(t *testing.T) {
	rt := newRoutingTable()
	now := time.Unix(1_000_000, 0)
	rt.now = func() time.Time { return now }

	pc := &peerConn{}
	id := testID(0x61)
	guid := testServent
	rt.setReverse(id, pc)
	rt.setServent(guid, pc)
	rt.markSeen(id)

	if got, ok := rt.getReverse(id); !ok || got != pc {
		t.Fatal("reverse route missing before expiry")
	}
	if got, ok := rt.getServent(guid); !ok || got != pc {
		t.Fatal("servent route missing before expiry")
	}

	now = now.Add(seenTTL - time.Second)
	if _, ok := rt.getReverse(id); !ok {
		t.Error("reverse route expired early")
	}
	if _, ok := rt.getServent(guid); !ok {
		t.Error("servent route expired early")
	}

	now = now.Add(2 * time.Second)
	if _, ok := rt.getReverse(id); ok {
		t.Error("reverse route still live after seenTTL")
	}
	if _, ok := rt.getServent(guid); ok {
		t.Error("servent route still live after seenTTL")
	}
	// Any mutation evicts the lapsed entries from the maps themselves.
	rt.markSeen([idSize]byte{0x62})
	if len(rt.reverse) != 0 || len(rt.servents) != 0 || len(rt.seen) != 1 {
		t.Errorf("after eviction: reverse=%d servents=%d seen=%d, want 0 0 1",
			len(rt.reverse), len(rt.servents), len(rt.seen))
	}
}

// TestRoutingTableIgnoresZeroServentGUID checks that a hit with no servent
// trailer (zero GUID) records no route, so a PUSH for "no servent" can
// never be sent back the way some unrelated hit came.
func TestRoutingTableIgnoresZeroServentGUID(t *testing.T) {
	rt := newRoutingTable()
	rt.setServent([16]byte{}, &peerConn{})
	if _, ok := rt.getServent([16]byte{}); ok {
		t.Fatal("zero servent GUID was recorded as a route")
	}
}
