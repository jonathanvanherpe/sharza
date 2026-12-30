// SPDX-License-Identifier: GPL-3.0-or-later

package gnutella

import (
	"bytes"
	"context"
	"testing"
	"time"
)

func TestConnectBackCodec(t *testing.T) {
	want := []byte("BEAR\x07\x00\x01\x00\xca\x18")
	if got := EncodeConnectBack(6346); !bytes.Equal(got, want) {
		t.Fatalf("EncodeConnectBack(6346) = %x, want %x", got, want)
	}
	if port, ok := DecodeConnectBack(want); !ok || port != 6346 {
		t.Fatalf("DecodeConnectBack = %d, %v; want 6346, true", port, ok)
	}

	bad := map[string][]byte{
		"wrong code":     []byte("GTKG\x07\x00\x01\x00\xca\x18"),
		"wrong selector": []byte("BEAR\x08\x00\x01\x00\xca\x18"),
		"wrong version":  []byte("BEAR\x07\x00\x02\x00\xca\x18"),
		"short":          []byte("BEAR\x07\x00\x01\x00\xca"),
		"zero port":      []byte("BEAR\x07\x00\x01\x00\x00\x00"),
	}
	for name, payload := range bad {
		if _, ok := DecodeConnectBack(payload); ok {
			t.Errorf("%s: DecodeConnectBack accepted %x", name, payload)
		}
	}
}

func TestReachabilityOnlyConfirmsRequestedHosts(t *testing.T) {
	r := newReachability()
	now := time.Now()
	if r.confirm("192.0.2.7", now) {
		t.Fatal("unsolicited dial-back confirmed reachability")
	}
	if r.Reachable() {
		t.Fatal("Reachable true with no request")
	}
	r.expect("192.0.2.7", now)
	if r.confirm("192.0.2.8", now) {
		t.Fatal("dial-back from an unasked host confirmed reachability")
	}
	if !r.confirm("192.0.2.7", now) {
		t.Fatal("dial-back from the asked host did not confirm")
	}
	if !r.Reachable() {
		t.Fatal("Reachable false after a confirmed dial-back")
	}
}

func TestReachabilityRejectsExpiredRequest(t *testing.T) {
	r := newReachability()
	now := time.Now()
	r.expect("192.0.2.7", now)
	if r.confirm("192.0.2.7", now.Add(connectBackWindow+time.Second)) {
		t.Fatal("dial-back after the request window confirmed reachability")
	}
}

func startTestEngine(t *testing.T, peers []string) *Engine {
	t.Helper()
	e := New()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() {
		_ = e.Run(ctx, Options{
			Listen: "127.0.0.1:0",
			Peers:  peers,
			Logf:   func(string, ...any) {},
		})
	}()
	select {
	case <-e.Ready():
	case <-time.After(testDeadline):
		t.Fatal("engine never bound its listener")
	}
	return e
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(testDeadline)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func linkCount(e *Engine) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.peers)
}

// TestEngineConnectBackMakesEngineReachable is the loopback connect test, as
// gtk-gnutella's connect-back works: A asks B, over the live link, to dial A's
// listen port; B dials it; A's listener sees the dial-back and marks itself
// reachable.
func TestEngineConnectBackMakesEngineReachable(t *testing.T) {
	a := startTestEngine(t, nil)
	_ = startTestEngine(t, []string{a.Addr().String()})

	waitUntil(t, "A to have a live link from B", func() bool { return linkCount(a) > 0 })

	waitUntil(t, "A to send a connect-back request", func() bool {
		return a.RequestConnectBack() > 0
	})
	waitUntil(t, "A to become reachable", a.Reachable)
}

// TestUnsolicitedDialInDoesNotMakeEngineReachable checks the same link without
// a request: the inbound peer connection is not a dial-back, so A stays
// unconfirmed.
func TestUnsolicitedDialInDoesNotMakeEngineReachable(t *testing.T) {
	a := startTestEngine(t, nil)
	_ = startTestEngine(t, []string{a.Addr().String()})

	waitUntil(t, "A to have a live link from B", func() bool { return linkCount(a) > 0 })
	time.Sleep(200 * time.Millisecond)
	if a.Reachable() {
		t.Fatal("A became reachable without a connect-back request")
	}
}
