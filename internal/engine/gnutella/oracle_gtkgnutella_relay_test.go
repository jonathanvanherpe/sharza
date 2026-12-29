// SPDX-License-Identifier: GPL-3.0-or-later

package gnutella

// TestGTK_GnutellaRelayOracle is the opt-in differential check for Sharza as
// an ultrapeer relay (P1 item 4), with gtk-gnutella on both sides:
//
//	gtk A (leaf) -> Sharza (ultrapeer relay) -> gtk B (ultrapeer, holds the file)
//
// The QUERY is issued by A through gtk's local shell (`search add`). Sharza
// forwards it to B, and B's QUERYHIT comes back B -> Sharza -> A. The test is
// skipped loudly unless GTK_GNUTELLA_BIN points at an executable gtk-gnutella
// binary. A skip is not a pass.
//
// Everything runs on loopback. Both gtk instances run with stop_host_get =
// TRUE and dial only through their `whitelist`, so no UHC, DHT or host cache
// can reach the public swarm.
//
// Two loopback taps sit on the links, one on each side of Sharza. Each tap
// forwards every byte unchanged and parses the messages in both directions,
// so the wire is checked at both ends:
//
//   - tap A (between gtk A and Sharza): the QUERY A sent, and the QUERYHIT
//     Sharza relayed back to A.
//   - tap B (between Sharza and gtk B): the QUERY Sharza forwarded to B, and
//     the QUERYHIT B sent back.

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	// gtkRelayPortA and gtkRelayPortB are distinct from every other gtk
	// oracle's ports, so the suites never collide.
	gtkRelayPortA = 6368
	gtkRelayPortB = 6369

	// gtkRelayKeyword is the file name token the query searches for.
	gtkRelayKeyword = "sharzarelay"

	// gtk-gnutella node_peer_t values for configured_peermode and
	// current_peermode (src/if/core/nodes.h).
	gtkPeerModeLeaf  = 0
	gtkPeerModeUltra = 2
)

// relayMsg is one QUERY or QUERYHIT as it crossed a tap.
type relayMsg struct {
	// dialerTX is true when the message was sent by the side that dialed
	// the tap (gtk A for tap A, Sharza for tap B), false for the listener.
	dialerTX bool
	hdr      Header
	payload  []byte
}

// relayTap is a loopback TCP relay between a dialing servent and the
// listening servent it reaches. It records QUERY and QUERYHIT messages sent
// in each direction.
type relayTap struct {
	addr   string
	mu     sync.Mutex
	msgs   []relayMsg
	notify chan struct{}
}

// startRelayTap listens on loopback and relays each accepted connection to
// upstream. Connections are closed when the test ends.
func startRelayTap(t *testing.T, upstream string) *relayTap {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("relay tap listen: %v", err)
	}
	tap := &relayTap{addr: ln.Addr().String(), notify: make(chan struct{}, 1)}

	var (
		connMu sync.Mutex
		conns  []net.Conn
	)
	track := func(c net.Conn) {
		connMu.Lock()
		conns = append(conns, c)
		connMu.Unlock()
	}
	t.Cleanup(func() {
		_ = ln.Close()
		connMu.Lock()
		defer connMu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})

	go func() {
		for {
			down, err := ln.Accept()
			if err != nil {
				return
			}
			up, err := net.Dial("tcp", upstream)
			if err != nil {
				_ = down.Close()
				continue
			}
			track(down)
			track(up)
			// Dialer -> listener: the dialer's TX. It opens with two
			// handshake blocks (CONNECT and confirmation).
			go tap.pump(up, down, true)
			// Listener -> dialer: the listener's TX. It opens with one
			// handshake block (the 200 reply).
			go tap.pump(down, up, false)
		}
	}()
	return tap
}

// pump copies src to dst unchanged and, in parallel, parses the messages
// that flow from src. The parser has no effect on what dst receives.
func (tap *relayTap) pump(src, dst net.Conn, dialerTX bool) {
	pr, pw := io.Pipe()
	go func() {
		_, err := io.Copy(io.MultiWriter(dst, pw), src)
		_ = pw.CloseWithError(err)
		_ = dst.Close()
	}()
	go func() {
		// Drain whatever the parser leaves, so the copy never blocks on
		// a parser that has already stopped.
		defer func() { _, _ = io.Copy(io.Discard, pr) }()
		nHandshake := 1
		if dialerTX {
			nHandshake = 2
		}
		var compressed bool
		for i := 0; i < nHandshake; i++ {
			hs, err := ReadHandshake(pr)
			if err != nil {
				return
			}
			compressed = compressed || wantsInflate(hs)
		}
		var r io.Reader = pr
		if compressed {
			r = newInflateReader(pr)
		}
		br := bufio.NewReader(r)
		for {
			hdr, payload, err := readMsgErr(br)
			if err != nil {
				return
			}
			if hdr.Type != MsgQuery && hdr.Type != MsgQueryHit {
				continue
			}
			tap.record(relayMsg{dialerTX: dialerTX, hdr: hdr, payload: payload})
		}
	}()
}

func (tap *relayTap) record(m relayMsg) {
	tap.mu.Lock()
	tap.msgs = append(tap.msgs, m)
	tap.mu.Unlock()
	select {
	case tap.notify <- struct{}{}:
	default:
	}
}

// waitFor waits until a recorded message satisfies match, and returns the
// first one that does.
func (tap *relayTap) waitFor(match func(relayMsg) bool, timeout time.Duration) (relayMsg, bool) {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		tap.mu.Lock()
		for _, m := range tap.msgs {
			if match(m) {
				tap.mu.Unlock()
				return m, true
			}
		}
		tap.mu.Unlock()
		select {
		case <-tap.notify:
		case <-deadline.C:
			return relayMsg{}, false
		}
	}
}

// startGTKRelayPeer runs one gtk-gnutella servent in the given peer mode,
// isolated in its own config dir, and waits for its listener. The values are
// gtk's node_peer_t (src/if/core/nodes.h): 0 is NODE_P_LEAF and 2 is
// NODE_P_ULTRA. 1 is NODE_P_AUTO, which current_peermode rejects, and a
// rejected mode leaves the instance with zero outbound slots, so it never
// dials its whitelist. dialTo lists host:port peers the instance dials itself, through
// its `whitelist`. stop_host_get stays TRUE, so the whitelist is the only
// outbound path. The log is dumped on failure.
func startGTKRelayPeer(t *testing.T, bin, name string, port, peerMode int, shareDir string, dialTo []string) string {
	t.Helper()
	dir := t.TempDir()

	cfg := fmt.Sprintf("listen_port = %d\nshared_dirs = %q\nonline_mode = TRUE\nstop_host_get = TRUE\nconfigured_peermode = %d\ncurrent_peermode = %d\nforce_local_ip = TRUE\nforced_local_ip = \"127.0.0.1\"\nnode_debug = 3\nquery_debug = 3\nrouting_debug = 3\nqhit_debug = 3\nsearch_debug = 3\nalive_debug = 2\n", port, shareDir, peerMode, peerMode)
	if err := os.WriteFile(filepath.Join(dir, "config_gnet"), []byte(cfg), 0o644); err != nil {
		t.Fatalf("%s: write config: %v", name, err)
	}
	if len(dialTo) > 0 {
		if err := os.WriteFile(filepath.Join(dir, "whitelist"), []byte(strings.Join(dialTo, "\n")+"\n"), 0o644); err != nil {
			t.Fatalf("%s: write whitelist: %v", name, err)
		}
	}

	logPath := filepath.Join(dir, "gtkg.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatalf("%s: create log: %v", name, err)
	}
	cmd := exec.Command(bin, "--topless", "--no-supervise", "--no-restart")
	cmd.Env = append(os.Environ(), "GTK_GNUTELLA_DIR="+dir)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		t.Fatalf("%s: start gtk-gnutella: %v", name, err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
		_ = logFile.Close()
		if t.Failed() {
			if b, err := os.ReadFile(logPath); err == nil {
				t.Logf("%s log (%s):\n%s", name, logPath, tailLines(b, 120))
			}
		}
	})

	deadline := time.Now().Add(15 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 500*time.Millisecond)
		if err == nil {
			_ = c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s did not start listening on %d", name, port)
		}
		time.Sleep(250 * time.Millisecond)
	}
	return dir
}

// gtkShellSearch issues one query on a running gtk-gnutella instance through
// its local shell: `gtk-gnutella --shell` reads `search add <query>` from
// stdin and talks to the instance's socket under GTK_GNUTELLA_DIR.
func gtkShellSearch(t *testing.T, bin, dir, query string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "--shell")
	cmd.Env = append(os.Environ(), "GTK_GNUTELLA_DIR="+dir)
	cmd.Stdin = strings.NewReader("search add " + query + "\n")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("gtk-gnutella --shell search add %q: %v\n%s", query, err, out)
	}
	t.Logf("gtk shell: %s", strings.TrimSpace(string(out)))
}

func TestGTK_GnutellaRelayOracle(t *testing.T) {
	bin := os.Getenv("GTK_GNUTELLA_BIN")
	if bin == "" {
		t.Skip("gtk-gnutella relay oracle unavailable: GTK_GNUTELLA_BIN is not set; skipping (not passing)")
	}
	st, err := os.Stat(bin)
	if err != nil || st.IsDir() || st.Mode()&0111 == 0 {
		t.Skipf("gtk-gnutella relay oracle unavailable: GTK_GNUTELLA_BIN=%q is not an executable file; skipping (not passing)", bin)
	}

	content := testContent(1234)
	shareDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(shareDir, gtkRelayKeyword+".bin"), content, 0o644); err != nil {
		t.Fatalf("write seed file: %v", err)
	}

	// B is an ultrapeer holding the file. It has no outbound list: Sharza
	// dials it, through tap B.
	startGTKRelayPeer(t, bin, "gtk B", gtkRelayPortB, gtkPeerModeUltra, shareDir, nil)
	tapB := startRelayTap(t, fmt.Sprintf("127.0.0.1:%d", gtkRelayPortB))

	// Sharza is the ultrapeer relay. It dials B through tap B and accepts
	// leaves on its own listener. Keep-alives stop an idle link from
	// dropping while the retries run.
	eng, cancelEng := startEngine(t, Options{
		KeepAliveInterval: 3 * time.Second,
		IdleTimeout:       30 * time.Second,
		SearchTimeout:     5 * time.Second,
		Peers:             []string{tapB.addr},
	})
	defer cancelEng()

	// Tap A sits in front of Sharza's listener. gtk A dials tap A through
	// its whitelist, as a leaf of Sharza.
	tapA := startRelayTap(t, eng.Addr().String())
	dirA := startGTKRelayPeer(t, bin, "gtk A", gtkRelayPortA, gtkPeerModeLeaf, t.TempDir(), []string{tapA.addr})

	// Sharza needs both links registered (outbound to B, inbound from A)
	// before A queries, or the QUERY has nowhere to go. A leaf that refuses
	// Sharza ends up here with one peer, and the refusal is in the log.
	attachDeadline := time.Now().Add(20 * time.Second)
	for {
		eng.mu.Lock()
		n := len(eng.peers)
		eng.mu.Unlock()
		if n >= 2 {
			break
		}
		if time.Now().After(attachDeadline) {
			t.Fatalf("gtk A did not attach to Sharza as a leaf (engine has %d peer(s), want 2). "+
				"gtk-gnutella's leaf check refuses an ultrapeer that does not advertise X-Degree "+
				"and X-Dynamic-Querying (\"403 High Outdegree and Dynamic Querying Required\"), "+
				"and Sharza does not advertise either. Check the inbound refusal in the engine log. "+
				"See docs/handoff.md, \"Gnutella relay oracle: blocked\".", n)
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Give the library scan time to index the file, and B time to answer
	// queries, before the first query. A's query is retried below.
	time.Sleep(5 * time.Second)

	// Issue the query from gtk A and wait for B's hit to come back over
	// tap A. A new search is added each attempt, so retries are independent.
	hitFromB := func(m relayMsg) bool {
		if m.dialerTX || m.hdr.Type != MsgQueryHit {
			return false
		}
		qh, err := DecodeQueryHit(m.payload)
		return err == nil && int(qh.Port) == gtkRelayPortB && len(qh.Hits) > 0
	}
	var hitA relayMsg
	found := false
	deadline := time.Now().Add(60 * time.Second)
	for !found {
		gtkShellSearch(t, bin, dirA, gtkRelayKeyword)
		if m, ok := tapA.waitFor(hitFromB, 10*time.Second); ok {
			hitA = m
			found = true
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no QUERYHIT from B (port %d) reached gtk A through Sharza after retries", gtkRelayPortB)
		}
	}
	id := hitA.hdr.ID

	// The QUERY A sent to Sharza, and the QUERY Sharza forwarded to B,
	// both carry the descriptor ID the hit echoes.
	qA, ok := tapA.waitFor(func(m relayMsg) bool {
		return m.dialerTX && m.hdr.Type == MsgQuery && m.hdr.ID == id
	}, 5*time.Second)
	if !ok {
		t.Fatalf("tap A saw no QUERY from gtk A with id %x", id)
	}
	qQuery, err := DecodeQuery(qA.payload)
	if err != nil {
		t.Fatalf("decode gtk A's QUERY: %v", err)
	}
	if !strings.Contains(qQuery.Search, gtkRelayKeyword) {
		t.Fatalf("gtk A's QUERY searches %q, want it to contain %q", qQuery.Search, gtkRelayKeyword)
	}
	qB, ok := tapB.waitFor(func(m relayMsg) bool {
		return m.dialerTX && m.hdr.Type == MsgQuery && m.hdr.ID == id
	}, 5*time.Second)
	if !ok {
		t.Fatalf("tap B saw no forwarded QUERY with id %x: Sharza did not relay it to B", id)
	}

	// Wire check, QUERY leg. Sharza decrements TTL and increments hops on
	// the forwarded copy, and the payload is untouched.
	if want := qA.hdr.TTL - 1; qB.hdr.TTL != want {
		t.Errorf("forwarded QUERY TTL at B = %d, want %d (gtk A sent TTL %d)", qB.hdr.TTL, want, qA.hdr.TTL)
	}
	if want := qA.hdr.Hops + 1; qB.hdr.Hops != want {
		t.Errorf("forwarded QUERY hops at B = %d, want %d (gtk A sent hops %d)", qB.hdr.Hops, want, qA.hdr.Hops)
	}
	if !bytes.Equal(qB.payload, qA.payload) {
		t.Errorf("forwarded QUERY payload changed between gtk A and B")
	}

	// Wire check, QUERYHIT leg. B answers with hops 0. Sharza relays the
	// hit back with TTL down by one and hops up by one.
	hitB, ok := tapB.waitFor(func(m relayMsg) bool {
		return !m.dialerTX && m.hdr.Type == MsgQueryHit && m.hdr.ID == id
	}, 5*time.Second)
	if !ok {
		t.Fatalf("tap B saw no QUERYHIT from B with id %x", id)
	}
	if hitB.hdr.Hops != 0 {
		t.Errorf("QUERYHIT hops from B = %d, want 0 (B is the source)", hitB.hdr.Hops)
	}
	if want := hitB.hdr.TTL - 1; hitA.hdr.TTL != want {
		t.Errorf("relayed QUERYHIT TTL at gtk A = %d, want %d (B sent TTL %d)", hitA.hdr.TTL, want, hitB.hdr.TTL)
	}
	if hitA.hdr.Hops != 1 {
		t.Errorf("relayed QUERYHIT hops at gtk A = %d, want 1 (one relay through Sharza)", hitA.hdr.Hops)
	}

	// Bytes. Fetch straight from the address in B's hit, then compare with
	// the seed. The hit reached Sharza's side only as bytes on tap A, so
	// the download uses the decoded hit.
	qh, err := DecodeQueryHit(hitA.payload)
	if err != nil {
		t.Fatalf("decode relayed QUERYHIT: %v", err)
	}
	hit := qh.Hits[0]
	if hit.FileSize != uint32(len(content)) {
		t.Fatalf("hit size = %d, want %d", hit.FileSize, len(content))
	}
	if !net.IP(qh.IP[:]).IsLoopback() {
		t.Fatalf("hit source %s is not loopback", net.IP(qh.IP[:]))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	res, err := eng.Downloader(qh, hit).Fetch(ctx, t.TempDir())
	if err != nil {
		t.Fatalf("Fetch from B: %v", err)
	}
	if res.Bytes != int64(len(content)) {
		t.Errorf("result bytes = %d, want %d", res.Bytes, len(content))
	}
	onDisk, err := os.ReadFile(res.Path)
	if err != nil {
		t.Fatalf("read downloaded file: %v", err)
	}
	if !bytes.Equal(onDisk, content) {
		t.Errorf("downloaded file (%d bytes) does not match source (%d bytes)", len(onDisk), len(content))
	}
}
