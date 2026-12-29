// SPDX-License-Identifier: GPL-3.0-or-later

package gnutella

// TestGTK_GnutellaForwardOracle is the opt-in multi-hop differential check
// for query forwarding (P1 item 4): a Sharza leaf, a gtk-gnutella ultrapeer
// A and a gtk-gnutella ultrapeer B that holds the file. The QUERY goes
// Sharza -> A -> B and the QUERYHIT comes back B -> A -> Sharza. It is
// skipped loudly unless GTK_GNUTELLA_BIN points at an executable
// gtk-gnutella binary. A skip is not a pass.
//
// Everything runs on loopback. A learns about B from a loopback-only
// `hosts` file in its own config dir, and stop_host_get keeps both
// instances off the public bootstrap path.
//
// The hop count is checked on the wire at Sharza's end. A loopback tap sits
// between Sharza and A: it forwards every byte unchanged, and parses the
// A -> Sharza stream (inflating it when the handshake says deflate) to read
// the QUERYHIT headers. OnQueryHit does not carry the header, so the tap is
// the only place the hop count is visible.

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
	// gtkForwardPortA and gtkForwardPortB are distinct from the ports the
	// search, browse and push oracles use, so the suites never collide.
	gtkForwardPortA = 6366
	gtkForwardPortB = 6367

	// gtkForwardKeyword is the file name token the query searches for.
	gtkForwardKeyword = "sharzaforward"
)

// gtkForwardHitRecord is one QUERYHIT as it crossed the tap, with its header.
type gtkForwardHitRecord struct {
	hdr Header
	qh  QueryHit
}

// gtkWireTap is a loopback TCP relay between Sharza and one gtk-gnutella
// servent. It records the QUERYHITs flowing from the servent to Sharza.
type gtkWireTap struct {
	addr   string
	mu     sync.Mutex
	hits   []gtkForwardHitRecord
	notify chan struct{}
}

// startGTKWireTap listens on loopback and relays each accepted connection to
// upstream. Connections are closed when the test ends.
func startGTKWireTap(t *testing.T, upstream string) *gtkWireTap {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("wire tap listen: %v", err)
	}
	tap := &gtkWireTap{addr: ln.Addr().String(), notify: make(chan struct{}, 1)}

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
			// Sharza -> servent: relayed untouched. The servent's side
			// is plain, so nothing needs parsing in this direction.
			go func() {
				_, _ = io.Copy(up, down)
				_ = up.Close()
			}()
			// servent -> Sharza: relayed untouched, and teed to a parser.
			go tap.relayDownstream(up, down)
		}
	}()
	return tap
}

// relayDownstream copies the servent's bytes to Sharza and, in parallel,
// parses them. The parser has no effect on what Sharza receives.
func (tap *gtkWireTap) relayDownstream(up, down net.Conn) {
	pr, pw := io.Pipe()
	go func() {
		_, err := io.Copy(io.MultiWriter(down, pw), up)
		_ = pw.CloseWithError(err)
		_ = down.Close()
	}()
	go func() {
		// Drain whatever the parser leaves, so the relay never blocks on
		// a parser that has already stopped.
		defer func() { _, _ = io.Copy(io.Discard, pr) }()
		hs, err := ReadHandshake(pr)
		if err != nil {
			return
		}
		var r io.Reader = pr
		if wantsInflate(hs) {
			r = newInflateReader(pr)
		}
		br := bufio.NewReader(r)
		for {
			hdr, payload, err := readMsgErr(br)
			if err != nil {
				return
			}
			if hdr.Type != MsgQueryHit {
				continue
			}
			qh, err := DecodeQueryHit(payload)
			if err != nil {
				continue
			}
			tap.record(gtkForwardHitRecord{hdr: hdr, qh: qh})
		}
	}()
}

func (tap *gtkWireTap) record(rec gtkForwardHitRecord) {
	tap.mu.Lock()
	tap.hits = append(tap.hits, rec)
	tap.mu.Unlock()
	select {
	case tap.notify <- struct{}{}:
	default:
	}
}

// waitHitFrom waits until a QUERYHIT naming port arrives over the tap.
func (tap *gtkWireTap) waitHitFrom(port int, timeout time.Duration) (gtkForwardHitRecord, bool) {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		tap.mu.Lock()
		for _, rec := range tap.hits {
			if int(rec.qh.Port) == port {
				tap.mu.Unlock()
				return rec, true
			}
		}
		tap.mu.Unlock()
		select {
		case <-tap.notify:
		case <-deadline.C:
			return gtkForwardHitRecord{}, false
		}
	}
}

// startGTKUltrapeer runs one gtk-gnutella ultrapeer, isolated in its own
// config dir, and waits for its listener. dialTo lists host:port peers the
// instance must dial itself. They go in its `whitelist` file, which gtk
// dials before, and regardless of, the host caches. The log is dumped on
// failure.
func startGTKUltrapeer(t *testing.T, bin, name string, port int, shareDir string, dialTo []string) string {
	t.Helper()
	dir := t.TempDir()

	// Loopback-only config. stop_host_get keeps the instance off the
	// public bootstrap path, and force_local_ip pins the advertised
	// address to loopback so hits point back at this host. Keys are
	// config_gnet names. The *_debug keys only add lines to the log that is
	// dumped when the test fails; they do not change routing.
	cfg := fmt.Sprintf("listen_port = %d\nshared_dirs = %q\nonline_mode = TRUE\nstop_host_get = TRUE\nconfigured_peermode = 2\ncurrent_peermode = 2\nforce_local_ip = TRUE\nforced_local_ip = \"127.0.0.1\"\nnode_debug = 3\nquery_debug = 3\nrouting_debug = 3\nqhit_debug = 3\nsearch_debug = 3\nalive_debug = 2\n", port, shareDir)
	if err := os.WriteFile(filepath.Join(dir, "config_gnet"), []byte(cfg), 0o644); err != nil {
		t.Fatalf("%s: write config: %v", name, err)
	}
	// One host:port per line. stop_host_get stays TRUE above, so nothing
	// here reaches a host cache, UHC or DHT; the whitelist is the only way
	// this instance dials out, and it is loopback-only.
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
				t.Logf("%s log (%s):\n%s", name, logPath, tailLines(b, 80))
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

// tailLines returns the last n lines of b.
func tailLines(b []byte, n int) []byte {
	lines := bytes.Split(b, []byte("\n"))
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return bytes.Join(lines, []byte("\n"))
}

func TestGTK_GnutellaForwardOracle(t *testing.T) {
	bin := os.Getenv("GTK_GNUTELLA_BIN")
	if bin == "" {
		t.Skip("gtk-gnutella forwarding oracle unavailable: GTK_GNUTELLA_BIN is not set; skipping (not passing)")
	}
	st, err := os.Stat(bin)
	if err != nil || st.IsDir() || st.Mode()&0111 == 0 {
		t.Skipf("gtk-gnutella forwarding oracle unavailable: GTK_GNUTELLA_BIN=%q is not an executable file; skipping (not passing)", bin)
	}

	content := testContent(1234)
	shareDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(shareDir, gtkForwardKeyword+".bin"), content, 0o644); err != nil {
		t.Fatalf("write seed file: %v", err)
	}

	// B holds the file and is the far end of the forward. It has no
	// outbound host list of its own: A dials it, not the reverse.
	startGTKUltrapeer(t, bin, "gtk B", gtkForwardPortB, shareDir, nil)
	// A is the middle hop. It holds no file (an empty share dir) and dials
	// B through its whitelist.
	startGTKUltrapeer(t, bin, "gtk A", gtkForwardPortA, t.TempDir(), []string{
		fmt.Sprintf("127.0.0.1:%d", gtkForwardPortB),
	})

	// Give the library scan time to index the file, and A time to dial B
	// and exchange routing tables, before the first query.
	time.Sleep(5 * time.Second)

	// Sharza is a leaf of A only. The tap sits between them.
	tap := startGTKWireTap(t, fmt.Sprintf("127.0.0.1:%d", gtkForwardPortA))
	// Keep-alive pings keep the link from idling out while the retries run,
	// since a query that finds nothing draws no reply from A.
	eng, cancelEng := startEngine(t, Options{
		KeepAliveInterval: 3 * time.Second,
		IdleTimeout:       30 * time.Second,
		SearchTimeout:     5 * time.Second,
		Peers:             []string{tap.addr},
	})
	defer cancelEng()
	waitForPeers(t, eng, 1)
	time.Sleep(500 * time.Millisecond)

	// Retry the query until a hit from B arrives over the tap. The first
	// few may run before A has B's routing table. Each query is a new
	// descriptor, so the retries are independent.
	var hit FileHit
	var qh QueryHit
	found := false
	deadline := time.Now().Add(45 * time.Second)
	for !found {
		hits, err := eng.Search(gtkForwardKeyword)
		if err != nil {
			t.Fatalf("Search: %v", err)
		}
		for _, cand := range hits {
			if int(cand.Port) == gtkForwardPortB && len(cand.Hits) > 0 {
				qh = cand
				hit = cand.Hits[0]
				found = true
				break
			}
		}
		if found {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no QUERYHIT from B (port %d) after retries: the query did not reach B through A", gtkForwardPortB)
		}
	}

	// Wire check at Sharza's end: the hit that crossed the tap from A
	// names B and arrives one hop out. B answers with hops 0; A relays it
	// and increments hops, so Sharza sees hops 1.
	rec, ok := tap.waitHitFrom(gtkForwardPortB, 10*time.Second)
	if !ok {
		t.Fatalf("tap saw no QUERYHIT naming B (port %d)", gtkForwardPortB)
	}
	if rec.hdr.Type != MsgQueryHit {
		t.Fatalf("tap record type %s, want QUERYHIT", typeName(rec.hdr.Type))
	}
	if rec.hdr.Hops != 1 {
		t.Errorf("QUERYHIT hops at Sharza = %d, want 1 (one relay through A)", rec.hdr.Hops)
	}
	if rec.hdr.TTL == 0 {
		t.Errorf("QUERYHIT reached Sharza with TTL 0; it should have been dropped upstream")
	}
	if hit.FileSize != uint32(len(content)) {
		t.Fatalf("hit size = %d, want %d", hit.FileSize, len(content))
	}
	if !net.IP(qh.IP[:]).IsLoopback() {
		t.Fatalf("hit source %s is not loopback", net.IP(qh.IP[:]))
	}

	// The bytes are fetched straight from the address in the hit, which is
	// B's listener, so the file really is B's. The multi-hop path itself is
	// what the QUERYHIT header check above pins.
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	destDir := t.TempDir()
	res, err := eng.Downloader(qh, hit).Fetch(ctx, destDir)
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
