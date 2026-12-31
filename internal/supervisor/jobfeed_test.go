// SPDX-License-Identifier: GPL-3.0-or-later

package supervisor

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jonathanvanherpe/sharza/internal/engine/gnutella"
	"github.com/jonathanvanherpe/sharza/internal/jobfeed"
	"github.com/jonathanvanherpe/sharza/internal/rpc"
	"github.com/jonathanvanherpe/sharza/internal/store"
)

// scriptedServent is a Gnutella 0.6 peer that holds one file. It completes the
// CONNECT/0.6 handshake, answers a QUERY that names the file with a QUERYHIT
// pointing at httpPort, and says nothing else. The file itself is served by an
// httptest server, because the engine's download GET is a separate HTTP
// transfer, not part of the Gnutella connection.
type scriptedServent struct {
	ln       net.Listener
	name     string
	size     int
	httpPort uint16
	queries  atomic.Int32
}

func startServent(t *testing.T, name string, size int, httpPort uint16) *scriptedServent {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("servent listen: %v", err)
	}
	s := &scriptedServent{ln: ln, name: name, size: size, httpPort: httpPort}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(conn)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return s
}

func (s *scriptedServent) addr() string { return s.ln.Addr().String() }

func (s *scriptedServent) serve(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	r := bufio.NewReader(conn)

	req, err := gnutella.ReadHandshake(r)
	if err != nil || !req.Request {
		return
	}
	if _, err := conn.Write(gnutella.OKReply(gnutella.Field{Name: "User-Agent", Value: "scripted-seed/0.1"})); err != nil {
		return
	}
	confirm, err := gnutella.ReadHandshake(r)
	if err != nil || !confirm.IsOK() {
		return
	}

	for {
		h, err := gnutella.DecodeHeader(r)
		if err != nil {
			return
		}
		payload := make([]byte, h.Length)
		if _, err := io.ReadFull(r, payload); err != nil {
			return
		}
		if h.Type != gnutella.MsgQuery {
			continue
		}
		q, err := gnutella.DecodeQuery(payload)
		if err != nil || q.Search != s.name {
			continue
		}
		s.queries.Add(1)
		body := gnutella.EncodeQueryHit(gnutella.QueryHit{
			Port:  s.httpPort,
			IP:    [4]byte{127, 0, 0, 1},
			Speed: 100,
			Hits:  []gnutella.FileHit{{FileIndex: 1, FileSize: uint32(s.size), FileName: s.name}},
		})
		reply := gnutella.Header{ID: h.ID, Type: gnutella.MsgQueryHit, TTL: 2, Hops: 1, Length: uint32(len(body))}
		if _, err := conn.Write(append(reply.AppendTo(nil), body...)); err != nil {
			return
		}
	}
}

// fileServer serves content at /get/1/<name>, the path a QUERYHIT names.
func fileServer(t *testing.T, name string, content []byte) uint16 {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/get/1/"+name {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(content)))
		_, _ = w.Write(content)
	}))
	t.Cleanup(srv.Close)
	_, portStr, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("split file server addr: %v", err)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		t.Fatalf("file server port: %v", err)
	}
	return uint16(port)
}

// startEngineAndFeed runs a real Gnutella engine and the job feed against the
// harness supervisor, the way the g2 worker does: the feed talks RPC over the
// socket on its own connection. The returned func stops both and waits.
func startEngineAndFeed(t *testing.T, h *harness, dlDir string) {
	t.Helper()
	startEngineAndFeedEvery(t, h, dlDir, 100*time.Millisecond)
}

// startEngineAndFeedEvery is startEngineAndFeed with the feed's poll and
// search interval set by the caller. The production default is
// jobfeed.DefaultInterval, which a timing test must use to see the real delay.
func startEngineAndFeedEvery(t *testing.T, h *harness, dlDir string, interval time.Duration) {
	t.Helper()
	eng := gnutella.New()
	engCtx, engCancel := context.WithCancel(context.Background())
	engDone := make(chan error, 1)
	go func() {
		engDone <- eng.Run(engCtx, gnutella.Options{
			Listen:            "127.0.0.1:0",
			KeepAliveInterval: time.Hour,
			IdleTimeout:       10 * time.Second,
			SearchTimeout:     500 * time.Millisecond,
			Logf:              t.Logf,
		})
	}()

	ctl := jobfeed.NewRPCControl(h.path)
	feedCtx, feedCancel := context.WithCancel(context.Background())
	feedDone := make(chan error, 1)
	go func() {
		feedDone <- jobfeed.Run(feedCtx, ctl, eng, jobfeed.Config{
			DownloadDir: dlDir,
			Interval:    interval,
			Logf:        t.Logf,
		})
	}()

	// Cleanups run last-in first-out: stop the feed, then the engine.
	t.Cleanup(func() {
		select {
		case err := <-engDone:
			if err != nil {
				t.Errorf("engine Run: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("engine did not stop")
		}
	})
	t.Cleanup(engCancel)
	t.Cleanup(func() {
		feedCancel()
		select {
		case err := <-feedDone:
			if err != nil {
				t.Errorf("feed Run: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("feed did not stop")
		}
		_ = ctl.Close()
	})

	select {
	case <-eng.Ready():
	case <-time.After(5 * time.Second):
		t.Fatal("engine did not bind")
	}
}

// waitForJob polls the store until the job is in one of the wanted states, or
// fails with the last state it saw.
func waitForJob(t *testing.T, h *harness, id string, timeout time.Duration, wanted ...store.State) store.Job {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		j, err := h.st.Job(id)
		if err != nil {
			t.Fatalf("job %s: %v", id, err)
		}
		for _, w := range wanted {
			if j.State == w {
				return j
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("job %s stayed %q (complete %d, error %q), want one of %v",
				id, j.State, j.Complete, j.Error, wanted)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestGnutellaJobLeavesQueuedAndReachesEngine adds a Gnutella-only job over
// RPC and checks that it leaves queued, reaches the engine through the feed,
// and lands on disk as the whole file. The job must stay unverified: no
// content hash exists for it.
func TestGnutellaJobLeavesQueuedAndReachesEngine(t *testing.T) {
	const name = "seed-file-1"
	content := bytes.Repeat([]byte("sharza gnutella job feed "), 2600)

	httpPort := fileServer(t, name, content)
	servent := startServent(t, name, len(content), httpPort)

	h := newHarness(t)
	var added AddJobReply
	if err := h.call(rpc.MethodJobsAdd, AddJobParams{
		Name: name,
		Size: int64(len(content)),
		URIs: []string{"gnutella://" + servent.addr() + "/" + name},
	}, &added); err != nil {
		t.Fatalf("add: %v", err)
	}
	if added.Job.State != store.StateQueued {
		t.Fatalf("added job state = %q, want queued", added.Job.State)
	}

	dlDir := t.TempDir()
	startEngineAndFeed(t, h, dlDir)

	done := waitForJob(t, h, added.Job.ID, 30*time.Second, store.StateCompleted, store.StateFailed)
	if done.State != store.StateCompleted {
		t.Fatalf("job %s ended %q: %s", done.ID, done.State, done.Error)
	}
	if done.Complete != int64(len(content)) {
		t.Errorf("complete = %d, want %d", done.Complete, len(content))
	}
	if servent.queries.Load() == 0 {
		t.Error("the scripted peer was never asked a query: the job did not reach the engine")
	}

	got, err := os.ReadFile(filepath.Join(dlDir, name))
	if err != nil {
		t.Fatalf("read downloaded file: %v", err)
	}
	if !bytes.Equal(got, content) {
		t.Errorf("downloaded file is %d bytes, does not match the %d-byte source", len(got), len(content))
	}

	// The unverified rule holds through the feed: no content hash, so the
	// stored flag is false and the listed state says unverified.
	if done.Verified {
		t.Error("a Gnutella-only job was stored as verified")
	}
	var list []JobView
	if err := h.call(rpc.MethodJobsList, nil, &list); err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(list) != 1 || list[0].Verification != VerificationUnverified {
		t.Errorf("listed verification = %+v, want one unverified job", list)
	}
}

// TestGnutellaJobFedAtProductionInterval checks that a Gnutella job starts
// downloading within the feed's production interval. The feed dials the job's
// source and searches at once. The search must run after the handshake, or
// it finds no peers and waits a full DefaultInterval (30 s) before it
// searches again. This test uses the default interval, which the other feed
// tests shorten and so cannot see that delay.
func TestGnutellaJobFedAtProductionInterval(t *testing.T) {
	const name = "seed-file-3"
	content := bytes.Repeat([]byte("sharza gnutella timing "), 2600)

	httpPort := fileServer(t, name, content)
	servent := startServent(t, name, len(content), httpPort)

	h := newHarness(t)
	var added AddJobReply
	if err := h.call(rpc.MethodJobsAdd, AddJobParams{
		Name: name,
		Size: int64(len(content)),
		URIs: []string{"gnutella://" + servent.addr() + "/" + name},
	}, &added); err != nil {
		t.Fatalf("add: %v", err)
	}

	dlDir := t.TempDir()
	startedAt := time.Now()
	startEngineAndFeedEvery(t, h, dlDir, jobfeed.DefaultInterval)

	// Half the production interval: a search that waits a full interval
	// before its retry cannot complete inside this window.
	budget := jobfeed.DefaultInterval / 2
	done := waitForJob(t, h, added.Job.ID, budget, store.StateCompleted, store.StateFailed)
	if done.State != store.StateCompleted {
		t.Fatalf("job %s ended %q: %s", done.ID, done.State, done.Error)
	}
	t.Logf("job completed %s after the engine was ready", time.Since(startedAt).Round(time.Millisecond))
	if servent.queries.Load() == 0 {
		t.Error("the scripted peer was never asked a query")
	}
}

// TestPausedGnutellaJobIsNotFed checks that a paused job is never handed to the
// engine: the feed must not search for it, and its state must not change.
func TestPausedGnutellaJobIsNotFed(t *testing.T) {
	const name = "seed-file-2"
	content := []byte("never transferred")
	httpPort := fileServer(t, name, content)
	servent := startServent(t, name, len(content), httpPort)

	h := newHarness(t)
	var added AddJobReply
	if err := h.call(rpc.MethodJobsAdd, AddJobParams{
		Name: name, Size: int64(len(content)),
		URIs: []string{"gnutella://" + servent.addr() + "/" + name},
	}, &added); err != nil {
		t.Fatalf("add: %v", err)
	}
	if err := h.call(rpc.MethodJobsPause, jobIDParams{ID: added.Job.ID}, nil); err != nil {
		t.Fatalf("pause: %v", err)
	}

	dlDir := t.TempDir()
	startEngineAndFeed(t, h, dlDir)
	time.Sleep(1500 * time.Millisecond)

	if n := servent.queries.Load(); n != 0 {
		t.Errorf("paused job was searched %d time(s)", n)
	}
	j, err := h.st.Job(added.Job.ID)
	if err != nil {
		t.Fatalf("job: %v", err)
	}
	if j.State != store.StatePaused {
		t.Errorf("state = %q, want paused", j.State)
	}
}

// TestWorkerReportRules checks the supervisor's side of sharza.jobs.report: a
// worker may move a queued or running job, may not touch a paused one, and may
// not claim completion short of the whole file.
func TestWorkerReportRules(t *testing.T) {
	h := newHarness(t)
	var added AddJobReply
	if err := h.call(rpc.MethodJobsAdd, AddJobParams{
		Name: "f", Size: 100, URIs: []string{"gnutella://127.0.0.1:6346/f"},
	}, &added); err != nil {
		t.Fatalf("add: %v", err)
	}
	id := added.Job.ID

	report := func(p JobReportParams) error { return h.call(rpc.MethodJobsReport, p, nil) }

	if err := report(JobReportParams{ID: id, State: store.StateRunning}); err != nil {
		t.Fatalf("running from queued: %v", err)
	}
	if err := report(JobReportParams{ID: id, State: store.StateCompleted, Complete: 40}); err == nil {
		t.Error("completed at 40 of 100 bytes was accepted")
	}
	if err := report(JobReportParams{ID: id, State: store.StateQueued}); err == nil {
		t.Error("a worker reported queued, which only the supervisor may set")
	}
	if err := h.call(rpc.MethodJobsPause, jobIDParams{ID: id}, nil); err != nil {
		t.Fatalf("pause: %v", err)
	}
	if err := report(JobReportParams{ID: id, State: store.StateRunning}); err == nil {
		t.Error("a report moved a paused job")
	}
	if got, _ := h.st.Job(id); got.State != store.StatePaused {
		t.Errorf("paused job is now %q", got.State)
	}
	if err := h.call(rpc.MethodJobsResume, jobIDParams{ID: id}, nil); err != nil {
		t.Fatalf("resume: %v", err)
	}
	if err := report(JobReportParams{ID: id, State: store.StateCompleted, Complete: 100}); err != nil {
		t.Fatalf("completed at 100 of 100: %v", err)
	}
	if got, _ := h.st.Job(id); got.State != store.StateCompleted || got.Complete != 100 {
		t.Errorf("after completion job = %q complete %d", got.State, got.Complete)
	}
}
