// SPDX-License-Identifier: GPL-3.0-or-later

package supervisor

// TestGTK_GnutellaJobLifecycle is the pause, resume and remove oracle for the
// P1 Gnutella job feed, against a real gtk-gnutella ultrapeer:
//
//	sharzad --role=supervisor  (real UDS, real store)
//	  └─ sharzad --role=g2     (real Gnutella engine + jobfeed, over RPC)
//	       └─ gtk-gnutella      (real ultrapeer, upload throttled)
//
// The ultrapeer caps its HTTP upload rate, so a 64 KiB transfer lasts long
// enough to be paused part way through. Without the cap, loopback finishes
// before a pause can land. The daemon's job feed polls every
// lifecyclePollInterval (set through SHARZA_JOBFEED_INTERVAL, not the 30 s
// production default), so pause, resume and remove are each seen on the next
// poll. The waits below allow for that.
//
// It skips loudly unless GTK_GNUTELLA_BIN points at an executable gtk-gnutella
// binary. A skip is not a pass.

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jonathanvanherpe/sharza/internal/rpc"
	"github.com/jonathanvanherpe/sharza/internal/store"
)

const (
	// lifecycleFileName is the download under test: paused, resumed and
	// completed.
	lifecycleFileName = "sharzajob-lifecycle.bin"
	// removeFileName is a second file, so the second job never shares a
	// destination with the first.
	removeFileName = "sharzajob-remove.bin"

	// gtkUploadBytesPerSec throttles gtk's HTTP upload. gtk sends a whole
	// file in one 200 only while 20 s of output (the TX_DURATION cap in
	// uploads.c) covers it, so 64 KiB needs at least 3277 B/s. At 1 KiB/s gtk
	// chunks the reply to 16 KiB and the downloader cannot follow that. At
	// 4 KiB/s the 64 KiB file takes about 16 s, long enough to pause mid
	// transfer with a 1 s feed poll.
	gtkUploadBytesPerSec = 4096
	gtkUploadThrottleCfg = "bandwidth_output_limit = TRUE\noutput_bandwidth = 4096\n"

	// lifecyclePollInterval is the feed poll the daemon uses under this
	// oracle, through SHARZA_JOBFEED_INTERVAL. A pause or remove is seen
	// within one interval, so the transfer stops well before it completes.
	lifecyclePollInterval = "1s"

	// stableWindow is how long a partial file must stop growing before the
	// transfer counts as stopped. It is well over one throttled second of
	// bytes, so a transfer still running would be seen to move.
	stableWindow = 3 * time.Second
)

// jobLifecycleView returns the listed job with id, or false if it is not in the
// list.
func jobLifecycleView(t *testing.T, sock, id string) (JobView, bool) {
	t.Helper()
	var list []JobView
	if err := socketCall(t, sock, rpc.MethodJobsList, nil, &list); err != nil {
		t.Fatalf("list jobs: %v", err)
	}
	for _, j := range list {
		if j.ID == id {
			return j, true
		}
	}
	return JobView{}, false
}

// waitJobLifecycle polls until pred holds for the job with id, and returns
// that job. It fails the test with what the job was doing if the deadline
// passes.
func waitJobLifecycle(t *testing.T, sock, id, what string, within time.Duration, pred func(JobView) bool) JobView {
	t.Helper()
	deadline := time.Now().Add(within)
	var last string
	for {
		j, ok := jobLifecycleView(t, sock, id)
		if ok && pred(j) {
			return j
		}
		if ok {
			last = fmt.Sprintf("state %q complete %d", j.State, j.Complete)
		} else {
			last = "not listed"
		}
		if time.Now().After(deadline) {
			t.Fatalf("job %s never reached %s (last: %s)", id, what, last)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// fileSizeLifecycle is the size of path on disk, or 0 if it does not exist.
func fileSizeLifecycle(t *testing.T, path string) int64 {
	t.Helper()
	fi, err := os.Stat(path)
	if os.IsNotExist(err) {
		return 0
	}
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	return fi.Size()
}

// waitStableSize waits until the file at path has stopped growing for
// stableWindow and returns the size it settled at. It fails if the file keeps
// moving past within.
func waitStableSize(t *testing.T, path string, within time.Duration) int64 {
	t.Helper()
	deadline := time.Now().Add(within)
	last := fileSizeLifecycle(t, path)
	lastChange := time.Now()
	for {
		time.Sleep(250 * time.Millisecond)
		cur := fileSizeLifecycle(t, path)
		if cur != last {
			last = cur
			lastChange = time.Now()
		}
		if time.Since(lastChange) >= stableWindow {
			return cur
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s kept changing size (last %d bytes) for %v", path, cur, within)
		}
	}
}

func TestGTK_GnutellaJobLifecycle(t *testing.T) {
	bin := os.Getenv("GTK_GNUTELLA_BIN")
	if bin == "" {
		t.Skip("gtk-gnutella lifecycle oracle unavailable: GTK_GNUTELLA_BIN is not set; skipping (not passing)")
	}
	st, err := os.Stat(bin)
	if err != nil || st.IsDir() || st.Mode()&0o111 == 0 {
		t.Skipf("gtk-gnutella lifecycle oracle unavailable: GTK_GNUTELLA_BIN=%q is not an executable file; skipping (not passing)", bin)
	}

	lifeContent := gtkJobContent(64 << 10)
	removeContent := gtkJobContent(48 << 10)
	gtkAddr, gtkPID := startGTKSharer(t, bin, gtkUploadThrottleCfg, map[string][]byte{
		lifecycleFileName: lifeContent,
		removeFileName:    removeContent,
	})
	t.Logf("gtk-gnutella pid %d throttled to %d bytes/s upload", gtkPID, gtkUploadBytesPerSec)

	// The supervisor inherits this environment, and so does the g2 worker it
	// spawns, so the worker's feed polls every lifecyclePollInterval.
	t.Setenv("SHARZA_JOBFEED_INTERVAL", lifecyclePollInterval)

	sock, dlDir := startGnutellaSupervisor(t)
	lifePartial := filepath.Join(dlDir, lifecycleFileName)
	removePartial := filepath.Join(dlDir, removeFileName)

	// Add the job that is paused, resumed and completed.
	var added AddJobReply
	if err := socketCall(t, sock, rpc.MethodJobsAdd, AddJobParams{
		Name: lifecycleFileName,
		Size: int64(len(lifeContent)),
		URIs: []string{"gnutella://" + gtkAddr + "/" + lifecycleFileName},
	}, &added); err != nil {
		t.Fatalf("add lifecycle job: %v", err)
	}
	id := added.Job.ID
	if added.Job.State != store.StateQueued {
		t.Fatalf("added job state = %q, want queued", added.Job.State)
	}

	// Pause mid-transfer: running, with some bytes on disk but not all.
	size := int64(len(lifeContent))
	waitJobLifecycle(t, sock, id, "a partial running download", 3*time.Minute, func(j JobView) bool {
		if j.State != store.StateRunning {
			return false
		}
		n := fileSizeLifecycle(t, lifePartial)
		return n > 0 && n < size
	})
	t.Logf("pausing with %d of %d bytes on disk", fileSizeLifecycle(t, lifePartial), size)
	var paused JobReply
	if err := socketCall(t, sock, rpc.MethodJobsPause, jobIDParams{ID: id}, &paused); err != nil {
		t.Fatalf("pause: %v", err)
	}
	if paused.Job.State != store.StatePaused {
		t.Fatalf("pause reply state = %q, want paused", paused.Job.State)
	}

	// A worker's late report must not undo the pause. The feed may still be
	// mid-transfer when the user pauses, so this is the race the report guard
	// exists for.
	if err := socketCall(t, sock, rpc.MethodJobsReport, JobReportParams{ID: id, State: store.StateRunning}, nil); err == nil {
		t.Error("a running report was accepted for a paused job")
	}
	if j, _ := jobLifecycleView(t, sock, id); j.State != store.StatePaused {
		t.Fatalf("after a late running report, job state = %q, want paused", j.State)
	}

	// The transfer stops: the partial file stops growing, and it is not
	// empty and not complete.
	stopped := waitStableSize(t, lifePartial, 90*time.Second)
	if stopped == 0 {
		t.Fatalf("pause removed the partial file: it is %d bytes after the transfer stopped, want a non-empty partial", stopped)
	}
	if stopped >= size {
		t.Fatalf("paused transfer reached %d of %d bytes; pause did not stop it mid-transfer", stopped, size)
	}
	onDisk, err := os.ReadFile(lifePartial)
	if err != nil {
		t.Fatalf("read partial: %v", err)
	}
	if !bytes.Equal(onDisk, lifeContent[:len(onDisk)]) {
		t.Fatalf("partial file (%d bytes) is not a prefix of the seed", len(onDisk))
	}
	if j, _ := jobLifecycleView(t, sock, id); j.State != store.StatePaused {
		t.Fatalf("job state after the transfer stopped = %q, want paused", j.State)
	}
	t.Logf("job %s paused at %d of %d bytes; the partial file stayed put", id, stopped, size)

	// Resume: the job is queued again, the feed picks it up, and it completes
	// from the partial file rather than starting over.
	var resumed JobReply
	if err := socketCall(t, sock, rpc.MethodJobsResume, jobIDParams{ID: id}, &resumed); err != nil {
		t.Fatalf("resume: %v", err)
	}
	if resumed.Job.State != store.StateQueued {
		t.Fatalf("resume reply state = %q, want queued", resumed.Job.State)
	}
	final := waitJobLifecycle(t, sock, id, "completed after resume", 5*time.Minute, func(j JobView) bool {
		return j.State == store.StateCompleted || j.State == store.StateFailed
	})
	if final.State != store.StateCompleted {
		t.Fatalf("resumed job ended %q: %s", final.State, final.Error)
	}
	if final.Complete != size {
		t.Errorf("complete = %d, want %d", final.Complete, size)
	}
	got, err := os.ReadFile(lifePartial)
	if err != nil {
		t.Fatalf("read downloaded file: %v", err)
	}
	if !bytes.Equal(got, lifeContent) {
		t.Errorf("resumed file is %d bytes, does not match the %d-byte seed", len(got), size)
	}
	if final.Verified {
		t.Error("a Gnutella-only job was stored as verified after resume")
	}
	if final.Verification != VerificationUnverified {
		t.Errorf("verification after completion = %q, want %q", final.Verification, VerificationUnverified)
	}

	// The worker log shows the transfer resumed at the offset it paused at.
	var logTail LogsTailReply
	if err := socketCall(t, sock, rpc.MethodLogsTail, LogsTailParams{Limit: 2000}, &logTail); err != nil {
		t.Fatalf("logs tail: %v", err)
	}
	wantOffset := fmt.Sprintf("at offset %d", stopped)
	if !logHas(logTail.Lines, wantOffset) {
		t.Errorf("worker log has no line %q: the resume did not continue from the partial file\nlog:\n%s",
			wantOffset, strings.Join(logTail.Lines, "\n"))
	}

	// Remove a second job while its transfer is running. It must leave the
	// list, and its transfer must be cancelled: the partial file stops growing
	// and never completes.
	var second AddJobReply
	if err := socketCall(t, sock, rpc.MethodJobsAdd, AddJobParams{
		Name: removeFileName,
		Size: int64(len(removeContent)),
		URIs: []string{"gnutella://" + gtkAddr + "/" + removeFileName},
	}, &second); err != nil {
		t.Fatalf("add removal job: %v", err)
	}
	removeID := second.Job.ID
	removeSize := int64(len(removeContent))
	waitJobLifecycle(t, sock, removeID, "a partial running download", 3*time.Minute, func(j JobView) bool {
		if j.State != store.StateRunning {
			return false
		}
		n := fileSizeLifecycle(t, removePartial)
		return n > 0 && n < removeSize
	})
	var removed JobReply
	if err := socketCall(t, sock, rpc.MethodJobsRemove, jobIDParams{ID: removeID}, &removed); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if removed.Job.State != store.StateRemoved {
		t.Fatalf("remove reply state = %q, want removed", removed.Job.State)
	}
	if _, ok := jobLifecycleView(t, sock, removeID); ok {
		t.Fatalf("removed job %s is still listed", removeID)
	}
	removedAt := waitStableSize(t, removePartial, 90*time.Second)
	if removedAt >= removeSize {
		t.Fatalf("removed job's transfer completed (%d of %d bytes): the cancel did not reach it", removedAt, removeSize)
	}
	if _, ok := jobLifecycleView(t, sock, removeID); ok {
		t.Errorf("removed job %s reappeared in the list after its transfer stopped", removeID)
	}
	t.Logf("job %s removed at %d of %d bytes; its transfer stopped", removeID, removedAt, removeSize)

	// Only the completed job is left.
	var list []JobView
	if err := socketCall(t, sock, rpc.MethodJobsList, nil, &list); err != nil {
		t.Fatalf("list jobs: %v", err)
	}
	if len(list) != 1 || list[0].ID != id || list[0].State != store.StateCompleted {
		t.Errorf("final job list = %+v, want only completed job %s", list, id)
	}
}

// logHas reports whether any line contains s.
func logHas(lines []string, s string) bool {
	for _, l := range lines {
		if strings.Contains(l, s) {
			return true
		}
	}
	return false
}
