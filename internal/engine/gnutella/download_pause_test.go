// SPDX-License-Identifier: GPL-3.0-or-later

package gnutella

// Pause and remove on the Gnutella 1 download path must keep the partial
// file. The job feed cancels the Fetch context when a job is paused or
// removed, and a cancelled body read must leave the bytes already written
// on disk, so a later Fetch resumes at that offset rather than starting
// again from zero.
//
// The peer is a scripted servent (a real httptest listener, no gtk-gnutella)
// that sends a whole-file reply in slow chunks. That makes the cancel land
// deterministically mid-body, which a burst-delivering real peer cannot do.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

func TestDownloadPauseKeepsPartialAndResumes(t *testing.T) {
	const (
		index      = 5
		size       = 8192
		chunk      = 512
		chunkEvery = 20 * time.Millisecond
		name       = "pause.bin"
	)
	content := testContent(size)

	// stop unblocks a handler that is still trickling when the test ends
	// early, so srv.Close cannot hang on it. It is closed before srv.Close
	// because defers run last-in first-out.
	stop := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") != "" {
			http.Error(w, "unexpected range on first transfer", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(size))
		w.Header().Set("X-Gnutella-Content-Length", strconv.Itoa(size))
		w.WriteHeader(http.StatusOK)
		f, _ := w.(http.Flusher)
		for off := 0; off < size; off += chunk {
			end := min(off+chunk, size)
			if _, err := w.Write(content[off:end]); err != nil {
				return
			}
			if f != nil {
				f.Flush()
			}
			select {
			case <-time.After(chunkEvery):
			case <-r.Context().Done():
				return
			case <-stop:
				return
			}
		}
	}))
	defer srv.Close()
	defer close(stop)

	qh, hit := hitFor(t, srv, index, size, name)
	dir := t.TempDir()
	dest := filepath.Join(dir, name)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	type outcome struct {
		res DownloadResult
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		res, err := NewDownloader(qh, hit).Fetch(ctx, dir)
		done <- outcome{res, err}
	}()

	// Cancel mid-body: once at least two chunks have reached the file,
	// but well before the end. Waiting on the file rather than on a fixed
	// sleep keeps the cancel point deterministic across machines.
	deadline := time.Now().Add(10 * time.Second)
	for {
		if fi, err := os.Stat(dest); err == nil && fi.Size() >= 2*chunk {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("partial file never reached %d bytes before the deadline", 2*chunk)
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()

	var out outcome
	select {
	case out = <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Fetch did not return after cancel")
	}
	if out.err == nil {
		t.Fatal("cancelled Fetch returned no error")
	}
	if errors.Is(out.err, ErrSizeMismatch) {
		t.Fatalf("cancelled Fetch error = %v, want a cancellation, not a size mismatch", out.err)
	}

	// The partial file must survive the cancel with the bytes written so far.
	onDisk, err := os.ReadFile(dest)
	if err != nil {
		t.Fatalf("partial file gone after cancel: %v", err)
	}
	got := len(onDisk)
	if got < 2*chunk || got >= size {
		t.Fatalf("partial file is %d bytes after cancel, want a mid-transfer prefix in [%d, %d)",
			got, 2*chunk, size)
	}
	if !bytes.Equal(onDisk, content[:got]) {
		t.Fatalf("partial file (%d bytes) is not a prefix of the served content", got)
	}

	// A later Fetch resumes from that offset: a Range request for the rest,
	// and the finished file equals the served content.
	wantRange := fmt.Sprintf("bytes=%d-", got)
	var gotRange string
	resume := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotRange = r.Header.Get("Range")
		if gotRange != wantRange {
			http.Error(w, "wrong range", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", got, size-1, size))
		w.Header().Set("Content-Length", strconv.Itoa(size-got))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(content[got:])
	}))
	defer resume.Close()

	rqh, rhit := hitFor(t, resume, index, size, name)
	res, err := NewDownloader(rqh, rhit).Fetch(context.Background(), dir)
	if err != nil {
		t.Fatalf("resume Fetch: %v", err)
	}
	if gotRange != wantRange {
		t.Errorf("resume Range = %q, want %q", gotRange, wantRange)
	}
	if res.Offset != int64(got) || !res.Resumed() {
		t.Errorf("resume offset = %d (resumed %v), want %d", res.Offset, res.Resumed(), got)
	}
	if res.Bytes != int64(size-got) {
		t.Errorf("resume bytes = %d, want %d", res.Bytes, size-got)
	}
	final, err := os.ReadFile(res.Path)
	if err != nil {
		t.Fatalf("read resumed file: %v", err)
	}
	if !bytes.Equal(final, content) {
		t.Errorf("resumed file (%d bytes) does not match served content (%d bytes)",
			len(final), len(content))
	}
}
