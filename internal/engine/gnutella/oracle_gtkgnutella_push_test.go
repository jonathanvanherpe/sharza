// SPDX-License-Identifier: GPL-3.0-or-later

package gnutella

// TestGTK_GnutellaPushOracle is the opt-in differential check for P1
// bullet 3: a push-assisted download from a real gtk-gnutella instance.
// It is skipped loudly unless GTK_GNUTELLA_BIN points at an executable
// gtk-gnutella binary. A skip is not a pass.
//
// The firewalled downloader is simulated on loopback, without a network
// namespace. gtk-gnutella holds the file and is the only host that can
// answer a PUSH, because the QUERYHIT the engine receives advertises an
// address that does not accept inbound connections. The test rewrites the
// advertised port of that hit to a loopback port with nothing listening.
// The direct attempt is therefore refused, and the download can only
// complete if FetchViaPush sends a PUSH over the live peer connection, gtk
// connects back to the callback listener with a GIV line, and the transfer
// runs over that accepted connection.

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestGTK_GnutellaPushOracle(t *testing.T) {
	bin := os.Getenv("GTK_GNUTELLA_BIN")
	if bin == "" {
		t.Skip("gtk-gnutella push oracle unavailable: GTK_GNUTELLA_BIN is not set; skipping (not passing)")
	}
	st, err := os.Stat(bin)
	if err != nil || st.IsDir() || st.Mode()&0111 == 0 {
		t.Skipf("gtk-gnutella push oracle unavailable: GTK_GNUTELLA_BIN=%q is not an executable file; skipping (not passing)", bin)
	}

	const gtkPort = 6346
	content := testContent(2345)

	configDir := t.TempDir()
	shareDir := filepath.Join(configDir, "share")
	if err := os.MkdirAll(shareDir, 0o755); err != nil {
		t.Fatalf("mkdir share dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(shareDir, "sharzapush.bin"), content, 0o644); err != nil {
		t.Fatalf("write seed file: %v", err)
	}

	// Same loopback-only setup as TestGTK_GnutellaOracle: one shared
	// directory, no bootstrap into the public swarm, ultrapeer mode, and
	// the advertised address forced to loopback.
	configPath := filepath.Join(configDir, "config_gnet")
	cfg := fmt.Sprintf("listen_port = %d\nshared_dirs = %q\nonline_mode = TRUE\nstop_host_get = TRUE\nconfigured_peermode = 2\ncurrent_peermode = 2\nforce_local_ip = TRUE\nforced_local_ip = \"127.0.0.1\"\nmax_ultrapeers = 0\n", gtkPort, shareDir)
	if err := os.WriteFile(configPath, []byte(cfg), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	logFile, _ := os.Create(filepath.Join(configDir, "gtkg.log"))
	cmd := exec.Command(bin, "--topless", "--no-supervise", "--no-restart")
	cmd.Env = append(os.Environ(), "GTK_GNUTELLA_DIR="+configDir)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		t.Fatalf("start gtk-gnutella: %v", err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
		_ = logFile.Close()
	})

	deadline := time.Now().Add(15 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", gtkPort), 500*time.Millisecond)
		if err == nil {
			_ = c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("gtk-gnutella did not start listening on %d", gtkPort)
		}
		time.Sleep(250 * time.Millisecond)
	}
	// Give the library scan a moment to index the seeded file.
	time.Sleep(5 * time.Second)

	// Record the engine's log lines so the run shows which path won.
	var logMu pushLog
	eng, cancelEng := startEngine(t, Options{
		KeepAliveInterval: time.Hour,
		IdleTimeout:       10 * time.Second,
		SearchTimeout:     5 * time.Second,
		Peers:             []string{fmt.Sprintf("127.0.0.1:%d", gtkPort)},
		Logf: func(format string, args ...any) {
			logMu.add(fmt.Sprintf(format, args...))
			t.Logf(format, args...)
		},
	})
	defer cancelEng()

	waitForPeers(t, eng, 1)
	time.Sleep(500 * time.Millisecond)

	hits, err := eng.Search("sharzapush")
	if err != nil {
		t.Fatalf("Search: %v", err)
	}
	if len(hits) == 0 || len(hits[0].Hits) == 0 {
		t.Fatal("Search returned no file hits from gtk-gnutella")
	}
	qh := hits[0]
	hit := qh.Hits[0]
	if hit.FileSize != uint32(len(content)) {
		t.Fatalf("hit size = %d, want %d", hit.FileSize, len(content))
	}

	// Simulate the firewalled source: its advertised address is closed.
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve closed port: %v", err)
	}
	closedPort := closed.Addr().(*net.TCPAddr).Port
	_ = closed.Close()
	qh.Port = uint16(closedPort)

	// The direct attempt must fail, or the test proves nothing about push.
	dctx, dcancel := context.WithTimeout(context.Background(), 2*time.Second)
	_, directErr := eng.Downloader(qh, hit).Fetch(dctx, t.TempDir())
	dcancel()
	if directErr == nil {
		t.Fatal("direct fetch from the closed advertised address succeeded; push path not exercised")
	}
	t.Logf("direct attempt failed as intended: %v", directErr)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	destDir := t.TempDir()
	res, err := eng.FetchViaPush(ctx, qh, hit, destDir)
	if err != nil {
		t.Fatalf("FetchViaPush: %v", err)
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

	// The transfer must have come through the PUSH callback, not a direct
	// connection, which the closed advertised address rules out.
	if !logMu.contains("push sent:") {
		t.Errorf("engine log has no %q line; the PUSH path was not taken", "push sent:")
	}
	if !logMu.contains("downloaded ") {
		t.Errorf("engine log has no completed download line")
	}
}

// pushLog is a goroutine-safe list of engine log lines.
type pushLog struct {
	mu    sync.Mutex
	lines []string
}

func (l *pushLog) add(s string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, s)
}

func (l *pushLog) contains(sub string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, s := range l.lines {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}
