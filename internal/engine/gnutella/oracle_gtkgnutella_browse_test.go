// SPDX-License-Identifier: GPL-3.0-or-later

package gnutella

// TestGTK_GnutellaBrowseOracle is the opt-in differential check for P1
// bullet 2: a controlled loopback browse against a real gtk-gnutella
// instance. It is skipped loudly unless GTK_GNUTELLA_BIN points at an
// executable gtk-gnutella binary. A skip is not a pass.
//
// Two facts about gtk-gnutella 1.3.2 shape the setup, both read from its
// source. The upload server treats exactly the request URI "/" as a browse
// host request (uploads.c), while /gnutella/... is routed to the push-proxy
// parser (sockets.c), so the /gnutella/browse/v1 leg is expected to be
// refused. And browse_host_enabled defaults to FALSE, so the config turns it
// on. gtk-gnutella also refuses a second browse from the same IP within an
// hour (BROWSING_THRESH), so each browse runs in a fresh instance.

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jonathanvanherpe/sharza/internal/version"
)

// gtkBrowseSeed is one file placed in the shared directory.
type gtkBrowseSeed struct {
	name string
	size int
}

var gtkBrowseSeeds = []gtkBrowseSeed{
	{name: "sharzabrowse-a.bin", size: 1234},
	{name: "sharzabrowse-b.bin", size: 777},
}

func TestGTK_GnutellaBrowseOracle(t *testing.T) {
	bin := os.Getenv("GTK_GNUTELLA_BIN")
	if bin == "" {
		t.Skip("gtk-gnutella browse oracle unavailable: GTK_GNUTELLA_BIN is not set; skipping (not passing)")
	}
	st, err := os.Stat(bin)
	if err != nil || st.IsDir() || st.Mode()&0111 == 0 {
		t.Skipf("gtk-gnutella browse oracle unavailable: GTK_GNUTELLA_BIN=%q is not an executable file; skipping (not passing)", bin)
	}

	t.Run("BrowseHost", func(t *testing.T) {
		addr := gtkBrowseStart(t, bin)
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()

		// Probe the v1 path directly so the record shows whether BrowseHost's
		// legacy "/" fallback was the leg that answered. A 2xx here would mean
		// gtk-gnutella serves the v1 path, and the fallback was not exercised.
		v1Status := gtkBrowseProbeV1(t, addr)
		t.Logf("/gnutella/browse/v1 status from gtk-gnutella: %d", v1Status)

		body, ct, err := BrowseHost(ctx, nil, addr, 1)
		if err != nil {
			t.Fatalf("BrowseHost: %v", err)
		}
		if ct != "application/x-gnutella-packets" {
			t.Errorf("BrowseHost Content-Type = %q, want application/x-gnutella-packets", ct)
		}
		files, err := readBrowseStream(bytes.NewReader(body))
		if err != nil {
			t.Fatalf("BrowseHost body is not a QUERYHIT stream: %v", err)
		}
		gtkBrowseAssertListed(t, files)
	})

	t.Run("Browse", func(t *testing.T) {
		addr := gtkBrowseStart(t, bin)
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()

		files, err := Browse(ctx, nil, addr)
		if err != nil {
			t.Fatalf("Browse: %v", err)
		}
		gtkBrowseAssertListed(t, files)

		// Record, without asserting, gtk-gnutella's per-IP browse throttle.
		_, err = Browse(ctx, nil, addr)
		t.Logf("second Browse from the same IP (throttle probe): err=%v", err)
	})
}

// gtkBrowseAssertListed checks that every seeded file appears in the browse
// list with its exact size.
func gtkBrowseAssertListed(t *testing.T, files []FileHit) {
	t.Helper()
	got := make(map[string]uint32, len(files))
	for _, f := range files {
		got[f.FileName] = f.FileSize
	}
	for _, s := range gtkBrowseSeeds {
		size, ok := got[s.name]
		if !ok {
			t.Errorf("browse list is missing %q (listed %d files: %v)", s.name, len(files), gtkBrowseNames(files))
			continue
		}
		if size != uint32(s.size) {
			t.Errorf("browse list size for %q = %d, want %d", s.name, size, s.size)
		}
	}
}

func gtkBrowseNames(files []FileHit) []string {
	names := make([]string, 0, len(files))
	for _, f := range files {
		names = append(names, f.FileName)
	}
	return names
}

// gtkBrowseProbeV1 sends one GET to the /gnutella/browse/v1 path, using the
// same headers BrowseHost sends, and returns the status code.
func gtkBrowseProbeV1(t *testing.T, addr string) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("http://%s/gnutella/browse/v1", addr), nil)
	if err != nil {
		t.Fatalf("probe request: %v", err)
	}
	req.Header.Set("User-Agent", version.UserAgent())
	req.Header.Set("Accept", "application/x-gnutella-packets")
	req.Header.Set("Connection", "close")
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("probe /gnutella/browse/v1: %v", err)
	}
	defer resp.Body.Close()
	_, _ = io.CopyN(io.Discard, resp.Body, 4096)
	return resp.StatusCode
}

// gtkBrowseStart seeds a shared directory, starts a --topless gtk-gnutella
// on a free loopback port in an isolated GTK_GNUTELLA_DIR, waits for its
// listener and returns its "ip:port". The instance is killed when t ends.
func gtkBrowseStart(t *testing.T, bin string) string {
	t.Helper()
	configDir := t.TempDir()
	shareDir := filepath.Join(configDir, "share")
	if err := os.MkdirAll(shareDir, 0o755); err != nil {
		t.Fatalf("mkdir share dir: %v", err)
	}
	for _, s := range gtkBrowseSeeds {
		if err := os.WriteFile(filepath.Join(shareDir, s.name), testContent(s.size), 0o644); err != nil {
			t.Fatalf("write seed %s: %v", s.name, err)
		}
	}

	port := gtkBrowseFreePort(t)
	// Loopback-only config. max_ultrapeers = 0 keeps the instance from taking
	// ultrapeer slots, stop_host_get keeps it from fetching hosts, and
	// force_local_ip pins the advertised address to loopback. Keys are
	// config_gnet names ("shared_dirs", not the internal "shared_dirs_paths").
	configPath := filepath.Join(configDir, "config_gnet")
	cfg := fmt.Sprintf("listen_port = %d\nshared_dirs = %q\nonline_mode = TRUE\nstop_host_get = TRUE\nmax_ultrapeers = 0\nconfigured_peermode = 2\ncurrent_peermode = 2\nforce_local_ip = TRUE\nforced_local_ip = \"127.0.0.1\"\nbrowse_host_enabled = TRUE\n", port, shareDir)
	if err := os.WriteFile(configPath, []byte(cfg), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	logPath := filepath.Join(configDir, "gtkg.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatalf("create gtk log: %v", err)
	}
	cmd := exec.Command(bin, "--topless", "--no-supervise", "--no-restart")
	cmd.Env = append(os.Environ(), "GTK_GNUTELLA_DIR="+configDir)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		t.Fatalf("start gtk-gnutella: %v", err)
	}
	t.Cleanup(func() {
		if t.Failed() {
			if b, err := os.ReadFile(logPath); err == nil {
				lines := strings.Split(string(b), "\n")
				if len(lines) > 80 {
					lines = lines[len(lines)-80:]
				}
				t.Logf("gtk-gnutella log tail:\n%s", strings.Join(lines, "\n"))
			}
		}
	})
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
		_ = logFile.Close()
	})

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	deadline := time.Now().Add(15 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
		if err == nil {
			_ = c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("gtk-gnutella did not start listening on %s", addr)
		}
		time.Sleep(250 * time.Millisecond)
	}
	// Give the library scan a moment to index the seeded files. As in the
	// search oracle this is a fixed wait, not a poll: a browse consumes the
	// per-IP throttle, so the test cannot probe readiness with one.
	time.Sleep(5 * time.Second)
	return addr
}

// gtkBrowseFreePort returns a loopback TCP port that was free a moment ago.
func gtkBrowseFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("pick free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}
