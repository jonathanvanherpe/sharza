// SPDX-License-Identifier: GPL-3.0-or-later

package supervisor

// TestGTK_GnutellaJob is the job-level oracle for the P1 Gnutella job feed. It
// runs the product path end to end against a real gtk-gnutella ultrapeer:
//
//	sharzad --role=supervisor  (real UDS, real store)
//	  └─ sharzad --role=g2     (real Gnutella engine + jobfeed, over RPC)
//	       └─ gtk-gnutella      (real ultrapeer sharing the file)
//
// The job is added over RPC with a gnutella:// URI that points at the gtk
// ultrapeer. Nothing is configured as a peer: the feed dials the job's source.
// It skips loudly unless GTK_GNUTELLA_BIN points at an executable gtk-gnutella
// binary. A skip is not a pass.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jonathanvanherpe/sharza/internal/config"
	"github.com/jonathanvanherpe/sharza/internal/role"
	"github.com/jonathanvanherpe/sharza/internal/rpc"
	"github.com/jonathanvanherpe/sharza/internal/store"
)

// gtkJobFileName is the name the job names and gtk-gnutella shares. The feed
// searches for this exact name and takes the hit whose name and size match.
const gtkJobFileName = "sharzajob-oracle.bin"

// gtkJobContent is deterministic, not repeated bytes, so a short or shifted
// download cannot match by accident.
func gtkJobContent(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte((i*31 + i/251) % 251)
	}
	return b
}

// startGTKUltrapeer runs gtk-gnutella as a loopback ultrapeer that shares name
// with content, and returns its listen address and pid. The launch mirrors
// TestGTK_GnutellaOracle (internal/engine/gnutella), which cannot be imported
// from here because its helpers are test-only to that package.
func startGTKUltrapeer(t *testing.T, bin, name string, content []byte) (addr string, pid int) {
	t.Helper()
	return startGTKSharer(t, bin, "", map[string][]byte{name: content})
}

// startGTKSharer is startGTKUltrapeer for any number of shared files, with
// extraCfg appended to the gtk config (for example an upload throttle). Each
// name maps to its content.
func startGTKSharer(t *testing.T, bin, extraCfg string, files map[string][]byte) (addr string, pid int) {
	t.Helper()
	port := freePort(t)

	// Isolated config and share dirs, so the oracle never touches the swarm.
	configDir := t.TempDir()
	shareDir := filepath.Join(configDir, "share")
	if err := os.MkdirAll(shareDir, 0o755); err != nil {
		t.Fatalf("mkdir share dir: %v", err)
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(shareDir, name), content, 0o644); err != nil {
			t.Fatalf("write seed file: %v", err)
		}
	}

	// Loopback only, no bootstrap (stop_host_get), advertised address forced to
	// loopback so the hit points back at this host. configured_peermode 2 makes
	// it an ultrapeer: gtk refuses a leaf peer in its default mode.
	cfg := fmt.Sprintf("listen_port = %d\nshared_dirs = %q\nonline_mode = TRUE\nstop_host_get = TRUE\nconfigured_peermode = 2\ncurrent_peermode = 2\nforce_local_ip = TRUE\nforced_local_ip = \"127.0.0.1\"\n", port, shareDir) + extraCfg
	if err := os.WriteFile(filepath.Join(configDir, "config_gnet"), []byte(cfg), 0o644); err != nil {
		t.Fatalf("write gtk config: %v", err)
	}

	logFile, err := os.Create(filepath.Join(configDir, "gtkg.log"))
	if err != nil {
		t.Fatalf("create gtk log: %v", err)
	}
	cmd := exec.Command(bin, "--topless", "--no-supervise", "--no-restart")
	cmd.Env = append(os.Environ(), "GTK_GNUTELLA_DIR="+configDir)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		t.Fatalf("start gtk-gnutella: %v", err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
		_ = logFile.Close()
		if t.Failed() {
			if b, err := os.ReadFile(filepath.Join(configDir, "gtkg.log")); err == nil {
				t.Logf("gtk-gnutella pid %d log:\n%s", cmd.Process.Pid, b)
			}
		}
	})

	addr = fmt.Sprintf("127.0.0.1:%d", port)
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
	// The library scan indexes the seeded file after the listener is up.
	time.Sleep(5 * time.Second)
	t.Logf("gtk-gnutella pid %d listening on %s, sharing %d file(s)", cmd.Process.Pid, addr, len(files))
	return addr, cmd.Process.Pid
}

// startGnutellaSupervisor runs a real supervisor with one g2 worker, the
// Gnutella engine on loopback, and the job feed. It returns the control socket
// and the download directory the feed writes to.
func startGnutellaSupervisor(t *testing.T) (sock, dlDir string) {
	t.Helper()
	bin := buildDaemon(t)

	dir := t.TempDir()
	dlDir = filepath.Join(dir, "downloads")
	sock = filepath.Join(dir, cfgSocketName)
	cfg := config.Config{
		StateDir:        dir,
		SocketPath:      sock,
		DownloadDir:     dlDir,
		WebListen:       fmt.Sprintf("127.0.0.1:%d", freePort(t)),
		WorkerRoles:     []role.Role{role.G2},
		GnutellaEnabled: true,
		// Loopback listener on an ephemeral port: the default 0.0.0.0:6346
		// would collide with the gtk instance and be reachable from the LAN.
		GnutellaListen: "127.0.0.1:0",
		// No GnutellaPeers and no GnutellaCaches: the only Gnutella source is
		// the job's own URI, so the feed's AddPeer is what reaches gtk.
	}
	body, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatalf("encode config: %v", err)
	}
	cfgPath := filepath.Join(dir, "sharza.json")
	if err := os.WriteFile(cfgPath, append(body, '\n'), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	log := &syncBuffer{}
	cmd := exec.Command(bin, "--role=supervisor", "--config="+cfgPath)
	cmd.Stdout = log
	cmd.Stderr = log
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start supervisor: %v", err)
	}
	d := &daemon{cmd: cmd, log: log, sock: sock, waitDone: make(chan struct{})}
	go d.reap()
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("supervisor pid %d log:\n%s", cmd.Process.Pid, log.String())
		}
	})
	t.Cleanup(func() { d.killGroup(t) })

	deadline := time.Now().Add(20 * time.Second)
	for {
		if _, err := fetchStatus(sock); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("supervisor socket %s never answered\n%s", sock, log.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	return sock, dlDir
}

// socketCall makes one RPC call to the supervisor's control socket.
func socketCall(t *testing.T, sock, method string, params, out any) error {
	t.Helper()
	c, err := rpc.Dial(sock, 2*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return c.Call(ctx, method, params, out)
}

func TestGTK_GnutellaJob(t *testing.T) {
	bin := os.Getenv("GTK_GNUTELLA_BIN")
	if bin == "" {
		t.Skip("gtk-gnutella job oracle unavailable: GTK_GNUTELLA_BIN is not set; skipping (not passing)")
	}
	st, err := os.Stat(bin)
	if err != nil || st.IsDir() || st.Mode()&0o111 == 0 {
		t.Skipf("gtk-gnutella job oracle unavailable: GTK_GNUTELLA_BIN=%q is not an executable file; skipping (not passing)", bin)
	}

	content := gtkJobContent(64 << 10)
	gtkAddr, gtkPID := startGTKUltrapeer(t, bin, gtkJobFileName, content)

	sock, dlDir := startGnutellaSupervisor(t)

	var added AddJobReply
	if err := socketCall(t, sock, rpc.MethodJobsAdd, AddJobParams{
		Name: gtkJobFileName,
		Size: int64(len(content)),
		URIs: []string{"gnutella://" + gtkAddr + "/" + gtkJobFileName},
	}, &added); err != nil {
		t.Fatalf("add job: %v", err)
	}
	id := added.Job.ID
	if added.Job.State != store.StateQueued {
		t.Fatalf("added job state = %q, want queued", added.Job.State)
	}
	t.Logf("job %s added queued: gnutella://%s/%s (%d bytes)", id, gtkAddr, gtkJobFileName, len(content))

	// Sample the listed state so the transitions the supervisor stored are
	// recorded. A fast transfer can pass through running between samples; the
	// running report itself is checked from the worker log below.
	var seen []store.State
	var final JobView
	deadline := time.Now().Add(3 * time.Minute)
	for {
		var list []JobView
		if err := socketCall(t, sock, rpc.MethodJobsList, nil, &list); err != nil {
			t.Fatalf("list jobs: %v", err)
		}
		for _, j := range list {
			if j.ID != id {
				continue
			}
			if len(seen) == 0 || seen[len(seen)-1] != j.State {
				seen = append(seen, j.State)
			}
			if j.State == store.StateCompleted || j.State == store.StateFailed {
				final = j
			}
		}
		if final.ID != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("job %s stayed %v before completing", id, seen)
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Logf("job %s states observed by the supervisor: %v", id, seen)

	if final.State != store.StateCompleted {
		t.Fatalf("job %s ended %q: %s", id, final.State, final.Error)
	}
	if final.Complete != int64(len(content)) {
		t.Errorf("complete = %d, want %d", final.Complete, len(content))
	}

	// The worker log proves the running report was accepted: the feed writes
	// "downloading" only after Report(running) returns nil, and the log names
	// the source the QUERYHIT came from.
	var logTail LogsTailReply
	if err := socketCall(t, sock, rpc.MethodLogsTail, LogsTailParams{Limit: 1000}, &logTail); err != nil {
		t.Fatalf("logs tail: %v", err)
	}
	var downloading, completedLine string
	for _, line := range logTail.Lines {
		if strings.Contains(line, "job "+id+": downloading") {
			downloading = line
		}
		if strings.Contains(line, "job "+id+": completed") {
			completedLine = line
		}
	}
	if downloading == "" {
		t.Errorf("no worker log line shows the job was downloading (running report not accepted?)\nlog:\n%s",
			strings.Join(logTail.Lines, "\n"))
	} else {
		t.Logf("QUERYHIT and transfer: %s", downloading)
	}
	if completedLine == "" {
		t.Errorf("no worker log line shows the job completed")
	} else {
		t.Logf("worker: %s", completedLine)
	}
	t.Logf("gtk-gnutella pid %d served the transfer", gtkPID)

	// Bytes on disk equal the seed, not just the size the store reports.
	got, err := os.ReadFile(filepath.Join(dlDir, gtkJobFileName))
	if err != nil {
		t.Fatalf("read downloaded file: %v", err)
	}
	if !bytes.Equal(got, content) {
		t.Errorf("downloaded file is %d bytes, does not match the %d-byte seed", len(got), len(content))
	}

	// A Gnutella-only job has no content hash, so it is never verified, even
	// after it completes. Check the stored flag and the listed state.
	if final.Verified {
		t.Error("a Gnutella-only job was stored as verified after completing")
	}
	var list []JobView
	if err := socketCall(t, sock, rpc.MethodJobsList, nil, &list); err != nil {
		t.Fatalf("list jobs: %v", err)
	}
	if len(list) != 1 || list[0].Verification != VerificationUnverified {
		t.Errorf("listed job after completion = %+v, want one unverified job", list)
	}
}
