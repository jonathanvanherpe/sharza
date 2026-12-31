// SPDX-License-Identifier: GPL-3.0-or-later

package gnutella

// TestGTK_Gnutella2Oracle is the opt-in differential check for the G2 leg of
// P1: a Gnutella2 UDP exchange against a real gtk-gnutella instance running in
// G2 mode on loopback. It is skipped loudly unless GTK_GNUTELLA_BIN points at
// an executable gtk-gnutella binary. A skip is not a pass.
//
// The G2 leg exercised here is a keep-alive round trip over the G2 UDP
// transport: Sharza sends a bare /PI (no children) inside gtk's semi-reliable
// "GND" framing, and gtk answers with a /PO. The answer is only given to a
// G2 node, so gtk is started with enable_g2 and max_g2_hubs set, and a
// datagram that is not in GND framing is dropped by gtk's udp_received(), so a
// PO coming back proves both the framing and the codec.
//
// What this does NOT exercise, and why (checked against gtk-gnutella
// 1.3.2-31 source, src/core/g2/node.c):
//   - KHLR/KHLA: this build has no KHLR handler (only an unsolicited KHL is
//     consumed), so a KHL round trip cannot be had from gtk as a responder.
//   - Query/hit: Q2 arriving over UDP is dropped ("coming from UDP"); a QH2
//     needs a G2 TCP link, which Sharza does not speak.
//   - Whole-file transfer: a G2 hit is the only way to name a G2 source, so it
//     is blocked by the same missing TCP link.
//   - G2 TCP link (the second leg of this test): gtk-gnutella 1.3.2-31 refuses
//     a leaf CONNECT with "403 Need a G2 Hub". Sharza's connectG2 sends
//     X-Hub: False, and nodes.c clears the X-Hub field on "false" before its
//     "Need a G2 Hub" test, which has no config switch. A raw CONNECT with
//     X-Hub: True gets 200 OK from the same gtk, so the refusal needs Sharza
//     to advertise G2 hub capability. That is a handshake change and a
//     maintainer decision, so this leg is left failing rather than skipped.
// Those legs remain open; see docs/handoff.md.

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// gtkG2Port is distinct from the ports used by the other gtk oracles.
const gtkG2Port = 6376

func TestGTK_Gnutella2Oracle(t *testing.T) {
	bin := os.Getenv("GTK_GNUTELLA_BIN")
	if bin == "" {
		t.Skip("gtk-gnutella G2 oracle unavailable: GTK_GNUTELLA_BIN is not set; skipping (not passing)")
	}
	st, err := os.Stat(bin)
	if err != nil || st.IsDir() || st.Mode()&0111 == 0 {
		t.Skipf("gtk-gnutella G2 oracle unavailable: GTK_GNUTELLA_BIN=%q is not an executable file; skipping (not passing)", bin)
	}

	// Isolated config dir: gtk never touches a public swarm. stop_host_get
	// keeps every host-cache and G2 hub dial path closed, and force_local_ip
	// pins the advertised address to loopback.
	configDir := t.TempDir()
	shareDir := filepath.Join(configDir, "share")
	if err := os.MkdirAll(shareDir, 0o755); err != nil {
		t.Fatalf("mkdir share dir: %v", err)
	}
	configPath := filepath.Join(configDir, "config_gnet")
	cfg := fmt.Sprintf("listen_port = %d\nshared_dirs = %q\nonline_mode = TRUE\nstop_host_get = TRUE\nconfigured_peermode = 2\ncurrent_peermode = 2\nforce_local_ip = TRUE\nforced_local_ip = \"127.0.0.1\"\nenable_udp = TRUE\nenable_g2 = TRUE\nmax_g2_hubs = 1\n", gtkG2Port, shareDir)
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

	// Wait for the TCP listener; the UDP listener comes up with it.
	deadline := time.Now().Add(15 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", gtkG2Port), 500*time.Millisecond)
		if err == nil {
			_ = c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("gtk-gnutella did not start listening on %d", gtkG2Port)
		}
		time.Sleep(250 * time.Millisecond)
	}

	// Sharza's side of the exchange: a G2 UDP transceiver on loopback.
	replies := make(chan *G2Packet, 4)
	replyFrom := make(chan net.Addr, 4)
	cli, err := NewG2UDP("127.0.0.1:0", func(remote net.Addr, pkt *G2Packet) {
		// Never block the receive loop: the test stops reading once it has a PO.
		select {
		case replyFrom <- remote:
		default:
			return
		}
		select {
		case replies <- pkt:
		default:
		}
	})
	if err != nil {
		t.Fatalf("NewG2UDP: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if err := cli.Start(ctx); err != nil {
		t.Fatalf("start G2UDP: %v", err)
	}
	defer cli.Close()

	target := fmt.Sprintf("127.0.0.1:%d", gtkG2Port)
	ping := &G2Packet{Type: "PI"}

	// The first PI can land before gtk has its UDP listener and G2 node
	// state up, so it is re-sent until a PO arrives or the deadline passes.
	// Only a PO from gtk counts as the answer.
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	var got *G2Packet
	var from net.Addr
	noPO := func() {
		t.Fatalf("no /PO from gtk-gnutella on %s within the deadline (G2 UDP leg)\n--- gtk log ---\n%s", target, readFileTail(logFile.Name(), 4096))
	}
	for got == nil {
		if err := cli.Send(ctx, target, ping); err != nil {
			if ctx.Err() != nil {
				noPO()
			}
			t.Fatalf("send /PI to gtk: %v", err)
		}
		select {
		case <-ctx.Done():
			noPO()
		case pkt := <-replies:
			got = pkt
			from = <-replyFrom
		case <-tick.C:
		}
	}

	if got.Type != "PO" {
		t.Fatalf("reply type = %q, want PO", got.Type)
	}
	ua, ok := from.(*net.UDPAddr)
	if !ok || ua.Port != gtkG2Port || !ua.IP.IsLoopback() {
		t.Fatalf("PO came from %v, want loopback:%d", from, gtkG2Port)
	}

	// The G2 TCP leg, on the same gtk instance: a CONNECT that names
	// application/x-gnutella2 must be answered as a G2 link, and a /PI on
	// that link must come back as a /PO from gtk over TCP.
	// The engine runs with a loopback listener, as the daemon does, so the
	// CONNECT carries a Listen-IP that gtk-gnutella can parse.
	eng := New()
	runCtx, runCancel := context.WithCancel(context.Background())
	defer runCancel()
	go func() { _ = eng.Run(runCtx, Options{Listen: "127.0.0.1:0"}) }()
	select {
	case <-eng.Ready():
	case <-time.After(10 * time.Second):
		t.Fatal("engine did not bind its listener for the G2 TCP leg")
	}
	tcpCtx, tcpCancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer tcpCancel()
	link, err := eng.DialG2(tcpCtx, target)
	if err != nil {
		t.Fatalf("G2 TCP link to gtk-gnutella on %s: %v\n--- gtk log ---\n%s", target, err, readFileTail(logFile.Name(), 4096))
	}
	defer link.Close()
	tcpPO, err := link.Ping(tcpCtx)
	if err != nil {
		t.Fatalf("no /PO from gtk-gnutella over the G2 TCP link: %v\n--- gtk log ---\n%s", err, readFileTail(logFile.Name(), 4096))
	}
	if tcpPO.Type != "PO" {
		t.Fatalf("G2 TCP reply type = %q, want PO", tcpPO.Type)
	}
	if ta, ok := link.p.conn.RemoteAddr().(*net.TCPAddr); !ok || ta.Port != gtkG2Port || !ta.IP.IsLoopback() {
		t.Fatalf("G2 TCP link peer = %v, want loopback:%d", link.p.conn.RemoteAddr(), gtkG2Port)
	}
}

// readFileTail returns up to n bytes from the end of path, for failure output.
func readFileTail(path string, n int) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return fmt.Sprintf("(log unreadable: %v)", err)
	}
	if len(b) > n {
		b = b[len(b)-n:]
	}
	return string(b)
}
