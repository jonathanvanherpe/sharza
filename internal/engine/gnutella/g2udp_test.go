// SPDX-License-Identifier: GPL-3.0-or-later

package gnutella

import (
	"context"
	"encoding/binary"
	"net"
	"sync"
	"testing"
	"time"
)

func TestG2UDPRoundTrip(t *testing.T) {
	got := make(chan *G2Packet, 1)
	remoteCh := make(chan net.Addr, 1)

	srv, err := NewG2UDP("127.0.0.1:0", func(remote net.Addr, pkt *G2Packet) {
		remoteCh <- remote
		got <- pkt
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := srv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// client sender
	cli, err := NewG2UDP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	cctx, ccancel := context.WithCancel(context.Background())
	defer ccancel()
	if err := cli.Start(cctx); err != nil {
		t.Fatal(err)
	}

	p := &G2Packet{Type: "PI", Payload: []byte{1, 2, 3, 4}}
	if err := cli.Send(context.Background(), srv.Addr(), p); err != nil {
		t.Fatal(err)
	}

	select {
	case pkt := <-got:
		if pkt.Type != "PI" {
			t.Fatalf("type %q", pkt.Type)
		}
		if !bytesEqual(pkt.Payload, []byte{1, 2, 3, 4}) {
			t.Fatalf("payload mismatch")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for packet")
	}

	_ = remoteCh
}

// g2UDPRecorder starts a G2UDP on loopback and returns it with a channel of
// the packets its handler receives.
func g2UDPRecorder(t *testing.T) (*G2UDP, chan *G2Packet) {
	t.Helper()
	got := make(chan *G2Packet, 8)
	srv, err := NewG2UDP("127.0.0.1:0", func(_ net.Addr, pkt *G2Packet) {
		got <- pkt
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	if err := srv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv, got
}

// rawUDP returns a plain socket aimed at target, so a test controls the exact
// bytes on the wire without going through G2UDP's own encoder.
func rawUDP(t *testing.T, target net.Addr) *net.UDPConn {
	t.Helper()
	conn, err := net.DialUDP("udp", nil, target.(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// TestG2UDPSendFramesGND checks the bytes Send puts on the wire: the GND
// semi-reliable header (tag, flags 0, big-endian sequence number, fragment 1
// of 1) in front of the G2 packet. The receiver is a raw socket, not G2UDP.
func TestG2UDPSendFramesGND(t *testing.T) {
	rx, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer rx.Close()
	cli, err := NewG2UDP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	if err := cli.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	p := &G2Packet{Type: "PI"}
	body, err := EncodeG2Packet(p)
	if err != nil {
		t.Fatal(err)
	}
	var seqs [2]uint16
	for i := range seqs {
		if err := cli.Send(context.Background(), rx.LocalAddr(), p); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 1500)
		_ = rx.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err := rx.ReadFromUDP(buf)
		if err != nil {
			t.Fatal(err)
		}
		dgram := buf[:n]
		if string(dgram[:3]) != "GND" {
			t.Fatalf("tag %q, want GND", dgram[:3])
		}
		if dgram[3] != 0 {
			t.Fatalf("flags %#x, want 0 (unreliable)", dgram[3])
		}
		if dgram[6] != 1 || dgram[7] != 1 {
			t.Fatalf("fragment %d/%d, want 1/1", dgram[6], dgram[7])
		}
		if !bytesEqual(dgram[g2UDPHeaderLen:], body) {
			t.Fatalf("body % x, want % x", dgram[g2UDPHeaderLen:], body)
		}
		seqs[i] = binary.BigEndian.Uint16(dgram[4:6])
	}
	if seqs[0] == seqs[1] {
		t.Fatalf("sequence number repeated (%d); frames must be distinguishable", seqs[0])
	}
}

// TestG2UDPAcceptsGTKPO feeds G2UDP the exact datagram gtk-gnutella 1.3.2-31
// sent back for a keep-alive /PI on the oracle run: GND, flags 0x10, sequence
// 0x5f37, fragment 1 of 1, then the zero-length /PO (control byte 0x08, "PO").
func TestG2UDPAcceptsGTKPO(t *testing.T) {
	srv, got := g2UDPRecorder(t)
	conn := rawUDP(t, srv.Addr())
	gtkPO := []byte{'G', 'N', 'D', 0x10, 0x5f, 0x37, 1, 1, 0x08, 'P', 'O'}
	if _, err := conn.Write(gtkPO); err != nil {
		t.Fatal(err)
	}
	select {
	case pkt := <-got:
		if pkt.Type != "PO" {
			t.Fatalf("type %q, want PO", pkt.Type)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("GND-framed /PO was not delivered")
	}
}

// TestG2UDPDropsUnframedDatagram pins the regression: a bare G2 packet with no
// GND header, which is what the transceiver sent before this fix, must not be
// delivered. A framed sentinel after it proves the listener is still running,
// so the absence is not just a dead socket.
func TestG2UDPDropsUnframedDatagram(t *testing.T) {
	srv, got := g2UDPRecorder(t)
	conn := rawUDP(t, srv.Addr())
	bare, _ := EncodeG2Packet(&G2Packet{Type: "PI"})
	if _, err := conn.Write(bare); err != nil {
		t.Fatal(err)
	}
	sentinel := encodeG2UDPFrame(7, bare)
	if _, err := conn.Write(sentinel); err != nil {
		t.Fatal(err)
	}
	select {
	case pkt := <-got:
		// Loopback keeps order, so the first delivery must be the sentinel.
		if pkt.Type != "PI" {
			t.Fatalf("first delivery %q, want the framed sentinel", pkt.Type)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("framed sentinel not delivered")
	}
	select {
	case pkt := <-got:
		t.Fatalf("unframed datagram delivered as %q", pkt.Type)
	default:
	}
}

// TestG2UDPDropsUnsupportedFrames covers the frame forms this transceiver
// refuses: a fragment of a multi-fragment message, a deflated payload, an
// acknowledgment (count 0), and an unknown critical flag. A framed sentinel
// after them makes the drops observable.
func TestG2UDPDropsUnsupportedFrames(t *testing.T) {
	srv, got := g2UDPRecorder(t)
	conn := rawUDP(t, srv.Addr())
	body, _ := EncodeG2Packet(&G2Packet{Type: "PO"})
	bad := [][]byte{
		{'G', 'N', 'D', 0x00, 0, 1, 1, 2}, // fragment 1 of 2
		{'G', 'N', 'D', 0x01, 0, 1, 1, 1}, // deflated
		{'G', 'N', 'D', 0x00, 0, 1, 0, 0}, // acknowledgment, count 0
		{'G', 'N', 'D', 0x04, 0, 1, 1, 1}, // critical flag 0x04 set
		{'G', 'N', 'A', 0x00, 0, 1, 1, 1}, // another tag (GTA), not G2
	}
	for _, b := range bad {
		if _, err := conn.Write(append(b, body...)); err != nil {
			t.Fatal(err)
		}
	}
	sentinel := encodeG2UDPFrame(9, []byte{0x08, 'P', 'I'})
	if _, err := conn.Write(sentinel); err != nil {
		t.Fatal(err)
	}
	select {
	case pkt := <-got:
		if pkt.Type != "PI" {
			t.Fatalf("delivered %q; an unsupported frame got through before the sentinel", pkt.Type)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("sentinel not delivered")
	}
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestG2UDPMalformedDatagram(t *testing.T) {
	called := make(chan struct{}, 1)
	srv, err := NewG2UDP("127.0.0.1:0", func(remote net.Addr, pkt *G2Packet) {
		select {
		case called <- struct{}{}:
		default:
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := srv.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// send garbage directly via a raw UDP socket
	conn, err := net.DialUDP("udp", nil, srv.Addr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte{0x00, 0xFF, 0x00}); err != nil {
		t.Fatal(err)
	}

	// wait a bit; handler should not be called
	select {
	case <-called:
		t.Fatal("handler called for malformed datagram")
	case <-time.After(300 * time.Millisecond):
	}
}

func TestG2UDPContextShutdown(t *testing.T) {
	srv, err := NewG2UDP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Run(ctx) }()
	// ensure bound
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("shutdown did not complete")
	}
	srv.Close()
}

func TestG2UDPStructLiteral(t *testing.T) {
	var received sync.Mutex
	var got *G2Packet
	h := func(remote net.Addr, pkt *G2Packet) {
		received.Lock()
		got = pkt
		received.Unlock()
	}
	u := &G2UDP{BindAddr: "127.0.0.1:0", Handler: h}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := u.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer u.Close()

	cli, _ := NewG2UDP("127.0.0.1:0")
	defer cli.Close()
	cctx, ccancel := context.WithCancel(context.Background())
	defer ccancel()
	cli.Start(cctx)

	p := &G2Packet{Type: "X", Payload: []byte("hi")}
	if err := cli.Send(context.Background(), u.Addr(), p); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		received.Lock()
		ok := got != nil
		received.Unlock()
		if ok {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	received.Lock()
	defer received.Unlock()
	if got == nil || got.Type != "X" {
		t.Fatal("packet not received via struct literal")
	}
}
