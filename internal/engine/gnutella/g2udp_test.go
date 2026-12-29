// SPDX-License-Identifier: GPL-3.0-or-later

package gnutella

import (
	"bytes"
	"compress/zlib"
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
// still refuses: a deflate flag on a body with no zlib header, an
// acknowledgment (count 0), an unknown critical flag, and another tag.
// Deflated frames with a valid zlib header are inflated and delivered; see
// TestG2UDPDeliversDeflatedSingleFragment. Multi-fragment frames are
// reassembled and are not in this list. A framed sentinel after them makes
// the drops observable.
func TestG2UDPDropsUnsupportedFrames(t *testing.T) {
	srv, got := g2UDPRecorder(t)
	conn := rawUDP(t, srv.Addr())
	body, _ := EncodeG2Packet(&G2Packet{Type: "PO"})
	bad := [][]byte{
		{'G', 'N', 'D', 0x01, 0, 1, 1, 1}, // deflate flag, but the body is not zlib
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

// g2FragmentFrames encodes pkt and splits its body into n GND fragments that
// share one sequence number. The fragments are returned in part order.
func g2FragmentFrames(t *testing.T, pkt *G2Packet, seq uint16, n int) [][]byte {
	t.Helper()
	body, err := EncodeG2Packet(pkt)
	if err != nil {
		t.Fatal(err)
	}
	size := (len(body) + n - 1) / n
	frames := make([][]byte, 0, n)
	for i := 0; i < n; i++ {
		lo, hi := i*size, (i+1)*size
		if hi > len(body) {
			hi = len(body)
		}
		frame := []byte{'G', 'N', 'D', 0x00, 0, 0, byte(i + 1), byte(n)}
		binary.BigEndian.PutUint16(frame[4:6], seq)
		frames = append(frames, append(frame, body[lo:hi]...))
	}
	return frames
}

// reassembleAll feeds frames to a fresh reassembler at time at, in the given
// order, and returns the body of the first message it completes, if any.
func reassembleAll(t *testing.T, re *g2UDPReassembler, remote string, at time.Time, frames [][]byte) ([]byte, bool) {
	t.Helper()
	for _, raw := range frames {
		f, err := parseG2UDPFrame(raw)
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if body, ok := re.add(remote, at, f); ok {
			return body, true
		}
	}
	return nil, false
}

// bigG2Packet is large enough that a 3-way split is not trivial.
func bigG2Packet() *G2Packet {
	payload := make([]byte, 3000)
	for i := range payload {
		payload[i] = byte(i * 7)
	}
	return &G2Packet{Type: "PO", Payload: payload}
}

func TestG2ReassemblyInOrder(t *testing.T) {
	pkt := bigG2Packet()
	want, _ := EncodeG2Packet(pkt)
	re := newG2UDPReassembler()
	body, ok := reassembleAll(t, re, "a", time.Unix(0, 0), g2FragmentFrames(t, pkt, 42, 3))
	if !ok {
		t.Fatal("in-order fragments did not complete")
	}
	if !bytesEqual(body, want) {
		t.Fatalf("reassembled body differs from the encoded packet")
	}
	if len(re.pending) != 0 {
		t.Fatalf("%d partials left after completion", len(re.pending))
	}
}

func TestG2ReassemblyOutOfOrder(t *testing.T) {
	pkt := bigG2Packet()
	want, _ := EncodeG2Packet(pkt)
	frames := g2FragmentFrames(t, pkt, 42, 3)
	re := newG2UDPReassembler()
	// Part 3, then part 1, then part 2: completion must wait for the last one.
	body, ok := reassembleAll(t, re, "a", time.Unix(0, 0), [][]byte{frames[2], frames[0], frames[1]})
	if !ok {
		t.Fatal("out-of-order fragments did not complete")
	}
	if !bytesEqual(body, want) {
		t.Fatal("out-of-order reassembly produced the wrong bytes")
	}
}

func TestG2ReassemblyDuplicateFragment(t *testing.T) {
	pkt := bigG2Packet()
	want, _ := EncodeG2Packet(pkt)
	frames := g2FragmentFrames(t, pkt, 42, 3)
	re := newG2UDPReassembler()
	at := time.Unix(0, 0)
	// Part 1 twice and part 2 twice must not complete the message early, and
	// a repeat must not double its bytes.
	if _, ok := reassembleAll(t, re, "a", at, [][]byte{frames[0], frames[0], frames[1], frames[1]}); ok {
		t.Fatal("duplicate fragments completed a message with part 3 still missing")
	}
	body, ok := reassembleAll(t, re, "a", at, [][]byte{frames[2]})
	if !ok {
		t.Fatal("message did not complete after the missing part arrived")
	}
	if !bytesEqual(body, want) {
		t.Fatal("duplicate fragment corrupted the reassembled body")
	}
}

// TestG2ReassemblyMissingFragmentExpires pins the timeout: parts 1 and 2 arrive,
// part 3 is late. Before the timeout, part 3 completes the message. At or
// after it, the partial is gone, so part 3 alone completes nothing.
func TestG2ReassemblyMissingFragmentExpires(t *testing.T) {
	pkt := bigG2Packet()
	want, _ := EncodeG2Packet(pkt)
	frames := g2FragmentFrames(t, pkt, 42, 3)
	t0 := time.Unix(1000, 0)

	t.Run("in time", func(t *testing.T) {
		re := newG2UDPReassembler()
		reassembleAll(t, re, "a", t0, frames[:2])
		body, ok := reassembleAll(t, re, "a", t0.Add(re.timeout-time.Nanosecond), frames[2:])
		if !ok || !bytesEqual(body, want) {
			t.Fatal("late fragment inside the timeout did not complete the message")
		}
	})

	t.Run("expired", func(t *testing.T) {
		re := newG2UDPReassembler()
		reassembleAll(t, re, "a", t0, frames[:2])
		if _, ok := reassembleAll(t, re, "a", t0.Add(re.timeout), frames[2:]); ok {
			t.Fatal("message completed after its missing fragment timed out")
		}
		if len(re.pending) != 1 {
			t.Fatalf("pending %d, want 1 (only the new partial for part 3)", len(re.pending))
		}
	})
}

// TestG2ReassemblyRejectsBadHeaders covers a fragment count of 0 and a part
// index of 0 or above the count. The parser refuses them, and so does the
// stateless single-fragment path that khl.go uses, which also refuses real
// multi-fragment frames.
func TestG2ReassemblyRejectsBadHeaders(t *testing.T) {
	body := []byte{0x08, 'P', 'O'}
	cases := []struct {
		name string
		hdr  []byte
	}{
		{"count 0 (acknowledgment)", []byte{'G', 'N', 'D', 0x00, 0, 1, 1, 0}},
		{"count 0, part 0", []byte{'G', 'N', 'D', 0x00, 0, 1, 0, 0}},
		{"part 0 of 2", []byte{'G', 'N', 'D', 0x00, 0, 1, 0, 2}},
		{"part 3 of 2", []byte{'G', 'N', 'D', 0x00, 0, 1, 3, 2}},
		{"part 255 of 1", []byte{'G', 'N', 'D', 0x00, 0, 1, 255, 1}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dgram := append(append([]byte(nil), c.hdr...), body...)
			if _, err := parseG2UDPFrame(dgram); err == nil {
				t.Fatal("parser accepted the header")
			}
		})
	}
	if _, err := decodeG2UDPFrame(append([]byte{'G', 'N', 'D', 0x00, 0, 1, 1, 2}, body...)); err == nil {
		t.Fatal("single-fragment path accepted a 2-part frame")
	}
}

// TestG2ReassemblyCountMismatch: a fragment whose count disagrees with the
// message already being joined is dropped. The message can still complete from
// its consistent fragments.
func TestG2ReassemblyCountMismatch(t *testing.T) {
	pkt := bigG2Packet()
	want, _ := EncodeG2Packet(pkt)
	frames := g2FragmentFrames(t, pkt, 42, 3)
	bogus := append([]byte{'G', 'N', 'D', 0x00, 0, 0, 2, 4}, 'x', 'y')
	binary.BigEndian.PutUint16(bogus[4:6], 42)
	re := newG2UDPReassembler()
	at := time.Unix(0, 0)
	if _, ok := reassembleAll(t, re, "a", at, [][]byte{frames[0], bogus, frames[1]}); ok {
		t.Fatal("mismatched fragment count completed a message")
	}
	body, ok := reassembleAll(t, re, "a", at, [][]byte{frames[2]})
	if !ok || !bytesEqual(body, want) {
		t.Fatal("consistent fragments did not complete after a mismatched one")
	}
}

// TestG2ReassemblyKeysBySender: two peers that use the same sequence number
// must not have their fragments joined together.
func TestG2ReassemblyKeysBySender(t *testing.T) {
	pkt := bigG2Packet()
	want, _ := EncodeG2Packet(pkt)
	frames := g2FragmentFrames(t, pkt, 42, 3)
	re := newG2UDPReassembler()
	at := time.Unix(0, 0)
	if _, ok := reassembleAll(t, re, "a", at, frames[:2]); ok {
		t.Fatal("unexpected completion")
	}
	if _, ok := reassembleAll(t, re, "b", at, frames[2:]); ok {
		t.Fatal("fragment from a second sender completed the first sender's message")
	}
	body, ok := reassembleAll(t, re, "a", at, frames[2:])
	if !ok || !bytesEqual(body, want) {
		t.Fatal("first sender's message did not complete")
	}
}

// TestG2ReassemblyBounds: the number of held messages and the size of one
// message are both capped, so the buffer cannot grow without limit.
func TestG2ReassemblyBounds(t *testing.T) {
	at := time.Unix(0, 0)

	t.Run("pending count", func(t *testing.T) {
		re := newG2UDPReassembler()
		// Start more messages than the cap, each with only part 1 of 2.
		for seq := 0; seq < re.maxPending+10; seq++ {
			f, err := parseG2UDPFrame([]byte{'G', 'N', 'D', 0x00, byte(seq >> 8), byte(seq), 1, 2, 0x08, 'P', 'O'})
			if err != nil {
				t.Fatal(err)
			}
			re.add("a", at, f)
		}
		if len(re.pending) > re.maxPending {
			t.Fatalf("pending %d exceeds cap %d", len(re.pending), re.maxPending)
		}
	})

	t.Run("message size", func(t *testing.T) {
		re := newG2UDPReassembler()
		chunk := make([]byte, re.maxMessage/2+1)
		f1 := g2UDPFrame{seq: 1, part: 1, count: 2, body: chunk}
		f2 := g2UDPFrame{seq: 1, part: 2, count: 2, body: chunk}
		if _, ok := re.add("a", at, f1); ok {
			t.Fatal("unexpected completion")
		}
		if _, ok := re.add("a", at, f2); ok {
			t.Fatal("oversized message completed")
		}
		if len(re.pending) != 0 {
			t.Fatal("oversized message left a partial behind")
		}
	})
}

// TestG2UDPReassemblesOutOfOrderFragments is the end-to-end leg: a real packet
// split into three fragments, sent over UDP out of order with a duplicate, is
// delivered exactly once with the right payload.
func TestG2UDPReassemblesOutOfOrderFragments(t *testing.T) {
	srv, got := g2UDPRecorder(t)
	conn := rawUDP(t, srv.Addr())
	pkt := bigG2Packet()
	frames := g2FragmentFrames(t, pkt, 77, 3)
	for _, f := range [][]byte{frames[2], frames[0], frames[0], frames[1]} {
		if _, err := conn.Write(f); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case p := <-got:
		if p.Type != "PO" || !bytesEqual(p.Payload, pkt.Payload) {
			t.Fatalf("delivered type %q, payload len %d; want PO with %d bytes", p.Type, len(p.Payload), len(pkt.Payload))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("reassembled message was not delivered")
	}
	select {
	case p := <-got:
		t.Fatalf("message delivered twice (%q)", p.Type)
	case <-time.After(150 * time.Millisecond):
	}
}

// TestG2UDPDropsBadFragmentHeaders sends a count-0 and an out-of-range part
// over UDP, then a framed sentinel. Neither bad frame may be delivered.
func TestG2UDPDropsBadFragmentHeaders(t *testing.T) {
	srv, got := g2UDPRecorder(t)
	conn := rawUDP(t, srv.Addr())
	body, _ := EncodeG2Packet(&G2Packet{Type: "PO"})
	for _, hdr := range [][]byte{
		{'G', 'N', 'D', 0x00, 0, 1, 1, 0}, // count 0
		{'G', 'N', 'D', 0x00, 0, 2, 3, 2}, // part 3 of 2
	} {
		if _, err := conn.Write(append(hdr, body...)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := conn.Write(encodeG2UDPFrame(9, []byte{0x08, 'P', 'I'})); err != nil {
		t.Fatal(err)
	}
	select {
	case pkt := <-got:
		if pkt.Type != "PI" {
			t.Fatalf("delivered %q; a bad fragment header got through", pkt.Type)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("sentinel not delivered")
	}
}

// withACKMe returns a copy of frame with the ACKME flag (0x02) set, which is
// what a reliable sender puts in the flags byte.
func withACKMe(frame []byte) []byte {
	out := append([]byte(nil), frame...)
	out[3] |= g2UDPFlagAckMe
	return out
}

// readG2UDPAck reads one datagram from conn and fails unless it is an
// acknowledgment (GND, count 0). It returns the header fields it checks.
func readG2UDPAck(t *testing.T, conn *net.UDPConn, wait time.Duration) (seq uint16, part uint8) {
	t.Helper()
	buf := make([]byte, 1500)
	_ = conn.SetReadDeadline(time.Now().Add(wait))
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("expected an ACK: %v", err)
	}
	if n != g2UDPHeaderLen {
		t.Fatalf("ACK is %d bytes, want %d (header only)", n, g2UDPHeaderLen)
	}
	if string(buf[:3]) != g2UDPTag {
		t.Fatalf("ACK tag %q, want GND", buf[:3])
	}
	if buf[3] != 0 {
		t.Fatalf("ACK flags %#x, want 0", buf[3])
	}
	if buf[7] != 0 {
		t.Fatalf("ACK count %d, want 0 (acknowledgment marker)", buf[7])
	}
	return binary.BigEndian.Uint16(buf[4:6]), buf[6]
}

// expectNoG2UDPAck asserts that nothing arrives on conn within wait.
func expectNoG2UDPAck(t *testing.T, conn *net.UDPConn, wait time.Duration) {
	t.Helper()
	buf := make([]byte, 1500)
	_ = conn.SetReadDeadline(time.Now().Add(wait))
	if n, err := conn.Read(buf); err == nil {
		t.Fatalf("unexpected %d-byte datagram % x; want no ACK", n, buf[:n])
	}
}

// TestG2UDPAcksReliableFrame sends one ACKME frame and checks the single ACK
// that comes back: same sequence number, same part, count 0. The packet must
// still be delivered.
func TestG2UDPAcksReliableFrame(t *testing.T) {
	srv, got := g2UDPRecorder(t)
	conn := rawUDP(t, srv.Addr())
	frame := withACKMe(encodeG2UDPFrame(0x1234, mustEncodeG2(t, &G2Packet{Type: "PI"})))
	if _, err := conn.Write(frame); err != nil {
		t.Fatal(err)
	}
	seq, part := readG2UDPAck(t, conn, 2*time.Second)
	if seq != 0x1234 {
		t.Fatalf("ACK sequence %#x, want 0x1234", seq)
	}
	if part != 1 {
		t.Fatalf("ACK part %d, want 1", part)
	}
	expectNoG2UDPAck(t, conn, 150*time.Millisecond)
	select {
	case pkt := <-got:
		if pkt.Type != "PI" {
			t.Fatalf("delivered %q, want PI", pkt.Type)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("reliable frame was not delivered")
	}
}

// TestG2UDPAcksEachReliableFragment sends the three fragments of one message,
// all ACKME, out of order. Each fragment gets exactly one ACK that echoes its
// own wire part under the shared sequence number, and the message is still
// reassembled.
func TestG2UDPAcksEachReliableFragment(t *testing.T) {
	srv, got := g2UDPRecorder(t)
	conn := rawUDP(t, srv.Addr())
	pkt := bigG2Packet()
	frames := g2FragmentFrames(t, pkt, 77, 3)
	for _, idx := range []int{2, 0, 1} {
		if _, err := conn.Write(withACKMe(frames[idx])); err != nil {
			t.Fatal(err)
		}
		seq, part := readG2UDPAck(t, conn, 2*time.Second)
		if seq != 77 {
			t.Fatalf("ACK sequence %d, want 77", seq)
		}
		if want := uint8(idx + 1); part != want {
			t.Fatalf("ACK part %d, want %d", part, want)
		}
	}
	expectNoG2UDPAck(t, conn, 150*time.Millisecond)
	select {
	case p := <-got:
		if p.Type != "PO" || !bytesEqual(p.Payload, pkt.Payload) {
			t.Fatalf("reassembled type %q, payload len %d; want PO with %d bytes", p.Type, len(p.Payload), len(pkt.Payload))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("reassembled message was not delivered")
	}
}

// TestG2UDPNoACKForUnreliableFrame sends an unreliable frame (flags 0) and a
// framed sentinel after it. Both are delivered, and no ACK comes back for
// either.
func TestG2UDPNoACKForUnreliableFrame(t *testing.T) {
	srv, got := g2UDPRecorder(t)
	conn := rawUDP(t, srv.Addr())
	body := mustEncodeG2(t, &G2Packet{Type: "PI"})
	if _, err := conn.Write(encodeG2UDPFrame(5, body)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(encodeG2UDPFrame(6, body)); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		select {
		case pkt := <-got:
			if pkt.Type != "PI" {
				t.Fatalf("delivered %q, want PI", pkt.Type)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("unreliable frame was not delivered")
		}
	}
	expectNoG2UDPAck(t, conn, 150*time.Millisecond)
}

func mustEncodeG2(t *testing.T, p *G2Packet) []byte {
	t.Helper()
	b, err := EncodeG2Packet(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// zlibBytes returns b as a zlib stream (RFC 1950), as gtk-gnutella's deflate
// flag implies.
func zlibBytes(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// g2DeflatedFragments encodes pkt, compresses the whole packet as one zlib
// stream, and splits the compressed bytes into n GND fragments that share one
// sequence number and carry the deflate flag. Fragments are returned in part
// order.
func g2DeflatedFragments(t *testing.T, pkt *G2Packet, seq uint16, n int) [][]byte {
	t.Helper()
	z := zlibBytes(t, mustEncodeG2(t, pkt))
	size := (len(z) + n - 1) / n
	frames := make([][]byte, 0, n)
	for i := 0; i < n; i++ {
		lo, hi := i*size, (i+1)*size
		if hi > len(z) {
			hi = len(z)
		}
		frame := g2UDPHeader(g2UDPFlagDeflated, seq, uint8(i+1), uint8(n))
		frames = append(frames, append(frame, z[lo:hi]...))
	}
	return frames
}

// TestG2UDPDeliversDeflatedSingleFragment sends a zlib-deflated single-fragment
// /PO and /KHLA over real UDP. Each must be delivered inflated, with the type
// and payload of the packet that was compressed.
func TestG2UDPDeliversDeflatedSingleFragment(t *testing.T) {
	for _, pkt := range []*G2Packet{
		{Type: "PO", Payload: []byte{1, 2, 3, 4}},
		{Type: "KHLA", Payload: []byte("some host list bytes")},
	} {
		t.Run(pkt.Type, func(t *testing.T) {
			srv, got := g2UDPRecorder(t)
			conn := rawUDP(t, srv.Addr())
			frame := append(g2UDPHeader(g2UDPFlagDeflated, 0x2222, 1, 1), zlibBytes(t, mustEncodeG2(t, pkt))...)
			if _, err := conn.Write(frame); err != nil {
				t.Fatal(err)
			}
			select {
			case p := <-got:
				if p.Type != pkt.Type || !bytesEqual(p.Payload, pkt.Payload) {
					t.Fatalf("delivered type %q payload % x; want %q payload % x", p.Type, p.Payload, pkt.Type, pkt.Payload)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("deflated frame was not delivered")
			}
		})
	}
}

// TestG2UDPDropsDeflatedBadInput covers the deflated frames that must not be
// delivered: a body whose zlib header is wrong, a body too short to carry a
// header, and a valid header followed by a corrupt stream. A framed sentinel
// after them proves the listener is still running.
func TestG2UDPDropsDeflatedBadInput(t *testing.T) {
	srv, got := g2UDPRecorder(t)
	conn := rawUDP(t, srv.Addr())
	good := zlibBytes(t, mustEncodeG2(t, &G2Packet{Type: "PO"}))

	badHeader := append([]byte(nil), good...)
	badHeader[0] = 0x79 // compression method 9, not deflate
	corruptBody := append([]byte{good[0], good[1]}, bytes.Repeat([]byte{0xff}, 16)...)
	bad := [][]byte{
		append(g2UDPHeader(g2UDPFlagDeflated, 1, 1, 1), badHeader...),
		append(g2UDPHeader(g2UDPFlagDeflated, 2, 1, 1), 0x78),                                      // one byte, no header
		append(g2UDPHeader(g2UDPFlagDeflated, 3, 1, 1), 0x78, 0x00),                                // check bits wrong
		append(g2UDPHeader(g2UDPFlagDeflated, 4, 1, 1), corruptBody...),                            // valid header, corrupt stream
		append(g2UDPHeader(g2UDPFlagDeflated, 5, 1, 1), mustEncodeG2(t, &G2Packet{Type: "PO"})...), // not zlib at all
	}
	for _, d := range bad {
		if _, err := conn.Write(d); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := conn.Write(encodeG2UDPFrame(9, []byte{0x08, 'P', 'I'})); err != nil {
		t.Fatal(err)
	}
	select {
	case pkt := <-got:
		if pkt.Type != "PI" {
			t.Fatalf("delivered %q; a bad deflated frame got through before the sentinel", pkt.Type)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("sentinel not delivered")
	}
}

// TestG2UDPDeflatedBadHeaderNotAcked: a reliable (ACKME) deflated frame whose
// part-1 zlib header is wrong is refused at parse time, before acknowledgment,
// as gtk does. So no ACK comes back. Without the parse-time check the frame
// would be acknowledged and only dropped later, at inflate.
func TestG2UDPDeflatedBadHeaderNotAcked(t *testing.T) {
	srv, got := g2UDPRecorder(t)
	conn := rawUDP(t, srv.Addr())
	z := zlibBytes(t, mustEncodeG2(t, &G2Packet{Type: "PO"}))
	z[0] = 0x79 // method 9, not deflate
	frame := append(g2UDPHeader(g2UDPFlagDeflated|g2UDPFlagAckMe, 0x4444, 1, 1), z...)
	if _, err := conn.Write(frame); err != nil {
		t.Fatal(err)
	}
	expectNoG2UDPAck(t, conn, 200*time.Millisecond)
	select {
	case pkt := <-got:
		t.Fatalf("delivered %q from a frame with a bad zlib header", pkt.Type)
	default:
	}
}

// TestG2UDPDropsDeflatedOverBound sends a deflated /PO whose inflated packet is
// larger than g2UDPMaxMessage. The compressed datagram is small, so the bound is
// the only thing that stops it. Without the bound the packet would be
// delivered, and the sentinel after it would not be the first delivery.
func TestG2UDPDropsDeflatedOverBound(t *testing.T) {
	big := &G2Packet{Type: "PO", Payload: make([]byte, g2UDPMaxMessage+1024)}
	inflated := mustEncodeG2(t, big)
	if len(inflated) <= g2UDPMaxMessage {
		t.Fatalf("test packet is %d bytes, want over %d", len(inflated), g2UDPMaxMessage)
	}
	srv, got := g2UDPRecorder(t)
	conn := rawUDP(t, srv.Addr())
	frame := append(g2UDPHeader(g2UDPFlagDeflated, 0x3333, 1, 1), zlibBytes(t, inflated)...)
	if _, err := conn.Write(frame); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(encodeG2UDPFrame(10, []byte{0x08, 'P', 'I'})); err != nil {
		t.Fatal(err)
	}
	select {
	case pkt := <-got:
		if pkt.Type != "PI" {
			t.Fatalf("delivered %q; an over-bound inflated payload got through", pkt.Type)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("sentinel not delivered")
	}
}

// TestG2InflateBound pins the inflate cap at its edge: a stream that inflates
// to exactly g2UDPMaxMessage is accepted, and one byte more is refused.
func TestG2InflateBound(t *testing.T) {
	at := make([]byte, g2UDPMaxMessage)
	out, err := g2UDPInflate(zlibBytes(t, at))
	if err != nil || len(out) != g2UDPMaxMessage {
		t.Fatalf("at the bound: len %d, err %v; want %d, nil", len(out), err, g2UDPMaxMessage)
	}
	if _, err := g2UDPInflate(zlibBytes(t, make([]byte, g2UDPMaxMessage+1))); err == nil {
		t.Fatal("one byte over the bound was inflated")
	}
}

// TestG2ZlibHeader checks the RFC 1950 header test on its own. 0x78 0x9c and
// the other valid check bytes pass. A wrong method, a wrong check value, a
// preset dictionary and a one-byte body are refused.
func TestG2ZlibHeader(t *testing.T) {
	for _, h := range [][]byte{{0x78, 0x01}, {0x78, 0x9c}, {0x78, 0xda}} {
		if !g2UDPZlibHeaderOK(h) {
			t.Errorf("header % x refused, want accepted", h)
		}
	}
	for _, h := range [][]byte{{0x79, 0x9c}, {0x78, 0x00}, {0x78, 0xbb}, {0x78}, {}} {
		if g2UDPZlibHeaderOK(h) {
			t.Errorf("header % x accepted, want refused", h)
		}
	}
}

// TestG2ReassemblyDeflatedMultiFragment: a deflated message split into three
// fragments, each carrying the deflate flag, is joined and inflated. It is
// delivered once, with the packet that was compressed, and fragments that
// arrive out of order are handled the same way.
func TestG2ReassemblyDeflatedMultiFragment(t *testing.T) {
	pkt := bigG2Packet()
	want := mustEncodeG2(t, pkt)
	frames := g2DeflatedFragments(t, pkt, 42, 3)
	re := newG2UDPReassembler()
	body, ok := reassembleAll(t, re, "a", time.Unix(0, 0), [][]byte{frames[2], frames[0], frames[1]})
	if !ok {
		t.Fatal("deflated fragments did not complete")
	}
	if !bytesEqual(body, want) {
		t.Fatal("reassembled body is not the inflated packet")
	}
	if len(re.pending) != 0 {
		t.Fatalf("%d partials left after completion", len(re.pending))
	}
}

// TestG2UDPReassemblesDeflatedMultiFragment is the end-to-end leg of the
// deflated multi-fragment case: three deflated fragments over real UDP, out of
// order, delivered once and inflated.
func TestG2UDPReassemblesDeflatedMultiFragment(t *testing.T) {
	srv, got := g2UDPRecorder(t)
	conn := rawUDP(t, srv.Addr())
	pkt := bigG2Packet()
	frames := g2DeflatedFragments(t, pkt, 88, 3)
	for _, idx := range []int{1, 2, 0} {
		if _, err := conn.Write(frames[idx]); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case p := <-got:
		if p.Type != "PO" || !bytesEqual(p.Payload, pkt.Payload) {
			t.Fatalf("delivered type %q, payload len %d; want PO with %d bytes", p.Type, len(p.Payload), len(pkt.Payload))
		}
	case <-time.After(2 * time.Second):
		t.Fatal("deflated message was not delivered")
	}
	select {
	case p := <-got:
		t.Fatalf("message delivered twice (%q)", p.Type)
	case <-time.After(150 * time.Millisecond):
	}
}

// TestG2UDPDecodeG2UDPFrameInflates: the stateless single-fragment path inflates
// a deflated body and still refuses a deflated fragment.
func TestG2UDPDecodeG2UDPFrameInflates(t *testing.T) {
	want := mustEncodeG2(t, &G2Packet{Type: "KHLA", Payload: []byte("hosts")})
	got, err := decodeG2UDPFrame(append(g2UDPHeader(g2UDPFlagDeflated, 5, 1, 1), zlibBytes(t, want)...))
	if err != nil || !bytesEqual(got, want) {
		t.Fatalf("decodeG2UDPFrame = % x, %v; want the inflated packet", got, err)
	}
	if _, err := decodeG2UDPFrame(append(g2UDPHeader(g2UDPFlagDeflated, 5, 1, 2), zlibBytes(t, want)...)); err == nil {
		t.Fatal("stateless path accepted a deflated fragment")
	}
}
