// SPDX-License-Identifier: GPL-3.0-or-later

package gnutella

// The Gnutella2 TCP link, driven over real TCP. Each test either plays the
// far end with a raw socket (so the handshake bytes are the ones checked)
// or dials a scripted far end with DialG2. The scripted peers follow what
// gtk-gnutella's G2 mode sends (src/core/nodes.c, src/core/g2/node.c).

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// g2ConnectRaw dials addr and sends a G2 CONNECT by hand, returning the
// connection and a reader positioned after the answer's CRLF CRLF.
func g2ConnectRaw(t *testing.T, addr, accept string) (net.Conn, *bufio.Reader, Handshake) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", addr, err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.SetDeadline(time.Now().Add(testDeadline)); err != nil {
		t.Fatal(err)
	}
	req := "GNUTELLA CONNECT/0.6\r\n" +
		"User-Agent: scripted-g2/0.1\r\n" +
		"Remote-IP: 127.0.0.1\r\n" +
		"Accept: " + accept + "\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		t.Fatalf("write g2 connect: %v", err)
	}
	r := bufio.NewReader(conn)
	hs, err := ReadHandshake(r)
	if err != nil {
		t.Fatalf("read g2 answer: %v", err)
	}
	return conn, r, hs
}

// writeG2Frame encodes pkt and writes it to conn.
func writeG2Frame(t *testing.T, conn net.Conn, pkt *G2Packet) {
	t.Helper()
	b, err := pkt.Encode()
	if err != nil {
		t.Fatalf("encode /%s: %v", pkt.Type, err)
	}
	if _, err := conn.Write(b); err != nil {
		t.Fatalf("write /%s: %v", pkt.Type, err)
	}
}

// TestG2InboundLinkNegotiatesG2 is the wire check for the inbound leg: a
// CONNECT that names application/x-gnutella2 gets a 200 that agrees to G2,
// and a keep-alive /PI on that link is answered with a /PO in G2 framing.
// Removing the G2 headers from acceptG2's answer turns it red.
func TestG2InboundLinkNegotiatesG2(t *testing.T) {
	eng, _ := startEngine(t, Options{G2TCP: true})
	conn, r, hs := g2ConnectRaw(t, eng.Addr().String(), AppG2)

	if !hs.IsOK() {
		t.Fatalf("answer = %s, want 200", hs.Status())
	}
	if !hs.IsG2Link() {
		t.Fatalf("answer does not agree to a G2 link: fields=%v", hs.Fields)
	}
	if v, _ := hs.Get("Content-Type"); v != AppG2 {
		t.Fatalf("Content-Type = %q, want %q", v, AppG2)
	}

	if _, err := conn.Write(OKReply()); err != nil {
		t.Fatalf("write confirmation: %v", err)
	}
	writeG2Frame(t, conn, &G2Packet{Type: "PI"})
	pkt, err := readG2Frame(r)
	if err != nil {
		t.Fatalf("read reply to /PI: %v", err)
	}
	if pkt.Type != "PO" || len(pkt.Children) != 0 {
		t.Fatalf("reply = /%s children=%d, want a bare /PO", pkt.Type, len(pkt.Children))
	}
}

// TestG2InboundRefusedWhenDisabled keeps the default daemon unchanged: with
// G2TCP unset, a G2-only CONNECT is refused with 406 and no Gnutella answer.
func TestG2InboundRefusedWhenDisabled(t *testing.T) {
	eng, _ := startEngine(t, Options{})
	_, _, hs := g2ConnectRaw(t, eng.Addr().String(), AppG2)
	if hs.IsOK() || hs.Code != 406 {
		t.Fatalf("answer = %s, want 406 Protocol not acceptable", hs.Status())
	}
}

// TestGnutellaLinkUnaffectedByG2Option checks the Gnutella 0.6 path with G2
// enabled. A CONNECT that names both protocols is a Gnutella link, not a G2
// one, and its answer must not claim G2.
func TestGnutellaLinkUnaffectedByG2Option(t *testing.T) {
	eng, _ := startEngine(t, Options{G2TCP: true})
	_, _, hs := g2ConnectRaw(t, eng.Addr().String(), AppGnutella+", "+AppG2)
	if !hs.IsOK() {
		t.Fatalf("answer = %s, want 200", hs.Status())
	}
	if hs.IsG2Link() {
		t.Fatalf("Gnutella CONNECT answered as a G2 link: fields=%v", hs.Fields)
	}
}

// TestG2FramesReadInOrder checks the stream reader: consecutive frames are
// read one at a time, a zero-length frame (gtk's /PO form) decodes, a
// compound frame keeps its child, and a truncated frame is an error and not
// a short packet.
func TestG2FramesReadInOrder(t *testing.T) {
	pi, err := (&G2Packet{Type: "PI"}).Encode()
	if err != nil {
		t.Fatal(err)
	}
	// gtk's own /PO bytes (control byte 0x08: width 0, no length field).
	gtkPO := []byte{0x08, 'P', 'O'}
	child := &G2Packet{Type: "LS", Payload: []byte{1, 2, 3, 4}}
	compound := &G2Packet{Type: "LNI", Children: []*G2Packet{child}}
	cb, err := compound.Encode()
	if err != nil {
		t.Fatal(err)
	}
	stream := bytes.Join([][]byte{pi, gtkPO, cb}, nil)

	r := bytes.NewReader(stream)
	want := []string{"PI", "PO", "LNI"}
	for i, typ := range want {
		pkt, err := readG2Frame(r)
		if err != nil {
			t.Fatalf("frame %d: %v", i, err)
		}
		if pkt.Type != typ {
			t.Fatalf("frame %d = /%s, want /%s", i, pkt.Type, typ)
		}
		if typ == "LNI" && (len(pkt.Children) != 1 || pkt.Children[0].Type != "LS") {
			t.Fatalf("/LNI children = %+v, want one /LS", pkt.Children)
		}
	}
	if _, err := readG2Frame(r); !errors.Is(err, io.EOF) {
		t.Fatalf("after last frame: %v, want io.EOF", err)
	}

	short := cb[:len(cb)-1]
	if _, err := readG2Frame(bytes.NewReader(short)); err == nil {
		t.Fatal("truncated frame decoded without error")
	}
}

// startScriptedG2Far runs a far end that answers a G2 CONNECT with answer,
// reads the confirmation, and then runs step on the connection. The
// goroutine reports through the returned error channel.
func startScriptedG2Far(t *testing.T, answer []byte, step func(conn net.Conn, r *bufio.Reader, req Handshake) error) (string, <-chan error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	errCh := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			errCh <- err
			return
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(testDeadline)); err != nil {
			errCh <- err
			return
		}
		r := bufio.NewReader(conn)
		req, err := ReadHandshake(r)
		if err != nil {
			errCh <- err
			return
		}
		if _, err := conn.Write(answer); err != nil {
			errCh <- err
			return
		}
		if len(answer) > 0 && !strings.HasPrefix(string(answer), "GNUTELLA/0.6 200") {
			errCh <- nil
			return
		}
		confirm, err := ReadHandshake(r)
		if err != nil {
			errCh <- err
			return
		}
		if !confirm.IsOK() {
			errCh <- errors.New("confirmation was not 200")
			return
		}
		errCh <- step(conn, r, req)
	}()
	return ln.Addr().String(), errCh
}

// TestDialG2NegotiatesAndPings is the outbound leg: DialG2 must ask for G2
// with Accept and no Gnutella, accept a G2 answer, and send a keep-alive
// /PI that a Ping turns into a /PO from the far end. The far end checks the
// request it was sent.
func TestDialG2NegotiatesAndPings(t *testing.T) {
	answer := OKReply(
		Field{"X-Hub", "False"},
		Field{"Accept", AppG2},
		Field{"Content-Type", AppG2},
	)
	addr, errCh := startScriptedG2Far(t, answer, func(conn net.Conn, r *bufio.Reader, req Handshake) error {
		if !req.WantsG2() {
			return errors.New("CONNECT did not ask for G2: " + req.Status())
		}
		pkt, err := readG2Frame(r)
		if err != nil {
			return err
		}
		if pkt.Type != "PI" {
			return errors.New("first frame is /" + pkt.Type + ", want /PI")
		}
		po, err := (&G2Packet{Type: "PO"}).Encode()
		if err != nil {
			return err
		}
		_, err = conn.Write(po)
		return err
	})

	ctx, cancel := context.WithTimeout(context.Background(), testDeadline)
	defer cancel()
	eng := New()
	link, err := eng.DialG2(ctx, addr)
	if err != nil {
		t.Fatalf("DialG2: %v", err)
	}
	defer link.Close()

	pong, err := link.Ping(ctx)
	if err != nil {
		t.Fatalf("Ping: %v", err)
	}
	if pong.Type != "PO" {
		t.Fatalf("Ping returned /%s, want /PO", pong.Type)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("far end: %v", err)
	}
}

// TestDialG2RejectsGnutellaAnswer: a far end that answers 200 without
// agreeing to G2 must not give the caller a G2 link.
func TestDialG2RejectsGnutellaAnswer(t *testing.T) {
	answer := OKReply(Field{"Content-Type", AppGnutella})
	addr, _ := startScriptedG2Far(t, answer, nil)

	ctx, cancel := context.WithTimeout(context.Background(), testDeadline)
	defer cancel()
	if _, err := New().DialG2(ctx, addr); err == nil {
		t.Fatal("DialG2 accepted an answer that does not agree to G2")
	}
}

// TestG2KeepAliveIsSent checks the link's own keep-alive: with a short
// KeepAliveInterval the far end receives a /PI without anyone calling Ping.
func TestG2KeepAliveIsSent(t *testing.T) {
	answer := OKReply(Field{"Accept", AppG2}, Field{"Content-Type", AppG2})
	addr, errCh := startScriptedG2Far(t, answer, func(conn net.Conn, r *bufio.Reader, req Handshake) error {
		pkt, err := readG2Frame(r)
		if err != nil {
			return err
		}
		if pkt.Type != "PI" {
			return errors.New("keep-alive is /" + pkt.Type + ", want /PI")
		}
		return nil
	})

	eng, _ := startEngine(t, Options{KeepAliveInterval: 20 * time.Millisecond})
	ctx, cancel := context.WithTimeout(context.Background(), testDeadline)
	defer cancel()
	link, err := eng.DialG2(ctx, addr)
	if err != nil {
		t.Fatalf("DialG2: %v", err)
	}
	defer link.Close()
	if err := <-errCh; err != nil {
		t.Fatalf("far end: %v", err)
	}
}

// TestG2LinkIsNotForwardedTo checks the forwarding invariant: an inbound G2
// link is never a target of Gnutella forwarding. Once it has carried a /PO
// (so its handshake is finished), LivePeers must leave it out.
func TestG2LinkIsNotForwardedTo(t *testing.T) {
	eng, _ := startEngine(t, Options{G2TCP: true})
	conn, r, hs := g2ConnectRaw(t, eng.Addr().String(), AppG2)
	if !hs.IsG2Link() {
		t.Fatalf("answer does not agree to G2: %s", hs.Status())
	}
	if _, err := conn.Write(OKReply()); err != nil {
		t.Fatal(err)
	}
	writeG2Frame(t, conn, &G2Packet{Type: "PI"})
	if _, err := readG2Frame(r); err != nil {
		t.Fatalf("read /PO: %v", err)
	}

	if eng.opts.LivePeers == nil {
		t.Fatal("LivePeers not set by Run")
	}
	eng.mu.Lock()
	registered := len(eng.peers)
	eng.mu.Unlock()
	if registered != 1 {
		t.Fatalf("engine peer set holds %d connections, want the G2 link alone", registered)
	}
	if live := eng.opts.LivePeers(); len(live) != 0 {
		t.Fatalf("LivePeers returned %d connection(s) for a G2-only engine, want none", len(live))
	}
}
