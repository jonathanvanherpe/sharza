// SPDX-License-Identifier: GPL-3.0-or-later

package gnutella

// The Gnutella2 TCP link: the message loop that runs after a G2 handshake
// (see connectG2 and acceptG2 in peer.go). The handshake only decides the
// link is G2. After it, the stream carries bare G2 frames with no GND
// wrapper, which is the frame G2Packet already encodes and decodes.
//
// Dispatch is the small part gtk-gnutella's G2 mode needs on a link:
// a /PI with no children is a keep-alive and is answered with a /PO, a
// /PO answers a Ping, and anything else is logged and ignored. Nothing
// is forwarded: a G2 link never carries Gnutella messages, and it is kept
// out of the forwarding set (peerConn.g2).

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// g2FrameMax caps the body of one G2 frame read from a link. It matches the
// Gnutella payload cap, so a hostile peer cannot make a frame larger than
// the rest of the engine accepts.
const g2FrameMax = MaxPayloadSize

// readG2Frame reads one complete G2 frame from r and decodes it. It reads
// exactly the bytes of that frame and no more, so consecutive frames on one
// stream are read in order. The control byte gives the length width and
// the type-code length, the length field is little- or big-endian per the
// flags, and the body follows the type code.
func readG2Frame(r io.Reader) (*G2Packet, error) {
	var first [1]byte
	if _, err := io.ReadFull(r, first[:]); err != nil {
		return nil, err
	}
	if first[0] == 0 {
		return nil, errors.New("gnutella: zero G2 frame header")
	}
	nLenLen := int(first[0]&0xC0) >> 6
	typeLen := int(first[0]&0x38)>>3 + 1
	bigEndian := first[0]&0x02 != 0

	lenBuf := make([]byte, nLenLen)
	if _, err := io.ReadFull(r, lenBuf); err != nil {
		return nil, fmt.Errorf("gnutella: g2 frame length: %w", err)
	}
	var length uint32
	for i := 0; i < nLenLen; i++ {
		if bigEndian {
			length = length<<8 | uint32(lenBuf[i])
		} else {
			length |= uint32(lenBuf[i]) << uint(i*8)
		}
	}
	if length > g2FrameMax {
		return nil, fmt.Errorf("gnutella: g2 frame body %d bytes exceeds %d", length, g2FrameMax)
	}

	rest := make([]byte, typeLen+int(length))
	if _, err := io.ReadFull(r, rest); err != nil {
		return nil, fmt.Errorf("gnutella: g2 frame body: %w", err)
	}
	frame := make([]byte, 0, 1+nLenLen+len(rest))
	frame = append(frame, first[0])
	frame = append(frame, lenBuf...)
	frame = append(frame, rest...)

	pkt, n, err := decodeG2Packet(frame)
	if err != nil {
		return nil, err
	}
	if n != len(frame) {
		return nil, ErrG2Trailing
	}
	return pkt, nil
}

// G2Link is one established Gnutella2 TCP link. Inbound links are run by
// the engine and have no handle. DialG2 returns one for an outbound link,
// so a caller can Ping it and watch for its end.
type G2Link struct {
	p     *peer
	pongs chan *G2Packet
	done  chan struct{}
	err   error
}

// newG2Link returns the link state for an established G2 handshake.
func newG2Link(p *peer) *G2Link {
	return &G2Link{
		p:     p,
		pongs: make(chan *G2Packet, 1),
		done:  make(chan struct{}),
	}
}

// Done is closed when the link ends. Err then reports why, and is nil for
// a clean close.
func (l *G2Link) Done() <-chan struct{} {
	return l.done
}

// Err returns why the link ended. It is valid after Done is closed.
func (l *G2Link) Err() error {
	return l.err
}

// Close ends the link. Done is closed once the read loop has stopped.
func (l *G2Link) Close() error {
	return l.p.conn.Close()
}

// Ping sends a keep-alive /PI and waits for the next /PO from the far end.
// It fails when the context ends or the link does. A /PO that arrives with
// no Ping waiting is dropped.
func (l *G2Link) Ping(ctx context.Context) (*G2Packet, error) {
	select {
	case <-l.pongs:
	default:
	}
	if err := l.send(&G2Packet{Type: "PI"}); err != nil {
		return nil, fmt.Errorf("gnutella: g2 ping: %w", err)
	}
	select {
	case pkt := <-l.pongs:
		return pkt, nil
	case <-l.done:
		return nil, fmt.Errorf("gnutella: g2 link ended before /PO: %w", l.err)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// run reads and dispatches G2 frames until the context ends, the far end
// leaves, or the link goes idle, and sends a keep-alive /PI on each
// KeepAliveInterval. The link is closed on return.
func (l *G2Link) run(ctx context.Context, r io.Reader) error {
	ticker := time.NewTicker(l.p.opts.KeepAliveInterval)
	defer ticker.Stop()

	errCh := make(chan error, 1)
	go func() { errCh <- l.readLoop(ctx, r) }()

	for {
		select {
		case <-ctx.Done():
			_ = l.p.conn.Close()
			<-errCh
			return nil
		case err := <-errCh:
			_ = l.p.conn.Close()
			return err
		case <-ticker.C:
			if err := l.send(&G2Packet{Type: "PI"}); err != nil {
				_ = l.p.conn.Close()
				return fmt.Errorf("g2 keep-alive: %w", err)
			}
		}
	}
}

// readLoop reads frames until the link fails, the context ends, or
// IdleTimeout passes without a complete frame.
func (l *G2Link) readLoop(ctx context.Context, r io.Reader) error {
	for {
		if err := l.p.conn.SetReadDeadline(time.Now().Add(l.p.opts.IdleTimeout)); err != nil {
			return err
		}
		pkt, err := readG2Frame(r)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return fmt.Errorf("g2 idle: no frame within %s", l.p.opts.IdleTimeout)
			}
			return err
		}
		if err := l.handle(pkt); err != nil {
			return err
		}
	}
}

// handle dispatches one G2 frame. Only the keep-alive exchange is acted on;
// the rest is logged so a live capture shows what the far end sent.
func (l *G2Link) handle(pkt *G2Packet) error {
	switch pkt.Type {
	case "PI":
		if len(pkt.Children) > 0 {
			l.p.logf("g2: ignoring /PI with children from %s", l.p.conn.RemoteAddr())
			return nil
		}
		po, err := (&G2Packet{Type: "PO"}).Encode()
		if err != nil {
			return err
		}
		return l.p.write(po)
	case "PO":
		select {
		case l.pongs <- pkt:
		default:
		}
		return nil
	default:
		l.p.logf("g2: ignoring /%s from %s", pkt.Type, l.p.conn.RemoteAddr())
		return nil
	}
}

// send encodes one frame and writes it to the link.
func (l *G2Link) send(pkt *G2Packet) error {
	b, err := pkt.Encode()
	if err != nil {
		return err
	}
	return l.p.write(b)
}

// DialG2 opens an outbound Gnutella2 TCP link to addr. It returns once the
// handshake has agreed to G2 and the link is running; the link then lives
// until ctx ends, the far end leaves, or it goes idle. The link is not
// registered with the engine's peer set, so Gnutella forwarding never sees
// it. It needs no Run: the handshake uses the engine's options when Run has
// set them and the defaults otherwise.
func (e *Engine) DialG2(ctx context.Context, addr string) (*G2Link, error) {
	conn, err := net.DialTimeout("tcp", addr, dialTimeout)
	if err != nil {
		return nil, fmt.Errorf("gnutella: g2 dial %s: %w", addr, err)
	}
	e.mu.Lock()
	opts := e.opts.withDefaults()
	laddr := e.laddr
	e.mu.Unlock()

	pc := &peerConn{conn: conn, addr: conn.RemoteAddr()}
	pc.g2.Store(true)
	p, r, stop := newPeer(ctx, pc, false, opts, laddr)
	next, err := p.connectG2(r)
	if err != nil {
		stop()
		_ = conn.Close()
		return nil, err
	}
	link := newG2Link(p)
	go func() {
		defer stop()
		defer close(link.done)
		link.err = link.run(ctx, next)
	}()
	return link, nil
}
