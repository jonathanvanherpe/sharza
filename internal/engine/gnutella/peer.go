// SPDX-License-Identifier: GPL-3.0-or-later

package gnutella

// Peer connection handling: the 0.6 four-step handshake (request, 200,
// confirmation, messages) in both directions, then a message loop that
// answers PINGs with PONGs, drops TTL-zero messages, pings keep-alive,
// and closes on idle, oversize or cancellation.
//
// One bufio.Reader is shared by the handshake and the message loop. The
// handshake reader may buffer bytes past the CRLF CRLF terminator, and
// losing them would corrupt the first message, so the reader lives for
// the whole connection. When the handshake declares a compressed
// stream (inflate.go), the message loop reads through a decoder wrapped
// around that same reader, so the buffered bytes come through it in
// order.

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/jonathanvanherpe/sharza/internal/version"
)

// handshakeDeadline bounds each step of the handshake. Both sides
// normally answer within a round trip; 30 s only stops a stalled peer
// from pinning a goroutine.
const handshakeDeadline = 30 * time.Second

// writeTimeout bounds any single write, so a peer that stops reading
// cannot pin the connection's writer forever.
const writeTimeout = 30 * time.Second

// keepAliveTTL is the TTL carried by our keep-alive PINGs. Forwarding
// counters are meaningless on a direct link, and this matches the
// "modern servent" headers of real clients.
const keepAliveTTL byte = 7

// pongPayloadSize is the fixed PONG payload: 2-byte port, 4-byte IPv4
// address, 4-byte file count and 4-byte kB count, all little-endian
// except the address.
const pongPayloadSize = 14

// peer is one established-or-connecting TCP link.
type peer struct {
	conn    net.Conn
	pc      *peerConn
	inbound bool // accepted by us, rather than dialed by us
	opts    Options
	laddr   net.Addr // our listen address, used in Listen-IP and PONG
	logf    func(format string, args ...any)
	mu      sync.Mutex // serialises writes to conn
}

// serveConn runs one connection until the context ends, the peer dies,
// or a protocol violation is seen, and returns why it stopped. A nil
// return means the context was cancelled or the peer left cleanly.
func serveConn(ctx context.Context, pc *peerConn, inbound bool, opts Options, laddr net.Addr) error {
	p, r, stop := newPeer(ctx, pc, inbound, opts, laddr)
	defer stop()

	var next io.Reader = r
	var g2 bool
	var err error
	if inbound {
		next, g2, err = p.accept(r)
	} else {
		next, err = p.connect(r)
	}
	if err != nil {
		return err
	}
	signal(pc.established)
	if c, ok := next.(io.Closer); ok {
		defer c.Close()
	}
	if g2 {
		pc.g2.Store(true)
		return newG2Link(p).run(ctx, next)
	}
	return p.loop(ctx, next)
}

// newPeer prepares one connection for the handshake. It returns the peer,
// the buffered reader the handshake and message loop share, and the stop
// func that releases the context hook. Closing the connection is how a
// blocked read is told the context ended.
func newPeer(ctx context.Context, pc *peerConn, inbound bool, opts Options, laddr net.Addr) (*peer, *bufio.Reader, func() bool) {
	p := &peer{
		conn:    pc.conn,
		pc:      pc,
		inbound: inbound,
		opts:    opts,
		laddr:   laddr,
		logf:    opts.logf(),
	}
	if tc, ok := pc.conn.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetNoDelay(true)
	}
	stop := context.AfterFunc(ctx, func() { _ = pc.conn.Close() })
	return p, bufio.NewReader(pc.conn), stop
}

// accept performs the server side of the handshake. It returns the
// reader the message loop must use: the handshake reader itself, or a
// decoder when the client declared its stream compressed. The bool is
// true for a Gnutella2 TCP link, which runs G2Link rather than the
// Gnutella message loop.
func (p *peer) accept(r io.Reader) (io.Reader, bool, error) {
	if err := p.conn.SetReadDeadline(time.Now().Add(handshakeDeadline)); err != nil {
		return nil, false, err
	}
	hs, err := ReadHandshake(r)
	if err != nil {
		p.writeError(400, "Bad Request")
		return nil, false, fmt.Errorf("handshake: %w", err)
	}
	if !hs.Request {
		p.writeError(503, "Connect expected")
		return nil, false, fmt.Errorf("handshake: got %s where GNUTELLA CONNECT/0.6 was expected", hs.Status())
	}
	if !supportsVersion(hs.Version) {
		p.writeError(503, "Unsupported version "+hs.Version)
		return nil, false, fmt.Errorf("handshake: unsupported version %s", hs.Version)
	}
	p.logf("connect request from %s: version=%s network=%q user-agent=%q remote-ip=%q",
		p.conn.RemoteAddr(), hs.Version, hs.Network(), hs.UserAgent(), hs.RemoteIP())
	if hs.WantsG2() {
		return p.acceptG2(r)
	}

	if err := p.write(OKReply(
		Field{"Listen-IP", p.listenIPPort()},
		Field{"Remote-IP", stripPort(p.conn.RemoteAddr().String())},
		Field{"User-Agent", version.UserAgent()},
	)); err != nil {
		return nil, false, err
	}

	// Step 6: the client confirms the 200 before either side sends
	// binary messages. Both handshake blocks are read plain even when
	// one of them declares compression: the declaration covers the
	// message stream that starts after the confirmation.
	if err := p.conn.SetReadDeadline(time.Now().Add(handshakeDeadline)); err != nil {
		return nil, false, err
	}
	confirm, err := ReadHandshake(r)
	if err != nil {
		return nil, false, fmt.Errorf("client confirmation: %w", err)
	}
	if !confirm.IsOK() {
		return nil, false, fmt.Errorf("client refused connection: %s", confirm.Status())
	}
	if hs.IsUltrapeer() {
		p.pc.ultrapeer.Store(true)
	}
	// A client may declare its compressed stream in the CONNECT or in
	// the confirmation (gtk-gnutella honours both placements), so both
	// are checked before the loop starts reading messages.
	if wantsInflate(hs) || wantsInflate(confirm) {
		p.logf("handshake complete with %s: stream compressed", p.conn.RemoteAddr())
		return newInflateReader(r), false, nil
	}
	p.logf("handshake complete with %s", p.conn.RemoteAddr())
	return r, false, nil
}

// acceptG2 answers a CONNECT that asks for a Gnutella2 TCP link. It
// refuses with 406 unless G2TCP is set, so a default daemon behaves as it
// did before G2 links existed. When enabled it answers 200 naming AppG2 in
// Accept and Content-Type, then reads the client's confirmation. The
// returned reader carries the G2 frames that follow.
func (p *peer) acceptG2(r io.Reader) (io.Reader, bool, error) {
	if !p.opts.G2TCP {
		p.writeError(406, "Protocol not acceptable")
		return nil, false, fmt.Errorf("handshake: %s offered a G2 link and G2 TCP is disabled", p.conn.RemoteAddr())
	}
	if err := p.write(OKReply(
		Field{"Listen-IP", p.listenIPPort()},
		Field{"Remote-IP", stripPort(p.conn.RemoteAddr().String())},
		Field{"User-Agent", version.UserAgent()},
		Field{"X-Hub", "False"},
		Field{"Accept", AppG2},
		Field{"Content-Type", AppG2},
	)); err != nil {
		return nil, false, err
	}
	if err := p.conn.SetReadDeadline(time.Now().Add(handshakeDeadline)); err != nil {
		return nil, false, err
	}
	confirm, err := ReadHandshake(r)
	if err != nil {
		return nil, false, fmt.Errorf("g2 client confirmation: %w", err)
	}
	if !confirm.IsOK() {
		return nil, false, fmt.Errorf("g2 client refused link: %s", confirm.Status())
	}
	p.logf("g2 link established with %s", p.conn.RemoteAddr())
	return r, true, nil
}

// connect performs the client side of the 0.6 handshake. Like accept,
// it returns the reader the message loop must use: the handshake
// reader itself, or a decoder when the peer declared its stream
// compressed.
func (p *peer) connect(r io.Reader) (io.Reader, error) {
	if err := p.conn.SetWriteDeadline(time.Now().Add(handshakeDeadline)); err != nil {
		return nil, err
	}
	if err := p.write(ConnectRequest(
		Field{"Listen-IP", p.listenIPPort()},
		Field{"Remote-IP", stripPort(p.conn.RemoteAddr().String())},
		Field{"User-Agent", version.UserAgent()},
		// Declare ourselves a leaf. gtk-gnutella classifies an
		// incoming peer that sends neither X-Ultrapeer nor
		// X-Ultrapeer-Needed as a "normal node" and refuses it
		// ("403 Normal nodes refused") once its normal-node slots
		// are full, which is what the live ultrapeers answered
		// before these fields were sent. X-Ultrapeer-Needed is the
		// BearShare-era equivalent and is sent too, as LimeWire
		// leaves do.
		Field{"X-Ultrapeer", "False"},
		Field{"X-Ultrapeer-Needed", "True"},
		// Offer to decode a compressed stream. The live 2026
		// gtk-gnutella ultrapeers refuse a leaf that omits this
		// ("403 Gnet connection not compressed") and compress their
		// own TX once it is present. It promises nothing about our
		// TX, which stays plain: it only says what we can read.
		Field{"Accept-Encoding", "deflate"},
	)); err != nil {
		return nil, err
	}
	if err := p.conn.SetReadDeadline(time.Now().Add(handshakeDeadline)); err != nil {
		return nil, err
	}
	hs, err := ReadHandshake(r)
	if err != nil {
		return nil, fmt.Errorf("response: %w", err)
	}
	if !hs.IsOK() {
		return nil, fmt.Errorf("peer refused connection: %s", hs.Status())
	}
	if hs.IsUltrapeer() {
		p.pc.ultrapeer.Store(true)
	}
	// Step 6: confirm, then the peer starts sending binary messages.
	if err := p.write(OKReply()); err != nil {
		return nil, err
	}
	compressed := wantsInflate(hs)
	p.logf("connected to %s: version=%s network=%q user-agent=%q compressed=%v",
		p.conn.RemoteAddr(), hs.Version, hs.Network(), hs.UserAgent(), compressed)
	if compressed {
		return newInflateReader(r), nil
	}
	return r, nil
}

// connectG2 is the client side of a Gnutella2 TCP link. It asks for the
// link by naming AppG2 in Accept, as a leaf (X-Hub False, X-Hub-Needed
// True, the same pair gtk-gnutella sends), and accepts only an answer that
// agrees to G2 (IsG2Link). It offers no compression: the G2 frames that
// follow are plain.
func (p *peer) connectG2(r io.Reader) (io.Reader, error) {
	if err := p.conn.SetWriteDeadline(time.Now().Add(handshakeDeadline)); err != nil {
		return nil, err
	}
	if err := p.write(ConnectRequest(
		Field{"Listen-IP", p.listenIPPort()},
		Field{"Remote-IP", stripPort(p.conn.RemoteAddr().String())},
		Field{"User-Agent", version.UserAgent()},
		Field{"X-Hub", "False"},
		Field{"X-Hub-Needed", "True"},
		Field{"Accept", AppG2},
	)); err != nil {
		return nil, err
	}
	if err := p.conn.SetReadDeadline(time.Now().Add(handshakeDeadline)); err != nil {
		return nil, err
	}
	hs, err := ReadHandshake(r)
	if err != nil {
		return nil, fmt.Errorf("g2 response: %w", err)
	}
	if !hs.IsOK() {
		return nil, fmt.Errorf("peer refused g2 link: %s", hs.Status())
	}
	if !hs.IsG2Link() {
		return nil, fmt.Errorf("peer answered %s without agreeing to a G2 link", hs.Status())
	}
	if err := p.write(OKReply()); err != nil {
		return nil, err
	}
	p.logf("g2 link to %s: version=%s user-agent=%q", p.conn.RemoteAddr(), hs.Version, hs.UserAgent())
	return r, nil
}

// loop pumps messages and PINGs until the context or the peer ends.
func (p *peer) loop(ctx context.Context, r io.Reader) error {
	ticker := time.NewTicker(p.opts.KeepAliveInterval)
	defer ticker.Stop()

	errCh := make(chan error, 1)
	go func() { errCh <- p.readLoop(ctx, r) }()

	for {
		select {
		case <-ctx.Done():
			_ = p.conn.Close()
			<-errCh
			return nil
		case err := <-errCh:
			_ = p.conn.Close()
			if err == nil {
				return nil
			}
			return err
		case <-ticker.C:
			if err := p.sendKeepAlive(); err != nil {
				_ = p.conn.Close()
				return fmt.Errorf("keep-alive: %w", err)
			}
		}
	}
}

// readLoop reads messages until the connection fails, the context
// ends, or IdleTimeout elapses without a complete message. r is the
// reader the handshake returned: plain, or a decoder when the stream
// is compressed.
func (p *peer) readLoop(ctx context.Context, r io.Reader) error {
	for {
		if err := p.conn.SetReadDeadline(time.Now().Add(p.opts.IdleTimeout)); err != nil {
			return err
		}
		hdr, err := DecodeHeader(r)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return fmt.Errorf("idle: no message within %s", p.opts.IdleTimeout)
			}
			return err
		}
		buf := make([]byte, hdr.Length)
		if _, err := io.ReadFull(r, buf); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		// A message with TTL 0 must neither be processed nor
		// forwarded: its life is over. This is what keeps our PONG
		// TTL-minus-one replies from being answered again in a loop.
		if hdr.TTL == 0 {
			p.logf("dropping %s from %s: TTL reached zero", typeName(hdr.Type), p.conn.RemoteAddr())
			continue
		}
		if err := p.handle(hdr, buf); err != nil {
			return err
		}
	}
}

// handle processes one message. Query, QueryHit and Push are routed by
// the forwarding table (see routing.go): a QUERY is answered and relayed,
// a QUERYHIT follows the reverse path of the query it answers, and a PUSH
// follows the route its servent's hit made, otherwise it is delivered to
// OnPush.
func (p *peer) handle(hdr Header, payload []byte) error {
	switch hdr.Type {
	case MsgPing:
		return p.handlePing(hdr)
	case MsgPong:
		p.logf("pong from %s: id=%x ttl=%d hops=%d payload=%d bytes",
			p.conn.RemoteAddr(), hdr.ID, hdr.TTL, hdr.Hops, len(payload))
		return nil
	case MsgQuery:
		return p.handleQuery(hdr, payload)
	case MsgQueryHit:
		return p.handleQueryHit(hdr, payload)
	case MsgPush:
		return p.handlePush(hdr, payload)
	case MsgVendor:
		p.handleConnectBack(payload)
		return nil
	default:
		p.logf("ignoring unknown payload type 0x%02x from %s", hdr.Type, p.conn.RemoteAddr())
		return nil
	}
}

// handlePing replies to a PING with a PONG echoing the descriptor ID.
// The reply TTL is the ping TTL minus one: a forwarded reply would
// expire one hop sooner, and the hop at which it dies (TTL 0) is where
// it is dropped. See docs/handoff.md for how this trades against the
// 0.6 pong-caching scheme.
//
// The decrement is clamped to a minimum of 1: a direct/keep-alive PING
// arrives with TTL=1 and Hops=0, and a PONG with TTL=0 and Hops=0 is an
// invalid descriptor per the annotated 0.4 spec ("All servents MUST
// consider that TTL+Hops values between 1 and 7 are valid"). Such a
// reply would also be dropped by our own readLoop before it is seen,
// so this is a self-inconsistency as much as a spec violation.
func (p *peer) handlePing(ping Header) error {
	payload := p.pongPayload()
	ttl := ping.TTL - 1
	if ttl == 0 {
		ttl = 1
	}
	hdr := Header{
		ID:     ping.ID,
		Type:   MsgPong,
		TTL:    ttl,
		Hops:   0,
		Length: uint32(len(payload)),
	}
	p.logf("replying pong to %s: id=%x ttl=%d->%d hops=%d",
		p.conn.RemoteAddr(), ping.ID, ping.TTL, hdr.TTL, hdr.Hops)
	return p.writeMessage(hdr, payload)
}

// sendKeepAlive sends an empty PING. A fresh descriptor ID is used each
// time; old Gnutella versions could not tell such PINGs apart from the
// first handshake probe, but 0.6 peers answer them, which is all a
// liveness link needs.
func (p *peer) sendKeepAlive() error {
	hdr := Header{ID: newDescriptorID(), Type: MsgPing, TTL: keepAliveTTL, Hops: 0}
	return p.writeMessage(hdr, nil)
}

// pongPayload encodes the fixed 14-byte PONG payload: our listen port,
// the IPv4 address this connection is reachable at (0.0.0.0 if the
// local address is not IPv4), and zeros for shared-file counts.
func (p *peer) pongPayload() []byte {
	b := make([]byte, pongPayloadSize)
	binary.LittleEndian.PutUint16(b[0:2], p.listenPort())
	if ta, ok := p.conn.LocalAddr().(*net.TCPAddr); ok {
		if ip4 := ta.IP.To4(); ip4 != nil {
			copy(b[2:6], ip4)
		}
	}
	return b
}

// writeMessage writes a header and its payload in one call.
func (p *peer) writeMessage(hdr Header, payload []byte) error {
	buf := hdr.AppendTo(nil)
	buf = append(buf, payload...)
	return p.write(buf)
}

// write serialises writes from the reader goroutine (PONGs) and the
// loop goroutine (keep-alive PINGs).
func (p *peer) write(b []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := p.conn.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
		return err
	}
	_, err := p.conn.Write(b)
	return err
}

// writeError sends a refusal, best-effort: the peer is probably gone or
// about to hang up anyway.
func (p *peer) writeError(code int, reason string) {
	_ = p.write(ErrorReply(code, reason))
}

// listenPort is the port our engine listens on, as advertised in PONGs.
func (p *peer) listenPort() uint16 {
	ta, ok := p.laddr.(*net.TCPAddr)
	if !ok {
		return 0
	}
	return uint16(ta.Port)
}

// listenIPPort renders "ip:port" for the Listen-IP header. An
// unspecified local address (0.0.0.0 listener) is advertised as
// 0.0.0.0:port, which is what real clients send for "I'm not sure".
func (p *peer) listenIPPort() string {
	ta, ok := p.laddr.(*net.TCPAddr)
	if !ok {
		return ""
	}
	ip := ta.IP.String()
	if ip == "" || ta.IP.IsUnspecified() {
		return "0.0.0.0:" + fmt.Sprint(ta.Port)
	}
	return ip + ":" + fmt.Sprint(ta.Port)
}

// stripPort removes the ":port" suffix of a host:port string. Used for
// the Remote-IP header.
func stripPort(hostport string) string {
	if host, _, err := net.SplitHostPort(hostport); err == nil {
		return host
	}
	return hostport
}

// handleQuery answers an inbound QUERY from the local catalogue and
// forwards it to every other peer when its TTL allows another hop.
func (p *peer) handleQuery(hdr Header, payload []byte) error {
	// Decode QUERY to be good citizens (even if we don't filter by search).
	if _, err := DecodeQuery(payload); err != nil {
		p.logf("bad query from %s: %v", p.conn.RemoteAddr(), err)
		// Don't close connection on bad query; just ignore.
		return nil
	}

	// Loop suppression: a query we have already seen (by descriptor ID)
	// is dropped rather than answered or forwarded again.
	if p.opts.routing != nil && p.opts.routing.markSeen(hdr.ID) {
		p.logf("dropping duplicate query from %s: id=%x", p.conn.RemoteAddr(), hdr.ID)
		return nil
	}

	// Build QUERYHIT from catalogue.
	cat := p.opts.Catalogue
	hits := make([]FileHit, 0, len(cat))
	for _, fe := range cat {
		hits = append(hits, FileHit{
			FileIndex: fe.Index,
			FileSize:  fe.Size,
			FileName:  fe.Name,
		})
	}
	// Get our IP to put in QUERYHIT (same logic as PONG).
	var ip4 [4]byte
	if ta, ok := p.conn.LocalAddr().(*net.TCPAddr); ok {
		if ip := ta.IP.To4(); ip != nil {
			copy(ip4[:], ip)
		}
	}
	qh := QueryHit{
		HitCount: uint8(len(hits)),
		Port:     p.listenPort(),
		IP:       ip4,
		Speed:    0, // speed not specified; 0 is fine
		Hits:     hits,
	}
	hitPayload := EncodeQueryHit(qh)
	respHdr := Header{
		ID:     hdr.ID, // echo descriptor ID
		Type:   MsgQueryHit,
		TTL:    hdr.TTL - 1,
		Hops:   0,
		Length: uint32(len(hitPayload)),
	}
	if respHdr.TTL == 0 {
		respHdr.TTL = 1 // direct link; clamp like ping->pong
	}
	p.logf("replying queryhit to %s: id=%x hits=%d", p.conn.RemoteAddr(), hdr.ID, len(hits))
	if err := p.writeMessage(respHdr, hitPayload); err != nil {
		return err
	}

	// Forwarding: when TTL allows another hop, record the reverse path
	// and send the query to every peer except the one it came from.
	if fwdTTL, ok := forwardTTL(hdr.TTL); ok {
		if p.opts.routing != nil {
			p.opts.routing.setReverse(hdr.ID, p.pc)
		}
		hops := forwardHops(hdr.Hops)
		fwdHdr := Header{
			ID:     hdr.ID,
			Type:   MsgQuery,
			TTL:    fwdTTL,
			Hops:   hops,
			Length: uint32(len(payload)),
		}
		fwdBuf := fwdHdr.AppendTo(nil)
		fwdBuf = append(fwdBuf, payload...)
		if p.opts.LivePeers != nil {
			for _, pc := range p.opts.LivePeers() {
				if pc == p.pc {
					continue
				}
				_ = pc.write(fwdBuf)
			}
		}
	}
	return nil
}

// handlePush routes a PUSH along the path its servent's QUERYHIT took. A
// PUSH names the servent that owns the file, by GUID, and the servent
// answered through whichever peer delivered its hit. So when this engine
// has a live route for that GUID, the PUSH is forwarded to that peer with
// TTL decremented and hops incremented, and is not delivered locally.
// With no route, the PUSH is ours: it goes to OnPush, as before.
//
// Forwarding is refused back to the peer the PUSH came from, which would
// be a loop, and a PUSH whose TTL cannot take another hop is dropped. A
// descriptor ID already seen is dropped, so a PUSH that comes back around
// a cycle is not forwarded twice.
func (p *peer) handlePush(hdr Header, payload []byte) error {
	push, err := DecodePush(payload)
	if err != nil {
		p.logf("bad push from %s: %v", p.conn.RemoteAddr(), err)
		return nil
	}
	p.logf("push from %s: servent=%x file=%d ip=%d.%d.%d.%d port=%d",
		p.conn.RemoteAddr(), push.ServentID, push.FileIndex,
		push.IP[0], push.IP[1], push.IP[2], push.IP[3], push.Port)

	if p.opts.routing != nil {
		if target, ok := p.opts.routing.getServent(push.ServentID); ok {
			return p.forwardPush(hdr, payload, target)
		}
	}
	if p.opts.OnPush != nil {
		p.opts.OnPush(p.conn.RemoteAddr(), push)
	} else {
		p.logf("OnPush is nil, dropping push")
	}
	return nil
}

// forwardPush sends a routed PUSH on to target, the peer the servent's
// QUERYHIT came through.
func (p *peer) forwardPush(hdr Header, payload []byte, target *peerConn) error {
	if target == p.pc {
		p.logf("dropping push from %s: its servent route points back at the sender", p.conn.RemoteAddr())
		return nil
	}
	fwdTTL, ok := forwardTTL(hdr.TTL)
	if !ok {
		p.logf("dropping push from %s: TTL %d cannot take another hop", p.conn.RemoteAddr(), hdr.TTL)
		return nil
	}
	if p.opts.routing.markSeen(hdr.ID) {
		p.logf("dropping duplicate push from %s: id=%x", p.conn.RemoteAddr(), hdr.ID)
		return nil
	}
	fwdHdr := Header{
		ID:     hdr.ID,
		Type:   MsgPush,
		TTL:    fwdTTL,
		Hops:   forwardHops(hdr.Hops),
		Length: uint32(len(payload)),
	}
	fwdBuf := fwdHdr.AppendTo(nil)
	fwdBuf = append(fwdBuf, payload...)
	p.logf("forwarding push to servent route: id=%x ttl=%d->%d hops=%d->%d",
		hdr.ID, hdr.TTL, fwdHdr.TTL, hdr.Hops, fwdHdr.Hops)
	// A failed write is the target's problem, not the sender's: the
	// sender's connection stays up, as it does for forwarded QUERYs.
	_ = target.write(fwdBuf)
	return nil
}

// handleQueryHit delivers an inbound QUERYHIT to the pending search whose
// descriptor ID it echoes, then surfaces it to the Options.OnQueryHit
// callback. Delivery is by ID because that is all a QUERYHIT carries: a
// hit under no in-flight ID is another query's result and the registry
// drops it, but the callback still sees every hit.
func (p *peer) handleQueryHit(hdr Header, payload []byte) error {
	qh, err := DecodeQueryHit(payload)
	if err != nil {
		p.logf("bad queryhit from %s: %v", p.conn.RemoteAddr(), err)
		return nil
	}
	if p.opts.routing != nil {
		// Learn the route to the answering servent before anything else,
		// so a PUSH for it can follow this hit back out, whether the hit
		// is relayed or delivered here.
		p.opts.routing.setServent(qh.ServentID, p.pc)
		// If this hit answers a query we forwarded, route it back along the
		// reverse path instead of delivering it locally.
		if upstream, ok := p.opts.routing.getReverse(hdr.ID); ok {
			if fwdTTL, ok2 := forwardTTL(hdr.TTL); ok2 {
				fwdHdr := Header{
					ID:     hdr.ID,
					Type:   MsgQueryHit,
					TTL:    fwdTTL,
					Hops:   forwardHops(hdr.Hops),
					Length: uint32(len(payload)),
				}
				fwdBuf := fwdHdr.AppendTo(nil)
				fwdBuf = append(fwdBuf, payload...)
				_ = upstream.write(fwdBuf)
			}
			p.logf("forwarding queryhit upstream: id=%x hits=%d", hdr.ID, len(qh.Hits))
			return nil
		}
	}
	if p.opts.searches != nil {
		p.opts.searches.deliver(hdr.ID, qh)
	}
	if p.opts.OnQueryHit != nil {
		p.opts.OnQueryHit(p.conn.RemoteAddr(), hdr.ID, qh)
	}
	p.logf("queryhit from %s: id=%x hits=%d", p.conn.RemoteAddr(), hdr.ID, len(qh.Hits))
	return nil
}
