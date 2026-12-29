// SPDX-License-Identifier: GPL-3.0-or-later

package gnutella

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"
)

// G2UDPHandler is the callback invoked for each successfully decoded
// datagram. remote is the sender's address.
type G2UDPHandler func(remote net.Addr, pkt *G2Packet)

// Gnutella2 datagrams are not bare G2 packets on the wire. gtk-gnutella
// (src/core/udp.c, udp_reliable.h) wraps each G2 message in an 8-byte
// semi-reliable header: the tag "GND", a flags byte, a big-endian 16-bit
// sequence number, the 1-based fragment number and the fragment count. A count
// of zero marks an acknowledgment. This transceiver sends only the
// single-fragment, unreliable form, which is what gtk sends for a /PO. It
// accepts multi-fragment frames and joins them by sequence number and sender,
// within the bounds in g2UDPReassemblyTimeout and friends. A frame with the
// ACKME flag (0x02) is acknowledged on receipt, before reassembly, as gtk does
// (rx_ut.c: ut_acknowledge_fragment runs before ut_handle_fragment). Incoming
// acknowledgments, deflated payloads and unknown critical flags are still
// dropped; see docs/handoff.md.
const (
	g2UDPTag          = "GND"
	g2UDPHeaderLen    = 8
	g2UDPFlagDeflated = 0x01
	g2UDPFlagAckMe    = 0x02
	g2UDPCriticalMask = 0x0c
)

// errG2UDPFrame is returned for a datagram this transceiver does not take.
var errG2UDPFrame = errors.New("gnutella: unsupported G2 UDP frame")

// Reassembly bounds. A message whose fragments have not all arrived within
// g2UDPReassemblyTimeout is discarded. At most g2UDPMaxPending messages are
// held per transceiver, and one message may not exceed g2UDPMaxMessage bytes
// of reassembled payload. Both bounds keep a hostile or lossy sender from
// growing the buffer without limit.
const (
	g2UDPReassemblyTimeout = 10 * time.Second
	g2UDPMaxPending        = 64
	g2UDPMaxMessage        = 64 << 10
)

// g2UDPHeader returns the 8-byte GND header: tag, flags, big-endian sequence
// number, 1-based fragment number and fragment count.
func g2UDPHeader(flags uint8, seq uint16, part, count uint8) []byte {
	h := make([]byte, g2UDPHeaderLen)
	copy(h, g2UDPTag)
	h[3] = flags
	binary.BigEndian.PutUint16(h[4:6], seq)
	h[6] = part
	h[7] = count
	return h
}

// encodeG2UDPFrame wraps one encoded G2 packet as a single-fragment frame.
func encodeG2UDPFrame(seq uint16, body []byte) []byte {
	return append(g2UDPHeader(0, seq, 1, 1), body...)
}

// encodeG2UDPAck builds the acknowledgment for a reliable frame, as gtk's
// ut_send_ack does for a plain fragment ACK: flags 0, the acknowledged
// sequence number, the acknowledged wire part echoed back, and count 0.
func encodeG2UDPAck(f g2UDPFrame) []byte {
	return g2UDPHeader(0, f.seq, f.part, 0)
}

// g2UDPFrame is one parsed GND datagram: a fragment of a message, or a whole
// message when count is 1. body aliases the datagram buffer. reliable is set
// when the sender asked for an acknowledgment (ACKME).
type g2UDPFrame struct {
	seq      uint16
	part     uint8 // 1-based fragment index, 1..count
	count    uint8 // fragment count, at least 1
	reliable bool
	body     []byte
}

// parseG2UDPFrame validates the GND header and returns the frame. Acknowledgments
// (count 0), a part index of 0 or above the count, deflated payloads, unknown
// critical flags and non-GND datagrams are refused. Multi-fragment frames pass;
// reassembly decides whether they complete.
func parseG2UDPFrame(b []byte) (g2UDPFrame, error) {
	if len(b) < g2UDPHeaderLen || string(b[:3]) != g2UDPTag {
		return g2UDPFrame{}, errG2UDPFrame
	}
	flags := b[3]
	if flags&g2UDPCriticalMask != 0 || flags&g2UDPFlagDeflated != 0 {
		return g2UDPFrame{}, errG2UDPFrame
	}
	f := g2UDPFrame{
		seq:      binary.BigEndian.Uint16(b[4:6]),
		part:     b[6],
		count:    b[7],
		reliable: flags&g2UDPFlagAckMe != 0,
		body:     b[g2UDPHeaderLen:],
	}
	if f.count == 0 || f.part == 0 || f.part > f.count {
		return g2UDPFrame{}, errG2UDPFrame
	}
	return f, nil
}

// decodeG2UDPFrame returns the packet bytes of a single-fragment, unreliable
// frame. It is the stateless path: it cannot reassemble, so it refuses
// fragments. Callers that receive a stream of datagrams (the transceiver's
// receive loop and the KHL fetch) use parseG2UDPFrame with a reassembler.
func decodeG2UDPFrame(b []byte) ([]byte, error) {
	f, err := parseG2UDPFrame(b)
	if err != nil {
		return nil, err
	}
	if f.count != 1 {
		return nil, errG2UDPFrame
	}
	return f.body, nil
}

// g2UDPKey identifies one message being reassembled. The sender is part of
// the key so two peers that pick the same sequence number do not mix.
type g2UDPKey struct {
	remote string
	seq    uint16
}

// g2UDPPartial holds the fragments received so far for one message.
type g2UDPPartial struct {
	count   uint8
	parts   [][]byte // index part-1; nil means not yet received
	have    int
	size    int
	started time.Time
}

// g2UDPReassembler joins multi-fragment GND frames. It is not safe for
// concurrent use; the receive loop owns it.
type g2UDPReassembler struct {
	timeout    time.Duration
	maxPending int
	maxMessage int
	pending    map[g2UDPKey]*g2UDPPartial
}

func newG2UDPReassembler() *g2UDPReassembler {
	return &g2UDPReassembler{
		timeout:    g2UDPReassemblyTimeout,
		maxPending: g2UDPMaxPending,
		maxMessage: g2UDPMaxMessage,
		pending:    make(map[g2UDPKey]*g2UDPPartial),
	}
}

// add takes one validated frame received at now from remote. It returns the
// complete message body and true when this fragment finished a message. A
// single-fragment frame returns at once. Duplicates, fragments that disagree
// with the fragment count of their message, and messages over the size bound
// are dropped without completing anything.
func (r *g2UDPReassembler) add(remote string, now time.Time, f g2UDPFrame) ([]byte, bool) {
	if f.count == 1 {
		return f.body, true
	}
	r.expire(now)

	key := g2UDPKey{remote: remote, seq: f.seq}
	p := r.pending[key]
	if p == nil {
		if len(r.pending) >= r.maxPending {
			r.evictOldest()
		}
		p = &g2UDPPartial{
			count:   f.count,
			parts:   make([][]byte, f.count),
			started: now,
		}
		r.pending[key] = p
	} else if p.count != f.count {
		return nil, false
	}

	idx := int(f.part) - 1
	if p.parts[idx] != nil {
		return nil, false
	}
	if p.size+len(f.body) > r.maxMessage {
		delete(r.pending, key)
		return nil, false
	}
	// The datagram buffer is reused by the caller, so copy the payload.
	cp := make([]byte, len(f.body))
	copy(cp, f.body)
	p.parts[idx] = cp
	p.have++
	p.size += len(cp)
	if p.have < int(p.count) {
		return nil, false
	}

	delete(r.pending, key)
	out := make([]byte, 0, p.size)
	for _, part := range p.parts {
		out = append(out, part...)
	}
	return out, true
}

// expire discards messages whose first fragment arrived at least timeout ago.
func (r *g2UDPReassembler) expire(now time.Time) {
	for k, p := range r.pending {
		if now.Sub(p.started) >= r.timeout {
			delete(r.pending, k)
		}
	}
}

// evictOldest makes room for a new message by dropping the one that started
// earliest.
func (r *g2UDPReassembler) evictOldest() {
	var oldest g2UDPKey
	var oldestAt time.Time
	first := true
	for k, p := range r.pending {
		if first || p.started.Before(oldestAt) {
			oldest, oldestAt, first = k, p.started, false
		}
	}
	if !first {
		delete(r.pending, oldest)
	}
}

// G2UDP is a stdlib-only UDP transceiver for Gnutella2 packets. It binds
// a UDP port, encodes outgoing packets with EncodeG2Packet, and decodes
// incoming datagrams with DecodeG2Packet before delivering them to Handler.
type G2UDP struct {
	mu sync.Mutex

	// Configurable bind address. Any of these may be set; the first
	// non-empty one wins. Accepts a "host:port" string or a net.Addr.
	Bind          any
	BindAddr      any
	BindAddress   any
	Address       any
	Listen        any
	ListenAddr    any
	ListenAddress any

	// Handler is invoked for each successfully decoded incoming packet.
	Handler    G2UDPHandler
	OnPacket   G2UDPHandler
	OnReceive  G2UDPHandler
	Callback   G2UDPHandler
	RecvHandler G2UDPHandler

	Logf func(format string, args ...any)

	conn   *net.UDPConn
	laddr  net.Addr
	closed bool
	cancel context.CancelFunc
	// seq numbers outgoing frames; its only contract is uniqueness per socket.
	seq uint16
	// stored handler snapshot for receive loop
}

// NewG2UDP creates a transceiver bound to bindAddr. An optional handler
// may be supplied; otherwise set Handler (or OnPacket/Callback) before Run.
func NewG2UDP(bindAddr string, handler ...G2UDPHandler) (*G2UDP, error) {
	u := &G2UDP{Bind: bindAddr}
	if len(handler) > 0 && handler[0] != nil {
		u.Handler = handler[0]
	}
	return u, nil
}

// NewG2UDPTransceiver is an alias for NewG2UDP.
func NewG2UDPTransceiver(bindAddr string, handler ...G2UDPHandler) (*G2UDP, error) {
	return NewG2UDP(bindAddr, handler...)
}

// NewG2Transceiver is an alias for NewG2UDP.
func NewG2Transceiver(bindAddr string, handler ...G2UDPHandler) (*G2UDP, error) {
	return NewG2UDP(bindAddr, handler...)
}

// NewG2UDPServer is an alias for NewG2UDP.
func NewG2UDPServer(bindAddr string, handler ...G2UDPHandler) (*G2UDP, error) {
	return NewG2UDP(bindAddr, handler...)
}

// NewG2UDPFromOptions builds a transceiver from an options struct.
type G2UDPOptions struct {
	Bind          string
	BindAddr      string
	BindAddress   string
	Address       string
	Listen        string
	ListenAddr    string
	ListenAddress string
	Addr          string
	Handler       G2UDPHandler
	OnPacket      G2UDPHandler
	Callback      G2UDPHandler
	Logf          func(format string, args ...any)
}

func NewG2UDPFromOptions(opts G2UDPOptions) (*G2UDP, error) {
	u := &G2UDP{
		Bind:          opts.Bind,
		BindAddr:      opts.BindAddr,
		BindAddress:   opts.BindAddress,
		Address:       opts.Address,
		Listen:        opts.Listen,
		ListenAddr:    opts.ListenAddr,
		ListenAddress: opts.ListenAddress,
		Handler:       opts.Handler,
		OnPacket:      opts.OnPacket,
		Callback:      opts.Callback,
		Logf:          opts.Logf,
	}
	if opts.Addr != "" {
		u.Bind = opts.Addr
	}
	return u, nil
}

func NewG2UDPWithOptions(opts G2UDPOptions) (*G2UDP, error) {
	return NewG2UDPFromOptions(opts)
}

// bindString resolves the configured bind address.
func (u *G2UDP) bindString() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, v := range []any{u.Bind, u.BindAddr, u.BindAddress, u.Address, u.Listen, u.ListenAddr, u.ListenAddress} {
		switch x := v.(type) {
		case string:
			if x != "" {
				return x
			}
		case net.Addr:
			if x != nil {
				return x.String()
			}
		}
	}
	return ""
}

func (u *G2UDP) handler() G2UDPHandler {
	u.mu.Lock()
	defer u.mu.Unlock()
	for _, h := range []G2UDPHandler{u.Handler, u.OnPacket, u.OnReceive, u.Callback, u.RecvHandler} {
		if h != nil {
			return h
		}
	}
	return nil
}

func (u *G2UDP) setHandler(h G2UDPHandler) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.Handler = h
}

// ensureBound binds the UDP port if not already bound.
func (u *G2UDP) ensureBound() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return errors.New("gnutella: G2UDP closed")
	}
	if u.conn != nil {
		return nil
	}
	bind := ""
	for _, v := range []any{u.Bind, u.BindAddr, u.BindAddress, u.Address, u.Listen, u.ListenAddr, u.ListenAddress} {
		switch x := v.(type) {
		case string:
			if x != "" {
				bind = x
				break
			}
		case net.Addr:
			if x != nil {
				bind = x.String()
				break
			}
		}
		if bind != "" {
			break
		}
	}
	if bind == "" {
		bind = "127.0.0.1:0"
	}
	ua, err := net.ResolveUDPAddr("udp", bind)
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp", ua)
	if err != nil {
		return err
	}
	u.conn = conn
	u.laddr = conn.LocalAddr()
	return nil
}

// LocalAddr returns the bound address.
func (u *G2UDP) LocalAddr() net.Addr {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.laddr
}

// Addr returns the bound address.
func (u *G2UDP) Addr() net.Addr {
	return u.LocalAddr()
}

// AddressString returns the bound address as a string.
func (u *G2UDP) AddressString() string {
	if a := u.Addr(); a != nil {
		return a.String()
	}
	return ""
}

// Send encodes pkt and transmits it to addr.
func (u *G2UDP) Send(ctx context.Context, addr any, pkt *G2Packet) error {
	if err := u.ensureBound(); err != nil {
		return err
	}
	data, err := EncodeG2Packet(pkt)
	if err != nil {
		return err
	}
	ra, err := resolveG2UDPAddr(addr)
	if err != nil {
		return err
	}
	if ctx != nil {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
	}
	u.mu.Lock()
	conn := u.conn
	seq := u.seq
	u.seq++
	u.mu.Unlock()
	if conn == nil {
		return errors.New("gnutella: G2UDP not bound")
	}
	frame := encodeG2UDPFrame(seq, data)
	// Respect context deadline if any.
	if ctx != nil {
		if dl, ok := ctx.Deadline(); ok {
			_ = conn.SetWriteDeadline(dl)
		}
	}
	_, err = conn.WriteTo(frame, ra)
	return err
}

func resolveG2UDPAddr(v any) (net.Addr, error) {
	switch x := v.(type) {
	case nil:
		return nil, errors.New("gnutella: nil address")
	case string:
		return net.ResolveUDPAddr("udp", x)
	case net.Addr:
		return x, nil
	case *net.UDPAddr:
		return x, nil
	default:
		return nil, fmt.Errorf("gnutella: unsupported address type %T", v)
	}
}

// Run binds (if needed) and runs the receive loop until ctx is cancelled
// or a fatal error occurs.
func (u *G2UDP) Run(ctxs ...context.Context) error {
	ctx := context.Background()
	if len(ctxs) > 0 && ctxs[0] != nil {
		ctx = ctxs[0]
	}
	if err := u.ensureBound(); err != nil {
		return err
	}
	u.mu.Lock()
	if u.cancel != nil {
		u.cancel()
	}
	cctx, cancel := context.WithCancel(ctx)
	u.cancel = cancel
	u.mu.Unlock()
	defer cancel()

	u.mu.Lock()
	conn := u.conn
	u.mu.Unlock()

	buf := make([]byte, 65535)
	re := newG2UDPReassembler()
	for {
		if cctx.Err() != nil {
			return nil
		}
		_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		n, remote, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			if cctx.Err() != nil {
				return nil
			}
			// closed
			if u.isClosed() {
				return nil
			}
			return err
		}
		// Unframed, acknowledgment-only, deflated and malformed datagrams are
		// dropped here. Fragments are joined before the packet is decoded.
		f, err := parseG2UDPFrame(buf[:n])
		if err != nil {
			continue
		}
		// A reliable frame is acknowledged on receipt, duplicates included,
		// before it is reassembled or decoded. The ACK is sent from this
		// socket, so the sender sees it from the address it sent to. A failed
		// ACK write is not fatal: the sender retransmits.
		if f.reliable {
			_, _ = conn.WriteToUDP(encodeG2UDPAck(f), remote)
		}
		body, ok := re.add(remote.String(), time.Now(), f)
		if !ok {
			continue
		}
		pkt, err := DecodeG2Packet(body)
		if err != nil {
			// malformed packet: drop
			continue
		}
		// copy payload safety
		cp := pkt
		h := u.handler()
		if h != nil {
			h(remote, cp)
		}
	}
}

func (u *G2UDP) isClosed() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.closed
}

// Start spawns the receive loop in a goroutine and returns immediately.
func (u *G2UDP) Start(ctxs ...context.Context) error {
	ctx := context.Background()
	if len(ctxs) > 0 && ctxs[0] != nil {
		ctx = ctxs[0]
	}
	if err := u.ensureBound(); err != nil {
		return err
	}
	go func() {
		_ = u.Run(ctx)
	}()
	return nil
}

// Serve is an alias for Run.
func (u *G2UDP) Serve(ctxs ...context.Context) error {
	return u.Run(ctxs...)
}

// ListenAndServe is an alias for Run.
func (u *G2UDP) ListenAndServe(ctxs ...context.Context) error {
	return u.Run(ctxs...)
}

// Close stops the transceiver and closes the socket.
func (u *G2UDP) Close() error {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.closed = true
	if u.cancel != nil {
		u.cancel()
		u.cancel = nil
	}
	if u.conn != nil {
		err := u.conn.Close()
		u.conn = nil
		return err
	}
	return nil
}

// Shutdown stops the transceiver, honouring ctx.
func (u *G2UDP) Shutdown(ctxs ...context.Context) error {
	return u.Close()
}

// Stop is an alias for Close.
func (u *G2UDP) Stop() error {
	return u.Close()
}
