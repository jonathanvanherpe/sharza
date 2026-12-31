// SPDX-License-Identifier: GPL-3.0-or-later

package gnutella

// The Gnutella engine: one listener for inbound peers, one dial loop
// per configured peer address, and a goroutine per connection. All
// logging goes to a Logf sink that defaults to stderr, which is where
// the supervisor collects worker output.

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Dial knobs. dialTimeout bounds a single connect attempt; dialBackoff
// is the base retry delay for failed connections. The dial loop
// applies exponential backoff with a cap so repeated failures don't
// hammer peers and trigger "429 Banned" responses.
const (
	dialTimeout    = 10 * time.Second
	dialBackoff    = 5 * time.Second
	dialBackoffMax = 30 * time.Second
)

// addPeerWait bounds how long AddPeer waits for its first dial attempt to
// finish. It is a backstop: a connect is bounded by dialTimeout and a
// handshake by handshakeDeadline, so the wait normally ends on the attempt's
// own outcome well before this.
const addPeerWait = 15 * time.Second

// searchTimeout is the default window Search waits for QUERYHITs after
// writing its QUERY. The window always runs to the end, so a peer that
// answers first does not cut short the peers that have not answered yet;
// see Options.SearchTimeout.
const searchTimeout = 5 * time.Second

// Options tunes an Engine. Zero values select sane defaults.
// FileEntry is a file in the local catalogue for QUERY responses.
type FileEntry struct {
	Index uint32
	Size  uint32
	Name  string
}

// Options tunes an Engine. Zero values select sane defaults.
type Options struct {
	// Listen is the address to accept connections on, host:port.
	Listen string

	// Peers lists host:port addresses to dial and keep connected.
	Peers []string

	// Caches lists GWebCache URLs queried once at Run start. Every
	// host a cache returns is fed into the same dial machinery as
	// Peers, so a fresh daemon can find peers without an operator
	// maintaining a gnutella_peers list by hand. A cache that fails
	// is logged and skipped; it never stops the engine. The U| URLs a
	// cache returns are polled one hop deep (pollCacheURLs); nothing
	// else is followed.
	Caches []string

	// cacheAllowLoopback relaxes the webcache host filter so that a
	// loopback address from a cache is kept. Production never sets it:
	// a cache handing out 127.0.0.1 is either broken or pointing us at
	// a local service, and the swarm we want is out on the network.
	// Tests set it to point a cache at a listener on 127.0.0.1, since
	// a test may not reach anything else.
	cacheAllowLoopback bool

	// KHLHosts lists UDP host:port endpoints of G2 KHL / `ukhl:` host
	// caches. Each is queried once at Run start, exactly like Caches,
	// and every host it returns is fed into the same dial machinery.
	// Each entry is a host:port or a Shareaza `ukhl:host[:port]` URI
	// (see ParseKHLEndpoint). Polling the `U|` or KHL URLs that a cache
	// hands back is out of scope: only the endpoints named here are
	// queried.
	KHLHosts []string

	// khlAllowLoopback relaxes the KHL host filter so that a loopback
	// address from an endpoint is kept. Production never sets it.
	// Tests set it to point an endpoint at a listener on 127.0.0.1.
	khlAllowLoopback bool

	// KeepAliveInterval is how often a silent connection receives an
	// empty PING. Zero means the default 90 s.
	KeepAliveInterval time.Duration

	// IdleTimeout closes a connection that has not delivered a
	// complete message within this window. Zero means 5 minutes.
	IdleTimeout time.Duration

	// Logf receives log lines. Nil logs to stderr.
	Logf func(format string, args ...any)

	// Catalogue is the local file list used to answer incoming QUERYs.
	Catalogue []FileEntry

	// SearchTimeout is the window Search waits for QUERYHITs after
	// writing its QUERY, before returning the hits it has. Zero means
	// the default 5 s.
	SearchTimeout time.Duration

	// OnQueryHit is called for every QUERYHIT received from a peer,
	// with the descriptor ID the hit echoed. The id lets a caller match
	// the hit to the Search that asked for it; Engine.Search collects
	// its own hits and does not depend on this callback.
	OnQueryHit func(peer net.Addr, id [idSize]byte, qh QueryHit)

	// OnPush is called for every PUSH received from a peer. The peer is
	// the connection that delivered it. Nil means log and drop.
	OnPush func(peer net.Addr, p Push)

	// searches is the engine's in-flight search registry. Run sets it;
	// callers do not. Inbound QUERYHITs are delivered through it.
	searches *searchRegistry

	// routing is the engine's query forwarding table. Run sets it;
	// callers do not. Inbound QUERYs are forwarded through it.
	routing *routingTable

	// G2TCP accepts inbound Gnutella2 TCP links, a CONNECT whose Accept
	// names application/x-gnutella2. Off by default: such a CONNECT is
	// refused with 406, as it was before G2 links existed. It does not
	// enable G2 over UDP, and outbound G2 links are made by DialG2 only.
	G2TCP bool

	// LivePeers returns the engine's live peer connections. Run populates
	// it; callers do not. Used by peers to forward queries.
	LivePeers func() []*peerConn
}

func (o Options) withDefaults() Options {
	if o.KeepAliveInterval <= 0 {
		o.KeepAliveInterval = 90 * time.Second
	}
	if o.IdleTimeout <= 0 {
		o.IdleTimeout = 5 * time.Minute
	}
	if o.SearchTimeout <= 0 {
		o.SearchTimeout = searchTimeout
	}
	if o.Logf == nil {
		o.Logf = func(format string, args ...any) {
			fmt.Fprintf(os.Stderr, "sharzad: gnutella: "+format+"\n", args...)
		}
	}
	return o
}

func (o Options) logf() func(format string, args ...any) {
	return o.withDefaults().Logf
}

// Engine accepts and maintains Gnutella 0.6 peer connections.
type peerConn struct {
	conn net.Conn
	addr net.Addr
	mu   sync.Mutex
	// g2 is set once the handshake has agreed to a Gnutella2 TCP link.
	// A G2 link carries G2 frames only, so Gnutella forwarding skips it.
	g2 atomic.Bool
	// ultrapeer is set once the handshake shows the remote declared
	// X-Ultrapeer: True. It classifies the link only; it changes nothing
	// about how the link is served.
	ultrapeer atomic.Bool
	// established, when set, is called once the handshake has agreed. It
	// is nil unless AddPeer is waiting on this attempt.
	established func()
}

// write sends b to the peer connection, serialising concurrent writers.
func (pc *peerConn) write(b []byte) error {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	if err := pc.conn.SetWriteDeadline(time.Now().Add(writeTimeout)); err != nil {
		return err
	}
	_, err := pc.conn.Write(b)
	return err
}

type Engine struct {
	mu      sync.Mutex
	started bool

	opts  Options
	ln    net.Listener
	laddr net.Addr
	ready chan struct{}
	wg    sync.WaitGroup

	peers map[*peerConn]struct{}

	// searches correlates inbound QUERYHITs with the Search that asked
	// for them, by descriptor ID.
	searches *searchRegistry

	// routing is the engine's query forwarding table.
	routing *routingTable

	// reach tracks connect-back requests and whether a dial-back has
	// confirmed this servent is reachable from outside.
	reach *reachability

	// dialed records every address a dial loop has been started for,
	// so a host listed by both the config and a webcache (or by two
	// caches) gets one loop, not two competing connections.
	dialed map[string]struct{}

	// closing is set under mu just before Run waits for its goroutines.
	// AddPeer checks it under the same lock, so a dial loop can never be
	// added after Wait has started.
	closing bool
}

// New returns an idle engine. Call Run with the desired options.
func New() *Engine {
	return &Engine{
		ready:    make(chan struct{}),
		peers:    make(map[*peerConn]struct{}),
		dialed:   make(map[string]struct{}),
		searches: newSearchRegistry(),
		routing:  newRoutingTable(),
		reach:    newReachability(),
	}
}

// Reachable reports whether a connect-back dial has confirmed that this
// servent accepts inbound connections.
func (e *Engine) Reachable() bool {
	return e.reach.Reachable()
}

// RequestConnectBack asks every live Gnutella link to dial our listen port
// back. It returns how many links were asked. Reachable turns true once a
// dial-back arrives from one of them.
func (e *Engine) RequestConnectBack() int {
	if e.laddr == nil {
		return 0
	}
	_, portStr, err := net.SplitHostPort(e.laddr.String())
	if err != nil {
		return 0
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return 0
	}
	payload := EncodeConnectBack(uint16(port))

	e.mu.Lock()
	links := make([]*peerConn, 0, len(e.peers))
	for pc := range e.peers {
		if !pc.g2.Load() {
			links = append(links, pc)
		}
	}
	e.mu.Unlock()

	sent := 0
	now := time.Now()
	for _, pc := range links {
		host, _, err := net.SplitHostPort(pc.addr.String())
		if err != nil {
			continue
		}
		hdr := Header{ID: newDescriptorID(), Type: MsgVendor, TTL: 1, Length: uint32(len(payload))}
		msg := append(hdr.AppendTo(nil), payload...)
		// Expect the dial-back before the request leaves, so a fast
		// dial-back cannot arrive before the request is recorded.
		e.reach.expect(host, now)
		if err := pc.write(msg); err != nil {
			continue
		}
		sent++
	}
	return sent
}

// Ready is closed once Run has bound the listener. It never closes if
// Run fails before binding.
func (e *Engine) Ready() <-chan struct{} {
	return e.ready
}

// Addr returns the bound listener address (with the real port, even if
// Listen asked for port 0). Valid after Ready.
func (e *Engine) Addr() net.Addr {
	return e.laddr
}

// Run binds the listener, dials the configured peers, and serves until
// ctx is cancelled. It returns nil on a clean shutdown and an error
// only on a genuine failure, so a supervisor can restart the worker on
// error and treat a nil return as "told to stop".
func (e *Engine) Run(ctx context.Context, opts Options) error {
	e.mu.Lock()
	if e.started {
		e.mu.Unlock()
		return errors.New("gnutella: engine already running")
	}
	e.started = true
	e.opts = opts.withDefaults()
	// Every peer gets this engine's registry, so a QUERYHIT delivered on
	// any connection can be matched to the Search that is waiting for it.
	e.opts.searches = e.searches
	// Every peer gets this engine's forwarding table, so QUERYs can be
	// forwarded and QUERYHITs routed back along the reverse path.
	e.opts.routing = e.routing
	// Every peer can reach the live peer set, so forwarding can target
	// peers other than the one the message came from.
	e.opts.LivePeers = func() []*peerConn {
		e.mu.Lock()
		defer e.mu.Unlock()
		out := make([]*peerConn, 0, len(e.peers))
		for pc := range e.peers {
			if pc.g2.Load() {
				continue
			}
			out = append(out, pc)
		}
		return out
	}
	e.mu.Unlock()

	ln, err := net.Listen("tcp", e.opts.Listen)
	if err != nil {
		return fmt.Errorf("gnutella: listen %s: %w", e.opts.Listen, err)
	}
	e.ln = ln
	e.laddr = ln.Addr()
	close(e.ready)
	logf := e.opts.Logf

	logf("listening on %s (%d peer(s), %d cache(s) configured)",
		ln.Addr(), len(e.opts.Peers), len(e.opts.Caches))
	for _, addr := range e.opts.Peers {
		e.startDial(ctx, addr)
	}
	// Caches are fetched concurrently with serving: a slow or dead
	// webcache delays only its own hosts, never the listener, and the
	// dial loops it discovers are the same ones a configured peer gets.
	for _, cacheURL := range e.opts.Caches {
		e.wg.Add(1)
		go e.cacheLoop(ctx, cacheURL)
	}
	// KHL endpoints are fetched concurrently with serving, exactly
	// like caches: one slow or dead endpoint delays only its own
	// hosts, never the listener.
	for _, endpoint := range e.opts.KHLHosts {
		e.wg.Add(1)
		go e.khlLoop(ctx, endpoint)
	}

	// Closing the listener is how Accept is unblocked when the context
	// ends; connections themselves are closed by each serveConn.
	stopClose := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stopClose()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				break
			}
			return fmt.Errorf("gnutella: accept: %w", err)
		}
		pc := &peerConn{conn: conn, addr: conn.RemoteAddr()}
		if host, _, err := net.SplitHostPort(conn.RemoteAddr().String()); err == nil {
			e.reach.confirm(host, time.Now())
		}
		e.mu.Lock()
		e.peers[pc] = struct{}{}
		e.mu.Unlock()
		e.wg.Add(1)
		go func(c net.Conn, pc *peerConn) {
			defer e.wg.Done()
			if err := serveConn(ctx, pc, true, e.opts, e.laddr); err != nil {
				logf("inbound %s: %v", c.RemoteAddr(), err)
			}
			e.mu.Lock()
			delete(e.peers, pc)
			e.mu.Unlock()
		}(conn, pc)
	}

	// Wait is safe from Add-after-Wait because every goroutine that
	// can still Add is itself counted: the accept loop's handlers
	// (added before this point), the dial loops started from Run, and
	// the cache loops started from Run, whose startDial calls happen
	// while their own count is still held.
	e.mu.Lock()
	e.closing = true
	e.mu.Unlock()
	e.wg.Wait()
	logf("stopped")
	return nil
}

// UltrapeerLinks counts the live Gnutella links whose remote declared
// X-Ultrapeer: True. Gnutella2 links are not counted.
func (e *Engine) UltrapeerLinks() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for pc := range e.peers {
		if pc.ultrapeer.Load() && !pc.g2.Load() {
			n++
		}
	}
	return n
}

// AddPeer starts a dial loop for addr after Run has started, exactly as a
// configured peer is dialled: it retries with backoff and survives the
// peer going away. It is how a job's Gnutella source is made reachable
// without restarting the engine. Calling it for an address already dialled
// is a no-op. It returns an error before Run has started or after Run has
// begun to stop, so the caller knows the address was not dialled.
//
// For a new address AddPeer returns once the first attempt has finished:
// the handshake has agreed, or the connect or handshake has failed. A caller
// that searches next therefore sees the peer. Otherwise the search runs
// before the link exists, finds nothing, and waits out the caller's whole
// retry interval. The wait is bounded by addPeerWait and by ctx.
func (e *Engine) AddPeer(ctx context.Context, addr string) error {
	e.mu.Lock()
	if !e.started {
		e.mu.Unlock()
		return errors.New("gnutella: add peer: engine not running")
	}
	if e.closing {
		e.mu.Unlock()
		return errors.New("gnutella: add peer: engine is stopping")
	}
	if _, dup := e.dialed[addr]; dup {
		e.mu.Unlock()
		return nil
	}
	e.dialed[addr] = struct{}{}
	first := make(chan struct{})
	firstOnce := sync.OnceFunc(func() { close(first) })
	e.wg.Add(1)
	go e.dialLoop(ctx, addr, firstOnce)
	e.mu.Unlock()

	timer := time.NewTimer(addPeerWait)
	defer timer.Stop()
	select {
	case <-first:
	case <-ctx.Done():
	case <-timer.C:
	}
	return nil
}

// startDial starts the per-peer dial loop for addr exactly once.
// Configured Peers and the hosts a webcache returns go through this one
// path, so a dead node retries with the same dialBackoff whichever
// source named it, and the same address never gets two loops fighting
// over it.
//
// Every caller is either Run itself or a cacheLoop goroutine the
// WaitGroup already counts, so the Add here is safe against Wait: the
// counter is never zero while a caller is still running.
func (e *Engine) startDial(ctx context.Context, addr string) {
	e.mu.Lock()
	if _, dup := e.dialed[addr]; dup {
		e.mu.Unlock()
		return
	}
	e.dialed[addr] = struct{}{}
	e.mu.Unlock()

	e.wg.Add(1)
	go e.dialLoop(ctx, addr, nil)
}

// cacheLoop fetches one webcache and hands every host it returns to
// startDial. A failure is logged and dropped: the client does not retry
// (the dial loops own retrying), and one bad cache must not stop the
// engine or the other caches.
func (e *Engine) cacheLoop(ctx context.Context, cacheURL string) {
	defer e.wg.Done()
	logf := e.opts.Logf

	res, err := e.fetchCache(ctx, cacheURL)
	if err != nil {
		logf("cache %s: %v", cacheURL, err)
		return
	}
	logf("cache %s: %d host(s), %d url(s)", cacheURL, len(res.Hosts), len(res.URLs))
	for _, in := range res.Info {
		// Kept (in res.Info) for pacing; nothing paces on them yet,
		// so they are logged where an operator can see them.
		logf("cache %s: %s=%s", cacheURL, in.Key, in.Value)
	}
	for _, h := range res.Hosts {
		e.startDial(ctx, h.Addr)
	}
	// The U| caches this one lists are polled one hop deep. Their hosts
	// go through the same startDial, and only after this cache's own
	// hosts are already dialing, so a slow polled cache delays only
	// its own hosts. The origin is marked visited so a self-listing
	// cache is not fetched again.
	polled := pollCacheURLs(ctx, map[string]bool{cacheURL: true}, res.URLs, 1,
		e.opts.cacheAllowLoopback, logf)
	for _, h := range polled.Hosts {
		e.startDial(ctx, h.Addr)
	}
}

// fetchCache is FetchHosts with the engine's loopback policy applied.
func (e *Engine) fetchCache(ctx context.Context, cacheURL string) (CacheResult, error) {
	if e.opts.cacheAllowLoopback {
		return fetchHosts(ctx, cacheURL, true)
	}
	return FetchHosts(ctx, cacheURL)
}

// khlLoop fetches one KHL endpoint and hands every host it returns to
// startDial. A failure is logged and dropped: the client does not retry
// (the dial loops own retrying), and one bad endpoint must not stop the
// engine or the other endpoints.
func (e *Engine) khlLoop(ctx context.Context, endpoint string) {
	defer e.wg.Done()
	logf := e.opts.Logf

	// An endpoint may be written as a Shareaza `ukhl:host[:port]` URI
	// or a bare host:port; both resolve to the UDP address queried.
	addr, ok := ParseKHLEndpoint(endpoint)
	if !ok {
		logf("khl %s: not a host[:port] or ukhl: endpoint", endpoint)
		return
	}
	hosts, err := e.fetchKHL(ctx, addr)
	if err != nil {
		logf("khl %s: %v", endpoint, err)
		return
	}
	logf("khl %s: %d host(s)", endpoint, len(hosts))
	for _, h := range hosts {
		e.startDial(ctx, h.Addr)
	}
}

// fetchKHL is fetchKHLHosts with the engine's loopback policy applied.
func (e *Engine) fetchKHL(ctx context.Context, endpoint string) ([]KHLHost, error) {
	if e.opts.khlAllowLoopback {
		return fetchKHLHosts(ctx, endpoint, true)
	}
	return FetchKHLHosts(ctx, endpoint)
}

// dialLoop keeps one outbound peer connected. It retries forever with
// exponential backoff capped at dialBackoffMax: a peer that is down at
// startup may come up later, and a refusal may become an acceptance
// when the far side frees a slot.
//
// first, when not nil, is called once the first attempt has finished: the
// handshake agreed, or the attempt failed before that. It is a sync.OnceFunc,
// so later attempts calling it again are harmless.
func (e *Engine) dialLoop(ctx context.Context, addr string, first func()) {
	defer e.wg.Done()
	logf := e.opts.Logf
	delay := dialBackoff
	for {
		conn, err := net.DialTimeout("tcp", addr, dialTimeout)
		if err != nil {
			logf("dial %s failed: %v (retrying in %s)", addr, err, delay)
			signal(first)
		} else {
			pc := &peerConn{conn: conn, addr: conn.RemoteAddr(), established: first}
			e.mu.Lock()
			e.peers[pc] = struct{}{}
			e.mu.Unlock()
			if err := serveConn(ctx, pc, false, e.opts, e.laddr); err != nil && ctx.Err() == nil {
				logf("peer %s: %v", addr, err)
			}
			// A handshake that failed never reached established. Release
			// the waiter now rather than at its backstop.
			signal(first)
			e.mu.Lock()
			delete(e.peers, pc)
			e.mu.Unlock()
			delay = dialBackoff
			select {
			case <-ctx.Done():
				return
			case <-time.After(delay):
				continue
			}
		}
		delay = delay * 2
		if delay > dialBackoffMax {
			delay = dialBackoffMax
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}

// signal calls f if it is set.
func signal(f func()) {
	if f != nil {
		f()
	}
}

// Downloader returns a transfer for one hit delivered to OnQueryHit,
// wired to the engine's log sink. It is the convenience that turns the
// QueryHit/FileHit pair a callback receives into a file transfer in one
// call:
//
//	opts.OnQueryHit = func(_ net.Addr, _ [idSize]byte, qh QueryHit) {
//		for _, h := range qh.Hits {
//			d := eng.Downloader(qh, h)
//			go func() { _, _ = d.Fetch(ctx, dir) }()
//		}
//	}
//
// The engine holds no job state for the transfer: Fetch writes only to
// the directory the caller passes, exactly like NewDownloader does.
func (e *Engine) Downloader(qh QueryHit, hit FileHit) *Downloader {
	e.mu.Lock()
	logf := e.opts.Logf
	e.mu.Unlock()
	d := NewDownloader(qh, hit)
	d.Logf = logf
	return d
}

// FetchViaPush runs a push-assisted download: when the hit's advertised
// address cannot be reached directly, it sends a PUSH to the peer that
// delivered the hit, asking that peer to connect back to this engine's
// callback listener, then completes the transfer over that inbound
// connection using the same GET/resume/size-check logic as Fetch.
func (e *Engine) FetchViaPush(ctx context.Context, qh QueryHit, hit FileHit, dir string) (DownloadResult, error) {
	d := e.Downloader(qh, hit)
	// Try the direct path first; push is only needed when it fails.
	// Bound the attempt so an unresponsive (but TCP-open) advertised
	// address cannot stall the push path.
	dctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	res, err := d.Fetch(dctx, dir)
	if err == nil {
		return res, nil
	}
	// The PUSH goes back the way the hit came: to the peer whose route
	// the QUERYHIT taught us for this servent. Only a hit with no servent
	// trailer has no such route, and then any live peer is the best guess.
	e.mu.Lock()
	var pc *peerConn
	routed := false
	if e.routing != nil {
		pc, routed = e.routing.getServent(qh.ServentID)
	}
	if pc == nil {
		for p := range e.peers {
			pc = p
			break
		}
	}
	logf := e.opts.Logf
	e.mu.Unlock()
	if logf != nil {
		logf("direct fetch failed, trying push: %v", err)
	}

	if pc == nil {
		return DownloadResult{}, errors.New("gnutella: push: no peer connection")
	}
	if logf != nil && !routed {
		logf("push: no servent route for %x, sending to an arbitrary peer", qh.ServentID)
	}

	// Callback listener on an ephemeral port, so the pushed connection
	// does not collide with the engine's own accept loop.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		// Fall back to any available interface.
		ln, err = net.Listen("tcp", ":0")
		if err != nil {
			return DownloadResult{}, fmt.Errorf("gnutella: push listen: %w", err)
		}
	}
	defer ln.Close()

	ta, _ := ln.Addr().(*net.TCPAddr)
	ip4 := [4]byte{127, 0, 0, 1}
	if ta != nil {
		if ip := ta.IP.To4(); ip != nil {
			copy(ip4[:], ip)
		}
	}
	port := uint16(0)
	if ta != nil {
		port = uint16(ta.Port)
	}

	// The PUSH names the servent that owns the file, by the GUID the
	// QUERYHIT carried. A servent accepts a PUSH only when its leading 16
	// bytes are its own GUID, so a zero GUID would be dropped by the peer.
	push := Push{
		ServentID: qh.ServentID,
		FileIndex: hit.FileIndex,
		IP:        ip4,
		Port:      port,
	}
	hdr := Header{
		ID:     newDescriptorID(),
		Type:   MsgPush,
		TTL:    keepAliveTTL,
		Hops:   0,
		Length: uint32(len(EncodePush(push))),
	}
	msg := hdr.AppendTo(nil)
	msg = append(msg, EncodePush(push)...)
	if err := pc.write(msg); err != nil {
		return DownloadResult{}, fmt.Errorf("gnutella: push send: %w", err)
	}
	if logf != nil {
		logf("push sent: file=%d ip=%d.%d.%d.%d port=%d", hit.FileIndex, ip4[0], ip4[1], ip4[2], ip4[3], port)
	}

	// Accept one inbound connection within a bounded window.
	_ = ln.(*net.TCPListener).SetDeadline(time.Now().Add(10 * time.Second))
	conn, err := ln.Accept()
	if err != nil {
		return DownloadResult{}, fmt.Errorf("gnutella: push accept: %w", err)
	}
	defer conn.Close()

	// The pushed servent identifies itself first, with a GIV line, and
	// only then waits for our GET. Read and check that line before the
	// HTTP request goes out on the same connection.
	if err := readGIV(conn, hit, qh.ServentID); err != nil {
		return DownloadResult{}, fmt.Errorf("gnutella: push callback: %w", err)
	}

	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return conn, nil
		},
		DisableCompression: true,
	}
	client := &http.Client{Transport: transport}
	res, err = d.FetchWithClient(ctx, dir, client)
	if err != nil {
		return DownloadResult{}, err
	}
	return res, nil
}

// maxGIVLen bounds the callback line so a hostile connection cannot make
// the read run on.
const maxGIVLen = 512

// readGIV reads the callback line a pushed servent sends on the connection
// it opened back to us: "GIV <index>:<servent GUID hex>/<name>", then a
// blank line. It fails unless the index is the file this push asked for,
// and, when the QUERYHIT carried a GUID, unless the GUID matches it. The
// line is read byte by byte, so no byte past the blank line is consumed
// and the HTTP exchange that follows starts exactly where the peer does.
func readGIV(conn net.Conn, hit FileHit, servent [16]byte) error {
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	var line []byte
	newlines := 0
	one := make([]byte, 1)
	for {
		if len(line) >= maxGIVLen {
			return fmt.Errorf("GIV line longer than %d bytes", maxGIVLen)
		}
		if _, err := io.ReadFull(conn, one); err != nil {
			return fmt.Errorf("read GIV: %w", err)
		}
		line = append(line, one[0])
		switch one[0] {
		case '\n':
			newlines++
			if newlines == 2 {
				text := strings.TrimRight(string(line), "\r\n")
				return checkGIV(text, hit, servent)
			}
		case '\r':
		default:
			newlines = 0
		}
	}
}

// checkGIV validates one GIV line (without its terminators) against the
// push that asked for it.
func checkGIV(text string, hit FileHit, servent [16]byte) error {
	body, ok := strings.CutPrefix(text, "GIV ")
	if !ok {
		return fmt.Errorf("not a GIV line: %q", text)
	}
	idx, rest, ok := strings.Cut(body, ":")
	if !ok {
		return fmt.Errorf("GIV line has no index separator: %q", text)
	}
	index, err := strconv.ParseUint(strings.TrimSpace(idx), 10, 32)
	if err != nil {
		return fmt.Errorf("GIV index %q: %w", idx, err)
	}
	if uint32(index) != hit.FileIndex {
		return fmt.Errorf("GIV for file %d, push asked for %d", index, hit.FileIndex)
	}
	guidHex, _, _ := strings.Cut(rest, "/")
	guid, err := hex.DecodeString(strings.TrimSpace(guidHex))
	if err != nil || len(guid) != 16 {
		return fmt.Errorf("GIV servent GUID %q is not 16 bytes of hex", guidHex)
	}
	if servent != ([16]byte{}) && !bytes.Equal(guid, servent[:]) {
		return fmt.Errorf("GIV from servent %x, queryhit named %x", guid, servent)
	}
	return nil
}

// Aliases for FetchViaPush.
func (e *Engine) FetchPush(ctx context.Context, qh QueryHit, hit FileHit, dir string) (DownloadResult, error) {
	return e.FetchViaPush(ctx, qh, hit, dir)
}
func (e *Engine) PushFetch(ctx context.Context, qh QueryHit, hit FileHit, dir string) (DownloadResult, error) {
	return e.FetchViaPush(ctx, qh, hit, dir)
}
func (e *Engine) FetchViaPushConn(ctx context.Context, qh QueryHit, hit FileHit, dir string) (DownloadResult, error) {
	return e.FetchViaPush(ctx, qh, hit, dir)
}

// Search sends one QUERY to every live peer, collects the QUERYHITs that
// echo its descriptor ID within SearchTimeout, and returns them.
//
// The query is registered before it is written: a peer on a fast link can
// answer before the write call returns, and an unregistered ID would drop
// that answer. Only hits echoing this query's own ID are returned; a hit
// under any other ID answers a different query and is left to the
// OnQueryHit callback.
//
// The collection window always runs to SearchTimeout, so a peer answering
// first does not cut short the peers that have not answered yet; that is
// what makes the timeout path return partial hits and no error. The error
// return is the first write error, if any, so a search that reached no
// peer says why alongside whatever it did collect. No live peer is not an
// error: the search simply finds nothing.
func (e *Engine) Search(text string) ([]QueryHit, error) {
	q := Query{MinSpeed: QueryFlagMark, Search: text}
	payload := EncodeQuery(q)
	hdr := Header{
		ID:     newDescriptorID(),
		Type:   MsgQuery,
		TTL:    7, // direct peer, TTL can be modest
		Hops:   0,
		Length: uint32(len(payload)),
	}
	buf := hdr.AppendTo(nil)
	buf = append(buf, payload...)

	e.mu.Lock()
	peers := make([]*peerConn, 0, len(e.peers))
	for pc := range e.peers {
		peers = append(peers, pc)
	}
	reg := e.searches
	timeout := e.opts.SearchTimeout
	e.mu.Unlock()

	if len(peers) == 0 {
		return nil, nil
	}

	// Register before any write: the answer can arrive first.
	reg.register(hdr.ID)
	// Mark our own descriptor ID as seen so a looped copy of our
	// query that comes back to us is dropped instead of re-answered.
	if e.opts.routing != nil {
		e.opts.routing.markSeen(hdr.ID)
	}

	var (
		wg       sync.WaitGroup
		written  atomic.Int32
		errMu    sync.Mutex
		firstErr error
	)
	for _, pc := range peers {
		wg.Add(1)
		go func(pc *peerConn) {
			defer wg.Done()
			pc.mu.Lock()
			defer pc.mu.Unlock()
			err := pc.conn.SetWriteDeadline(time.Now().Add(writeTimeout))
			if err == nil {
				_, err = pc.conn.Write(buf)
			}
			if err != nil {
				errMu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				errMu.Unlock()
				return
			}
			written.Add(1)
		}(pc)
	}
	wg.Wait()

	// Wait out the collection window so late hits are collected. If no
	// write succeeded there is no peer that can answer, so the wait would
	// only delay an empty result.
	if written.Load() > 0 {
		timer := time.NewTimer(timeout)
		<-timer.C
	}

	errMu.Lock()
	err := firstErr
	errMu.Unlock()
	return reg.close(hdr.ID), err
}
