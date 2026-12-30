// SPDX-License-Identifier: GPL-3.0-or-later

package gnutella

// Connect-back probes, as gtk-gnutella sends them: a vendor message (type
// 0x31) with the vendor code "BEAR", selector 7 and version 1, carrying the
// port the sender listens on. The receiver dials that port back at the
// sender's address. A dial-back that arrives from a host we asked is the
// evidence that we are reachable from outside.

import (
	"encoding/binary"
	"net"
	"strconv"
	"sync"
	"time"
)

// MsgVendor is the vendor-specific payload type.
const MsgVendor byte = 0x31

const (
	bearCode               = "BEAR"
	bearConnectBackID      = 7
	bearConnectBackVersion = 1
	connectBackPayloadSize = 10
	connectBackDialTimeout = 10 * time.Second
	// connectBackWindow is how long a request stays open for a dial-back.
	connectBackWindow = 2 * time.Minute
)

// EncodeConnectBack builds the payload asking a peer to dial port back.
func EncodeConnectBack(port uint16) []byte {
	b := make([]byte, connectBackPayloadSize)
	copy(b[0:4], bearCode)
	binary.LittleEndian.PutUint16(b[4:6], bearConnectBackID)
	binary.LittleEndian.PutUint16(b[6:8], bearConnectBackVersion)
	binary.LittleEndian.PutUint16(b[8:10], port)
	return b
}

// DecodeConnectBack returns the port from a connect-back payload. It rejects
// any other vendor code, selector, version, length, or a zero port.
func DecodeConnectBack(payload []byte) (uint16, bool) {
	if len(payload) != connectBackPayloadSize || string(payload[0:4]) != bearCode {
		return 0, false
	}
	if binary.LittleEndian.Uint16(payload[4:6]) != bearConnectBackID ||
		binary.LittleEndian.Uint16(payload[6:8]) != bearConnectBackVersion {
		return 0, false
	}
	port := binary.LittleEndian.Uint16(payload[8:10])
	if port == 0 {
		return 0, false
	}
	return port, true
}

// reachability records the connect-back requests this servent has sent and
// whether any of them was answered by a dial-back from the asked host.
type reachability struct {
	mu        sync.Mutex
	pending   map[string]time.Time
	reachable bool
}

func newReachability() *reachability {
	return &reachability{pending: make(map[string]time.Time)}
}

// expect records that a connect-back was asked of host at now.
func (r *reachability) expect(host string, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.pending[host] = now.Add(connectBackWindow)
}

// confirm reports a dial-back from host. Only a host with an open request
// counts; an unsolicited inbound connection changes nothing.
func (r *reachability) confirm(host string, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	deadline, ok := r.pending[host]
	if !ok {
		return false
	}
	delete(r.pending, host)
	if now.After(deadline) {
		return false
	}
	r.reachable = true
	return true
}

// Reachable reports whether a dial-back has ever confirmed this servent.
func (r *reachability) Reachable() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.reachable
}

// handleConnectBack dials the port a peer asked for, back at the peer's
// address. The probe connection is closed at once; the dial is the message.
func (p *peer) handleConnectBack(payload []byte) {
	port, ok := DecodeConnectBack(payload)
	if !ok {
		p.logf("ignoring malformed vendor message from %s", p.conn.RemoteAddr())
		return
	}
	host, _, err := net.SplitHostPort(p.conn.RemoteAddr().String())
	if err != nil {
		return
	}
	addr := net.JoinHostPort(host, strconv.Itoa(int(port)))
	p.logf("connect-back requested by %s: dialing %s", p.conn.RemoteAddr(), addr)
	go func() {
		c, err := net.DialTimeout("tcp", addr, connectBackDialTimeout)
		if err != nil {
			p.logf("connect-back to %s failed: %v", addr, err)
			return
		}
		_ = c.Close()
	}()
}
