// SPDX-License-Identifier: GPL-3.0-or-later

package gnutella

import (
	"bufio"
	"context"
	"net"
	"testing"
	"time"
)

func TestIsUltrapeerHeader(t *testing.T) {
	cases := []struct {
		name string
		head string
		want bool
	}{
		{"ultrapeer true", "GNUTELLA/0.6 200 OK\r\nX-Ultrapeer: True\r\n\r\n", true},
		{"ultrapeer lower case", "GNUTELLA/0.6 200 OK\r\nX-Ultrapeer: true\r\n\r\n", true},
		{"leaf false", "GNUTELLA/0.6 200 OK\r\nX-Ultrapeer: False\r\n\r\n", false},
		{"header absent", "GNUTELLA/0.6 200 OK\r\nUser-Agent: x\r\n\r\n", false},
		{"only needed", "GNUTELLA/0.6 200 OK\r\nX-Ultrapeer-Needed: True\r\n\r\n", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			hs, err := ParseHandshake([]byte(c.head))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if got := hs.IsUltrapeer(); got != c.want {
				t.Errorf("IsUltrapeer() = %v, want %v", got, c.want)
			}
		})
	}
}

func TestAcceptClassifiesUltrapeerLink(t *testing.T) {
	for _, tc := range []struct {
		name string
		hdr  Field
		want bool
	}{
		{"remote ultrapeer", Field{"X-Ultrapeer", "True"}, true},
		{"remote leaf", Field{"X-Ultrapeer", "False"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local, remote := net.Pipe()
			defer local.Close()
			defer remote.Close()
			pc := &peerConn{conn: local, addr: local.RemoteAddr()}
			p, r, stop := newPeer(context.Background(), pc, true, Options{}, local.LocalAddr())
			defer stop()

			remoteDone := make(chan error, 1)
			go func() {
				if err := remote.SetDeadline(time.Now().Add(testDeadline)); err != nil {
					remoteDone <- err
					return
				}
				if _, err := remote.Write(ConnectRequest(tc.hdr, Field{"User-Agent", "test"})); err != nil {
					remoteDone <- err
					return
				}
				if _, err := ReadHandshake(bufio.NewReader(remote)); err != nil {
					remoteDone <- err
					return
				}
				_, err := remote.Write(OKReply())
				remoteDone <- err
			}()

			if _, _, err := p.accept(r); err != nil {
				t.Fatalf("accept: %v", err)
			}
			if err := <-remoteDone; err != nil {
				t.Fatalf("remote: %v", err)
			}
			if got := pc.ultrapeer.Load(); got != tc.want {
				t.Errorf("link ultrapeer = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestConnectClassifiesUltrapeerLink(t *testing.T) {
	for _, tc := range []struct {
		name string
		hdr  Field
		want bool
	}{
		{"remote ultrapeer", Field{"X-Ultrapeer", "True"}, true},
		{"remote leaf", Field{"X-Ultrapeer", "False"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local, remote := net.Pipe()
			defer local.Close()
			defer remote.Close()
			pc := &peerConn{conn: local, addr: local.RemoteAddr()}
			p, r, stop := newPeer(context.Background(), pc, false, Options{}, local.LocalAddr())
			defer stop()

			answered := make(chan error, 1)
			go func() {
				if err := remote.SetDeadline(time.Now().Add(testDeadline)); err != nil {
					answered <- err
					return
				}
				rr := bufio.NewReader(remote)
				if _, err := ReadHandshake(rr); err != nil {
					answered <- err
					return
				}
				if _, err := remote.Write(OKReply(tc.hdr)); err != nil {
					answered <- err
					return
				}
				_, err := ReadHandshake(rr)
				answered <- err
			}()

			if _, err := p.connect(r); err != nil {
				t.Fatalf("connect: %v", err)
			}
			if err := <-answered; err != nil {
				t.Fatalf("remote: %v", err)
			}
			if got := pc.ultrapeer.Load(); got != tc.want {
				t.Errorf("link ultrapeer = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestUltrapeerLinksCountsOnlyGnutellaUltrapeers(t *testing.T) {
	e := &Engine{peers: make(map[*peerConn]struct{})}
	ultra := &peerConn{}
	ultra.ultrapeer.Store(true)
	leaf := &peerConn{}
	g2Ultra := &peerConn{}
	g2Ultra.ultrapeer.Store(true)
	g2Ultra.g2.Store(true)
	for _, pc := range []*peerConn{ultra, leaf, g2Ultra} {
		e.peers[pc] = struct{}{}
	}
	if got := e.UltrapeerLinks(); got != 1 {
		t.Errorf("UltrapeerLinks() = %d, want 1", got)
	}
}
