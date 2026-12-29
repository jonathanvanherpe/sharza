// SPDX-License-Identifier: GPL-3.0-or-later

package ed2k

import (
	"bytes"
	"testing"
)

func FuzzHello(f *testing.F) {
	f.Add([]byte{})
	f.Add(Hello{Hash: [16]byte{1}, ClientID: 2, Port: 3, Tags: []Tag{{Type: 0x02, Key: 0x01, Str: "x"}}}.Marshal())
	f.Fuzz(func(t *testing.T, data []byte) {
		h, err := DecodeHello(data)
		if err != nil {
			return
		}
		b := h.Marshal()
		g, err := DecodeHello(b)
		if err != nil {
			t.Fatalf("re-decode failed: %v", err)
		}
		if !bytes.Equal(g.Marshal(), b) {
			t.Fatalf("round-trip mismatch")
		}
	})
}

func FuzzHelloAnswer(f *testing.F) {
	f.Add([]byte{})
	f.Add(HelloAnswer{Hash: [16]byte{1}, ClientID: 2, Port: 3, Tags: []Tag{{Type: 0x02, Key: 0x01, Str: "x"}}, ServerIP: [4]byte{1, 2, 3, 4}, ServerPort: 5}.Marshal())
	f.Fuzz(func(t *testing.T, data []byte) {
		a, err := DecodeHelloAnswer(data)
		if err != nil {
			return
		}
		b := a.Marshal()
		g, err := DecodeHelloAnswer(b)
		if err != nil {
			t.Fatalf("re-decode failed: %v", err)
		}
		if !bytes.Equal(g.Marshal(), b) {
			t.Fatalf("round-trip mismatch")
		}
	})
}

// TestDecodeHelloServerTrailer pins the C2C hello framing amuled requires: the
// tag list is followed by the sender's server IP and port (6 bytes). Those
// bytes are accepted; any other trailing length is still rejected.
func TestDecodeHelloServerTrailer(t *testing.T) {
	base := Hello{Hash: [16]byte{1}, ClientID: 2, Port: 3}.Marshal()
	if _, err := DecodeHello(base); err != nil {
		t.Fatalf("bare hello: %v", err)
	}
	if _, err := DecodeHello(append(append([]byte{}, base...), helloServerTrailer[:]...)); err != nil {
		t.Fatalf("hello with server trailer: %v", err)
	}
	for _, n := range []int{1, 5, 7} {
		if _, err := DecodeHello(append(append([]byte{}, base...), make([]byte, n)...)); err == nil {
			t.Errorf("hello with %d trailing bytes: want error", n)
		}
	}
}
