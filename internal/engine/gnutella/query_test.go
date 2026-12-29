// SPDX-License-Identifier: GPL-3.0-or-later

package gnutella

import (
	"bytes"
	"encoding/binary"
	"testing"
)

// queryHitRecord builds one QUERYHIT result-set record the way a real
// servent writes it: index, size, the NUL-terminated name, then the
// NUL-terminated extension block. ext is the extension block without its
// terminator.
func queryHitRecord(index, size uint32, name, ext string) []byte {
	var b []byte
	b = binary.LittleEndian.AppendUint32(b, index)
	b = binary.LittleEndian.AppendUint32(b, size)
	b = append(b, name...)
	b = append(b, 0x00)
	b = append(b, ext...)
	b = append(b, 0x00)
	return b
}

// TestDecodeQueryHitSkipsExtensionBlocks covers the record gtk-gnutella
// sends for every hit: after the name comes an extension block, here a
// SHA1 URN followed by a 0x1C-separated binary extension. A decoder that
// does not consume the block reads the next hit's header as a name, which
// is what garbled the second file in the oracle browse.
func TestDecodeQueryHitSkipsExtensionBlocks(t *testing.T) {
	payload := []byte{2, 0x96, 0x1b, 127, 0, 0, 1, 0x10, 0, 0, 0}
	payload = append(payload, queryHitRecord(1, 1234, "sharzabrowse-a.bin",
		"urn:sha1:TSWPVVMAKOR5K6S352UBH6E7QHPACK66\x1c\xc3\x02TTX\x81\xff")...)
	payload = append(payload, queryHitRecord(2, 777, "sharzabrowse-b.bin", "")...)
	payload = append(payload, make([]byte, 16)...) // servent GUID trailer

	qh, err := DecodeQueryHit(payload)
	if err != nil {
		t.Fatalf("DecodeQueryHit: %v", err)
	}
	want := []FileHit{
		{FileIndex: 1, FileSize: 1234, FileName: "sharzabrowse-a.bin"},
		{FileIndex: 2, FileSize: 777, FileName: "sharzabrowse-b.bin"},
	}
	if len(qh.Hits) != len(want) {
		t.Fatalf("hits = %+v, want %+v", qh.Hits, want)
	}
	for i := range want {
		if qh.Hits[i] != want[i] {
			t.Errorf("hit %d = %+v, want %+v", i, qh.Hits[i], want[i])
		}
	}
}

// TestDecodeQueryHitMissingExtensionTerminator refuses a record whose
// extension block never ends: the codec cannot find the next hit.
func TestDecodeQueryHitMissingExtensionTerminator(t *testing.T) {
	payload := []byte{1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	payload = append(payload, 1, 0, 0, 0, 5, 0, 0, 0)
	payload = append(payload, "file\x00urn:sha1:AAAA"...) // no closing NUL
	if _, err := DecodeQueryHit(payload); err == nil {
		t.Fatal("DecodeQueryHit accepted an unterminated extension block")
	}
}

// TestEncodeQueryHitWritesExtensionBlock pins the encoder to the same record
// shape the decoder reads: an empty extension block after the name, so a
// real peer does not parse our next hit as part of this one.
func TestEncodeQueryHitWritesExtensionBlock(t *testing.T) {
	enc := EncodeQueryHit(QueryHit{Hits: []FileHit{{FileIndex: 7, FileSize: 9, FileName: "a"}}})
	want := queryHitRecord(7, 9, "a", "")
	if !bytes.Equal(enc[11:], want) {
		t.Errorf("record = %q, want %q", enc[11:], want)
	}
}

func TestEncodeDecodeQueryRoundTrip(t *testing.T) {
	q := Query{MinSpeed: 1000, Search: "test.mp3"}
	enc := EncodeQuery(q)
	dec, err := DecodeQuery(enc)
	if err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if dec.MinSpeed != q.MinSpeed {
		t.Errorf("minspeed: got %d want %d", dec.MinSpeed, q.MinSpeed)
	}
	if dec.Search != q.Search {
		t.Errorf("search: got %q want %q", dec.Search, q.Search)
	}
}

func TestDecodeQueryMalformed(t *testing.T) {
	cases := []struct {
		name string
		b    []byte
	}{
		{"too short", []byte{0x01}},
		{"no nul", []byte{0x10, 0x27, 0x74, 0x65, 0x73, 0x74}}, // speed 0x2710, "test"
		{"empty search with nul?", []byte{0x00, 0x00, 0x00}},      // speed 0, then just nul - but our code expects search bytes before nul; this gives search empty string after nul? payload[2:] is [0x00], so idx 0 is nul, search becomes empty string - valid
	}
	for _, c := range cases {
		if c.name == "empty search with nul?" {
			// [0x00,0x00,0x00] means speed 0, search bytes [0x00], nul at 0 - so search is empty; this is valid
			if _, err := DecodeQuery(c.b); err != nil {
				t.Errorf("%s: expected no error for empty search, got %v", c.name, err)
			}
			continue
		}
		if _, err := DecodeQuery(c.b); err == nil {
			t.Errorf("%s: expected error", c.name)
		}
	}
}

func TestEncodeDecodeQueryHitRoundTrip(t *testing.T) {
	qh := QueryHit{
		HitCount: 1,
		Port:     6346,
		IP:       [4]byte{127, 0, 0, 1},
		Speed:    10000,
		Hits: []FileHit{
			{FileIndex: 1, FileSize: 12345, FileName: "file.mp3"},
		},
	}
	enc := EncodeQueryHit(qh)
	dec, err := DecodeQueryHit(enc)
	if err != nil {
		t.Fatalf("decode failed: %v", err)
	}
	if dec.HitCount != qh.HitCount || dec.Port != qh.Port || dec.Speed != qh.Speed {
		t.Errorf("basic mismatch")
	}
	if dec.IP != qh.IP {
		t.Errorf("ip mismatch")
	}
	if len(dec.Hits) != 1 || dec.Hits[0].FileName != "file.mp3" || dec.Hits[0].FileSize != 12345 {
		t.Errorf("hit mismatch: %+v", dec.Hits)
	}
}

func TestDecodeQueryHitMalformed(t *testing.T) {
	cases := []struct {
		name string
		b    []byte
	}{
		{"too short", []byte{1, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
		{"hit header short", func() []byte {
			b := make([]byte, 11)
			b[0] = 1 // hitcount 1
			return b
		}()},
		{"missing nul", func() []byte {
			b := make([]byte, 11+8+4) // header+8 + 4 chars no nul
			b[0] = 1
			copy(b[11+8:11+8+4], []byte("file"))
			return b
		}()},
	}
	for _, c := range cases {
		if _, err := DecodeQueryHit(c.b); err == nil {
			t.Errorf("%s: expected error", c.name)
		}
	}
}

func FuzzDecodeQuery(f *testing.F) {
	// seed with valid messages
	q := Query{MinSpeed: 0, Search: "test"}
	f.Add(EncodeQuery(q))
	q = Query{MinSpeed: 100, Search: ""}
	f.Add(EncodeQuery(q))
	q = Query{MinSpeed: 0, Search: "very long search string with spaces"}
	f.Add(EncodeQuery(q))

	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = DecodeQuery(b)
	})
}

func FuzzDecodeQueryHit(f *testing.F) {
	// seed with valid messages
	qh := QueryHit{
		HitCount: 1,
		Port:     6346,
		IP:       [4]byte{127, 0, 0, 1},
		Speed:    1000,
		Hits:     []FileHit{{FileIndex: 0, FileSize: 100, FileName: "a"}},
	}
	f.Add(EncodeQueryHit(qh))
	qh.HitCount = 2
	qh.Hits = []FileHit{{FileIndex: 1, FileSize: 200, FileName: "b"}, {FileIndex: 2, FileSize: 300, FileName: "c"}}
	f.Add(EncodeQueryHit(qh))
	qh.HitCount = 0
	qh.Hits = nil
	f.Add(EncodeQueryHit(qh))

	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = DecodeQueryHit(b)
	})
}
// TestDecodeQueryHitReadsServentIDTrailer checks that the servent GUID is
// the last 16 bytes after the hits, as gtk-gnutella writes it, and that a
// payload with no trailer (Sharza's own encoder) yields a zero GUID rather
// than bytes taken from a hit.
func TestDecodeQueryHitReadsServentIDTrailer(t *testing.T) {
	guid := [16]byte{9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff}
	payload := EncodeQueryHit(QueryHit{Port: 6346, IP: [4]byte{127, 0, 0, 1}, Hits: []FileHit{{FileIndex: 1, FileSize: 5, FileName: "a.bin"}}})
	// Trailer: vendor code, common-area length and flags, then the GUID.
	withTrailer := append(append([]byte{}, payload...), []byte("GTKG\x02\x00\x00")...)
	withTrailer = append(withTrailer, guid[:]...)

	qh, err := DecodeQueryHit(withTrailer)
	if err != nil {
		t.Fatalf("DecodeQueryHit: %v", err)
	}
	if qh.ServentID != guid {
		t.Errorf("ServentID = %x, want %x", qh.ServentID, guid)
	}
	if len(qh.Hits) != 1 || qh.Hits[0].FileName != "a.bin" {
		t.Errorf("hits = %+v, want the one hit", qh.Hits)
	}

	qh, err = DecodeQueryHit(payload)
	if err != nil {
		t.Fatalf("DecodeQueryHit without trailer: %v", err)
	}
	if qh.ServentID != ([16]byte{}) {
		t.Errorf("ServentID without trailer = %x, want zero", qh.ServentID)
	}
}
