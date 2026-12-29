// SPDX-License-Identifier: GPL-3.0-or-later

package gnutella

import (
	"bytes"
	"encoding/hex"
	"net"
	"strconv"
	"testing"
	"time"
)

// The GIV checks are the gate between a pushed connection and the HTTP
// exchange that runs over it. Each rejection below guards a distinct
// invariant, and each was checked by breaking the guard and watching the
// test go red.

var pushGUID = [16]byte{0xe5, 0x68, 0x21, 0x03, 0x36, 0x67, 0x3c, 0xec, 0xb5, 0x59, 0x35, 0xc1, 0xb4, 0xd3, 0xc7, 0x3c}

func givLine(index uint32, guid [16]byte) string {
	return "GIV " + strconv.FormatUint(uint64(index), 10) + ":" + hex.EncodeToString(guid[:]) + "/file\n\n"
}

func TestCheckGIVAcceptsMatchingLine(t *testing.T) {
	hit := FileHit{FileIndex: 7}
	if err := checkGIV("GIV 7:"+hex.EncodeToString(pushGUID[:])+"/file", hit, pushGUID); err != nil {
		t.Fatalf("matching GIV refused: %v", err)
	}
	// With no GUID known from the QUERYHIT, the GUID is not compared.
	if err := checkGIV("GIV 7:"+hex.EncodeToString(pushGUID[:])+"/", hit, [16]byte{}); err != nil {
		t.Fatalf("GIV refused when the queryhit carried no GUID: %v", err)
	}
}

func TestCheckGIVRejectsWrongFile(t *testing.T) {
	hit := FileHit{FileIndex: 7}
	err := checkGIV("GIV 8:"+hex.EncodeToString(pushGUID[:])+"/file", hit, pushGUID)
	if err == nil {
		t.Fatal("GIV for a different file index was accepted")
	}
}

func TestCheckGIVRejectsWrongServent(t *testing.T) {
	hit := FileHit{FileIndex: 7}
	other := pushGUID
	other[0] ^= 0xff
	err := checkGIV("GIV 7:"+hex.EncodeToString(other[:])+"/file", hit, pushGUID)
	if err == nil {
		t.Fatal("GIV from a servent other than the queryhit's was accepted")
	}
}

func TestCheckGIVRejectsMalformed(t *testing.T) {
	hit := FileHit{FileIndex: 7}
	for _, line := range []string{
		"HTTP/1.1 200 OK",
		"GIV 7",
		"GIV x:" + hex.EncodeToString(pushGUID[:]) + "/file",
		"GIV 7:zz/file",
		"GIV 7:abcd/file",
	} {
		if err := checkGIV(line, hit, pushGUID); err == nil {
			t.Errorf("malformed GIV %q was accepted", line)
		}
	}
}

// TestReadGIVLeavesHTTPBytesUnread checks that the reader stops at the
// blank line: the bytes after it belong to the HTTP exchange and must still
// be on the connection.
func TestReadGIVLeavesHTTPBytesUnread(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	hit := FileHit{FileIndex: 3}

	go func() {
		_, _ = client.Write([]byte(givLine(3, pushGUID) + "GET /get/3/x HTTP/1.1\r\n"))
	}()
	if err := readGIV(server, hit, pushGUID); err != nil {
		t.Fatalf("readGIV: %v", err)
	}
	buf := make([]byte, len("GET /get/3/x HTTP/1.1\r\n"))
	_ = server.SetReadDeadline(time.Now().Add(2 * time.Second))
	n := 0
	for n < len(buf) {
		m, err := server.Read(buf[n:])
		if err != nil {
			t.Fatalf("read after GIV: %v", err)
		}
		n += m
	}
	if !bytes.Equal(buf, []byte("GET /get/3/x HTTP/1.1\r\n")) {
		t.Errorf("bytes after the GIV = %q, want the HTTP request", buf)
	}
}

func TestReadGIVRejectsOverlongLine(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() {
		_, _ = client.Write(bytes.Repeat([]byte("A"), maxGIVLen+10))
	}()
	if err := readGIV(server, FileHit{FileIndex: 1}, pushGUID); err == nil {
		t.Fatal("overlong GIV line was accepted")
	}
}
