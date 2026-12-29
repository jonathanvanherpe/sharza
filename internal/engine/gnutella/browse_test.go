// SPDX-License-Identifier: GPL-3.0-or-later

package gnutella

// Tests for the Gnutella 1 browse-host client. The peer is an
// httptest.NewServer, which is a real TCP listener speaking real HTTP,
// so the transfer goes through the same net/http path a live servent
// would take; nothing here reaches the network.

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func browseAddr(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	ta, ok := srv.Listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("listener address is %T, want *net.TCPAddr", srv.Listener.Addr())
	}
	return fmt.Sprintf("%s:%d", ta.IP.String(), ta.Port)
}

func TestBrowseHostRequestPathAndHeaders(t *testing.T) {
	for _, mode := range []int{0, 1, 2} {
		mode := mode
		t.Run(fmt.Sprintf("accept-%d", mode), func(t *testing.T) {
			wantAccept := browseAcceptValues[mode]

			var got struct {
				path, accept, acceptEnc, conn, ua string
				count                             int
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				got.count++
				got.path = r.URL.Path
				got.accept = r.Header.Get("Accept")
				got.acceptEnc = r.Header.Get("Accept-Encoding")
				got.conn = r.Header.Get("Connection")
				got.ua = r.Header.Get("User-Agent")
				w.Header().Set("Content-Type", "text/xml")
				_, _ = w.Write([]byte("ok"))
			}))
			defer srv.Close()

			body, ct, err := BrowseHost(context.Background(), nil, browseAddr(t, srv), mode)
			if err != nil {
				t.Fatalf("BrowseHost: %v", err)
			}
			if got.count != 1 {
				t.Errorf("request count = %d, want 1", got.count)
			}
			if got.path != "/gnutella/browse/v1" {
				t.Errorf("request path = %q, want /gnutella/browse/v1", got.path)
			}
			if got.accept != wantAccept {
				t.Errorf("Accept = %q, want %q", got.accept, wantAccept)
			}
			if !strings.EqualFold(got.acceptEnc, "deflate") {
				t.Errorf("Accept-Encoding = %q, want deflate", got.acceptEnc)
			}
			if !strings.EqualFold(got.conn, "close") {
				t.Errorf("Connection = %q, want close", got.conn)
			}
			if got.ua == "" {
				t.Error("User-Agent is empty")
			}
			if string(body) != "ok" {
				t.Errorf("body = %q, want ok", body)
			}
			if ct != "text/xml" {
				t.Errorf("content type = %q, want text/xml", ct)
			}
		})
	}
}

func TestBrowseHostFallbackToRoot(t *testing.T) {
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		if r.URL.Path == "/gnutella/browse/v1" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/x-gnutella2")
		_, _ = w.Write([]byte("root-body"))
	}))
	defer srv.Close()

	body, ct, err := BrowseHost(context.Background(), nil, browseAddr(t, srv), 2)
	if err != nil {
		t.Fatalf("BrowseHost: %v", err)
	}
	if len(paths) != 2 || paths[0] != "/gnutella/browse/v1" || paths[1] != "/" {
		t.Errorf("paths = %v, want v1 then /", paths)
	}
	if string(body) != "root-body" {
		t.Errorf("body = %q, want root-body", body)
	}
	if ct != "application/x-gnutella2" {
		t.Errorf("content type = %q", ct)
	}
}

func TestBrowseHostSuccessBody(t *testing.T) {
	content := []byte("hello browse")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-gnutella-packets")
		_, _ = w.Write(content)
	}))
	defer srv.Close()

	body, ct, err := BrowseHost(context.Background(), nil, browseAddr(t, srv), 1)
	if err != nil {
		t.Fatalf("BrowseHost: %v", err)
	}
	if string(body) != string(content) {
		t.Errorf("body = %q, want %q", body, content)
	}
	if ct != "application/x-gnutella-packets" {
		t.Errorf("content type = %q", ct)
	}
}

// TestBrowseHostInflatesDeflateBody is the scripted mirror of the gtk-gnutella
// oracle. BrowseHost asks for Accept-Encoding: deflate, and gtk-gnutella then
// answers with Content-Encoding: deflate and a zlib-wrapped listing. The
// returned body must be the plain packet stream, not the wire bytes, because
// BrowseHost does not report the encoding to its caller.
func TestBrowseHostInflatesDeflateBody(t *testing.T) {
	plain := browsePacket(t, FileHit{FileIndex: 1, FileSize: 42, FileName: "x.bin"})
	encoders := map[string]func(w *bytes.Buffer) (io.WriteCloser, error){
		"zlib": func(w *bytes.Buffer) (io.WriteCloser, error) { return zlib.NewWriter(w), nil },
		"raw":  func(w *bytes.Buffer) (io.WriteCloser, error) { return flate.NewWriter(w, flate.DefaultCompression) },
	}
	for name, newWriter := range encoders {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/x-gnutella-packets")
				if !strings.Contains(r.Header.Get("Accept-Encoding"), "deflate") {
					_, _ = w.Write(plain)
					return
				}
				var buf bytes.Buffer
				zw, err := newWriter(&buf)
				if err != nil {
					t.Errorf("encoder: %v", err)
					return
				}
				_, _ = zw.Write(plain)
				_ = zw.Close()
				w.Header().Set("Content-Encoding", "deflate")
				_, _ = w.Write(buf.Bytes())
			}))
			defer srv.Close()

			body, _, err := BrowseHost(context.Background(), nil, browseAddr(t, srv), 1)
			if err != nil {
				t.Fatalf("BrowseHost: %v", err)
			}
			if !bytes.Equal(body, plain) {
				t.Fatalf("body is %d bytes (%q...), want the %d-byte plain listing", len(body), body[:min(len(body), 8)], len(plain))
			}
		})
	}
}

func TestBrowseHostRefusesNon2xx(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	_, _, err := BrowseHost(context.Background(), nil, browseAddr(t, srv), 0)
	if err == nil {
		t.Fatal("BrowseHost accepted a non-2xx response")
	}
}

func TestBrowseHostHeaderTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Never send headers; return when the client goes away so the
		// server can close without waiting for the sleep to finish.
		select {
		case <-time.After(time.Hour):
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	_, _, err := BrowseHost(ctx, nil, browseAddr(t, srv), 0)
	if err == nil {
		t.Fatal("BrowseHost returned no error on a header timeout")
	}
	if !errors.Is(err, context.DeadlineExceeded) && !strings.Contains(err.Error(), "timeout") && !strings.Contains(err.Error(), "deadline") {
		// Accept any error; but log for diagnosis.
		t.Logf("err = %v", err)
	}
}

func TestBrowseHostBadAcceptMode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") != "text/xml" {
			t.Errorf("Accept = %q, want text/xml for out-of-range mode", r.Header.Get("Accept"))
		}
		w.Header().Set("Content-Type", "text/xml")
		_, _ = w.Write([]byte("x"))
	}))
	defer srv.Close()

	if _, _, err := BrowseHost(context.Background(), nil, browseAddr(t, srv), 99); err != nil {
		t.Fatalf("BrowseHost: %v", err)
	}
}

// browseRecord is what a browse test servent saw on its one request. It
// is written by the handler goroutine and read by the test goroutine, so
// it is guarded by a mutex.
type browseRecord struct {
	mu     sync.Mutex
	count  int
	method string
	path   string
	accept string
	ua     string
}

func (r *browseRecord) snapshot() (count int, method, path, accept, ua string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.count, r.method, r.path, r.accept, r.ua
}

// browseServant starts a real TCP servent that records the request and
// answers with the given status and body. A non-nil writeBody overrides
// the body write, for truncation cases that declare more than they send.
func browseServant(t *testing.T, status int, body []byte, writeBody func(w http.ResponseWriter)) (string, *browseRecord) {
	t.Helper()
	rec := &browseRecord{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec.mu.Lock()
		rec.count++
		rec.method = r.Method
		rec.path = r.URL.Path
		rec.accept = r.Header.Get("Accept")
		rec.ua = r.Header.Get("User-Agent")
		rec.mu.Unlock()
		w.Header().Set("Content-Type", "application/x-gnutella-packets")
		if writeBody != nil {
			// The callback owns the headers and status: a header set
			// after WriteHeader is silently dropped.
			writeBody(w)
			return
		}
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return browseAddr(t, srv), rec
}

// browsePacket encodes one QUERYHIT descriptor. The payload carries the
// 16-byte servent GUID a real QUERYHIT ends with, so the parser is shown
// to ignore the trailer as the codec does.
func browsePacket(t *testing.T, hits ...FileHit) []byte {
	t.Helper()
	payload := EncodeQueryHit(QueryHit{Port: 6346, IP: [4]byte{10, 0, 0, 1}, Speed: 100, Hits: hits})
	payload = append(payload, make([]byte, 16)...)
	h := Header{Type: MsgQueryHit, TTL: 1, Hops: 0, Length: uint32(len(payload))}
	return append(h.AppendTo(nil), payload...)
}

// rawPacket builds a descriptor of any type around an arbitrary payload,
// so malformed cases can be sent with a valid, self-consistent header.
func rawPacket(typ byte, payload []byte) []byte {
	h := Header{Type: typ, TTL: 1, Length: uint32(len(payload))}
	return append(h.AppendTo(nil), payload...)
}

func TestBrowseListsAllPackets(t *testing.T) {
	body := append(
		browsePacket(t,
			FileHit{FileIndex: 0, FileSize: 1000, FileName: "alpha.mp3"},
			FileHit{FileIndex: 1, FileSize: 2000, FileName: "beta.ogg"},
		),
		browsePacket(t, FileHit{FileIndex: 7, FileSize: 3000, FileName: "gamma.flac"})...,
	)
	addr, rec := browseServant(t, http.StatusOK, body, nil)

	files, err := Browse(context.Background(), nil, addr)
	if err != nil {
		t.Fatalf("Browse: %v", err)
	}
	want := []FileHit{
		{FileIndex: 0, FileSize: 1000, FileName: "alpha.mp3"},
		{FileIndex: 1, FileSize: 2000, FileName: "beta.ogg"},
		{FileIndex: 7, FileSize: 3000, FileName: "gamma.flac"},
	}
	if !reflect.DeepEqual(files, want) {
		t.Fatalf("files = %+v, want %+v", files, want)
	}

	count, method, path, accept, ua := rec.snapshot()
	if count != 1 {
		t.Errorf("request count = %d, want 1", count)
	}
	if method != http.MethodGet {
		t.Errorf("method = %q, want GET", method)
	}
	if path != "/" {
		t.Errorf("path = %q, want /", path)
	}
	if accept != "application/x-gnutella-packets" {
		t.Errorf("Accept = %q, want application/x-gnutella-packets", accept)
	}
	if ua == "" {
		t.Error("User-Agent is empty")
	}
}

func TestBrowseEmptyListing(t *testing.T) {
	addr, rec := browseServant(t, http.StatusOK, nil, nil)

	files, err := Browse(context.Background(), nil, addr)
	if err != nil {
		t.Fatalf("Browse on an empty listing: %v", err)
	}
	if len(files) != 0 {
		t.Errorf("files = %+v, want none", files)
	}
	if count, _, path, _, _ := rec.snapshot(); count != 1 || path != "/" {
		t.Errorf("requests = %d to %q, want one to /", count, path)
	}
}

func TestBrowseRefusesNon200(t *testing.T) {
	// A valid listing behind an error status must not be returned: the
	// status is what says whether the body is the list at all.
	body := browsePacket(t, FileHit{FileIndex: 0, FileSize: 1, FileName: "x"})
	for _, status := range []int{http.StatusNotFound, http.StatusForbidden, http.StatusInternalServerError} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			addr, _ := browseServant(t, status, body, nil)
			files, err := Browse(context.Background(), nil, addr)
			if err == nil {
				t.Fatalf("Browse accepted status %d", status)
			}
			if files != nil {
				t.Errorf("files = %+v on error, want nil", files)
			}
		})
	}
}

func TestBrowseTruncatedStream(t *testing.T) {
	full := browsePacket(t,
		FileHit{FileIndex: 0, FileSize: 1, FileName: "one"},
		FileHit{FileIndex: 1, FileSize: 2, FileName: "two"},
	)

	t.Run("short-content-length", func(t *testing.T) {
		// The servent declares more bytes than it sends and closes:
		// the transport reports the short body, which must not be read
		// as a clean end of listing.
		addr, _ := browseServant(t, http.StatusOK, nil, func(w http.ResponseWriter) {
			w.Header().Set("Content-Length", strconv.Itoa(len(full)+50))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(full)
		})
		files, err := Browse(context.Background(), nil, addr)
		if err == nil {
			t.Fatalf("Browse accepted a short body, files = %+v", files)
		}
		if files != nil {
			t.Errorf("files = %+v on error, want nil", files)
		}
	})

	t.Run("cut-inside-payload", func(t *testing.T) {
		// A header that declares a full payload followed by fewer bytes
		// than it declares, with a length that matches what is sent.
		cut := full[:HeaderSize+10]
		addr, _ := browseServant(t, http.StatusOK, cut, nil)
		_, err := Browse(context.Background(), nil, addr)
		if !errors.Is(err, ErrBrowseMalformed) {
			t.Fatalf("err = %v, want ErrBrowseMalformed", err)
		}
	})

	t.Run("cut-inside-header", func(t *testing.T) {
		addr, _ := browseServant(t, http.StatusOK, full[:10], nil)
		_, err := Browse(context.Background(), nil, addr)
		if !errors.Is(err, ErrBrowseMalformed) {
			t.Fatalf("err = %v, want ErrBrowseMalformed", err)
		}
	})

	t.Run("complete-packet-then-cut-header", func(t *testing.T) {
		// A full listing followed by a partial second descriptor: the
		// first packet is intact, the stream is not, so the whole
		// listing is refused rather than returned half-read.
		body := append(append([]byte{}, full...), full[:HeaderSize-5]...)
		addr, _ := browseServant(t, http.StatusOK, body, nil)
		files, err := Browse(context.Background(), nil, addr)
		if !errors.Is(err, ErrBrowseMalformed) {
			t.Fatalf("err = %v, want ErrBrowseMalformed", err)
		}
		if files != nil {
			t.Errorf("files = %+v on error, want nil", files)
		}
	})
}

func TestBrowseUnparseablePacket(t *testing.T) {
	// Each case is a self-consistent descriptor (the header length
	// matches the bytes sent), so the failure is in the content.
	goodHit := []byte{0, 0, 0, 0, 1, 0, 0, 0} // index 0, size 1 (LE)
	cases := map[string][]byte{
		"payload-too-short": rawPacket(MsgQueryHit, []byte{1, 2, 3}),
		"hit-count-exceeds-hits": rawPacket(MsgQueryHit, func() []byte {
			// Declares two hits, carries one.
			p := EncodeQueryHit(QueryHit{Port: 1, IP: [4]byte{10, 0, 0, 1}, Hits: []FileHit{{FileName: "a"}}})
			p[0] = 2
			return p
		}()),
		"hit-missing-nul": rawPacket(MsgQueryHit, func() []byte {
			// One declared hit whose name never gets its NUL.
			p := make([]byte, 11)
			p[0] = 1
			return append(append(p, goodHit...), 'x', 'y')
		}()),
		"not-a-queryhit":  rawPacket(MsgQuery, []byte{0, 0, 'a', 0}),
	}
	for name, pkt := range cases {
		t.Run(name, func(t *testing.T) {
			addr, _ := browseServant(t, http.StatusOK, pkt, nil)
			files, err := Browse(context.Background(), nil, addr)
			if !errors.Is(err, ErrBrowseMalformed) {
				t.Fatalf("err = %v, want ErrBrowseMalformed", err)
			}
			if files != nil {
				t.Errorf("files = %+v on error, want nil", files)
			}
		})
	}
}

func TestBrowseRejectsEmptyAddress(t *testing.T) {
	if _, err := Browse(context.Background(), nil, ""); err == nil {
		t.Fatal("Browse accepted an empty address")
	}
}
