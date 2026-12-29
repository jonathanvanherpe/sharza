// SPDX-License-Identifier: GPL-3.0-or-later

package gnutella

// The Gnutella 1 browse-host client: the HTTP GET a servent answers with
// a listing of the files it shares.
//
// Two entry points live here. BrowseHost is the transport slice: it
// returns the response body with its Content-Type (inflated when the peer
// deflated it), trying /gnutella/browse/v1 first and then the legacy root /. Browse is the
// Gnutella 1 requester: it GETs / with Accept: application/x-gnutella-packets,
// parses the returned stream of QUERYHIT descriptors with the package
// codec, and returns the file list. Browse does not route, cache or
// serve anything; it reads one remote host's list.

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"

	"github.com/jonathanvanherpe/sharza/internal/version"
)

// browseAcceptValues maps an accept mode to the Accept header value sent
// to the peer: 0 = text/xml, 1 = application/x-gnutella-packets,
// 2 = application/x-gnutella2.
var browseAcceptValues = []string{
	"text/xml",
	"application/x-gnutella-packets",
	"application/x-gnutella2",
}

// defaultBrowseClient performs one browse GET. It reuses the engine's
// dial timeout and refuses to wait on a peer that accepts and never sends
// headers. DisableCompression stops the transport decompressing behind
// our back: browseOnce inflates a Content-Encoding: deflate body itself,
// because BrowseHost returns no encoding to its caller.
var defaultBrowseClient = &http.Client{
	Transport: &http.Transport{
		DialContext:           (&net.Dialer{Timeout: dialTimeout}).DialContext,
		ResponseHeaderTimeout: downloadHeaderTimeout,
		DisableCompression:    true,
	},
}

// BrowseHost performs an HTTP GET against the servent at addr and returns
// its response body and Content-Type. accept selects the Accept header
// (0 = text/xml, 1 = application/x-gnutella-packets, 2 =
// application/x-gnutella2). A nil client selects defaultBrowseClient.
//
// The request is first sent to /gnutella/browse/v1; if that path is
// refused (a non-2xx status), it is retried against /. The headers
// follow the servent convention: User-Agent, the selected Accept,
// Accept-Encoding: deflate, and Connection: close. A body the peer sent
// with Content-Encoding: deflate is inflated before it is returned, so
// the body is the listing itself whichever way the peer compressed it.
func BrowseHost(ctx context.Context, client *http.Client, addr string, accept int) ([]byte, string, error) {
	if client == nil {
		client = defaultBrowseClient
	}
	if tr, ok := client.Transport.(*http.Transport); ok && tr.ResponseHeaderTimeout == 0 {
		tr.ResponseHeaderTimeout = downloadHeaderTimeout
	}
	if accept < 0 || accept >= len(browseAcceptValues) {
		accept = 0
	}

	paths := []string{"/gnutella/browse/v1", "/"}

	var lastErr error
	for i, path := range paths {
		body, contentType, status, err := browseOnce(ctx, client, addr, path, browseAcceptValues[accept])
		if err != nil {
			return nil, "", err
		}
		if status/100 == 2 {
			return body, contentType, nil
		}
		// Non-2xx: refused. Fall back from the v1 path to the root.
		lastErr = fmt.Errorf("gnutella: browse %s: status %d", path, status)
		if i == len(paths)-1 {
			return nil, "", lastErr
		}
	}
	return nil, "", lastErr
}

// browseOnce performs a single GET and returns the body, Content-Type and
// status code. A transport-level failure is reported through err.
func browseOnce(ctx context.Context, client *http.Client, addr, path, accept string) ([]byte, string, int, error) {
	rawURL := fmt.Sprintf("http://%s%s", addr, path)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, "", 0, fmt.Errorf("gnutella: browse request %s: %w", rawURL, err)
	}
	req.Header.Set("User-Agent", version.UserAgent())
	req.Header.Set("Accept", accept)
	req.Header.Set("Accept-Encoding", "deflate")
	req.Header.Set("Connection", "close")

	resp, err := client.Do(req)
	if err != nil {
		return nil, "", 0, fmt.Errorf("gnutella: browse %s: %w", rawURL, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, "", resp.StatusCode, fmt.Errorf("gnutella: browse %s: %w", rawURL, err)
	}
	if browseWantsDeflate(resp.Header.Get("Content-Encoding")) {
		body, err = io.ReadAll(newInflateReader(bytes.NewReader(body)))
		if err != nil {
			return nil, "", resp.StatusCode, fmt.Errorf("gnutella: browse %s: inflate: %w", rawURL, err)
		}
	}
	return body, resp.Header.Get("Content-Type"), resp.StatusCode, nil
}

// browseWantsDeflate reports whether a Content-Encoding value names deflate.
// The value is a token list, matched case-insensitively, as HTTP writes it.
func browseWantsDeflate(v string) bool {
	for _, tok := range strings.Split(v, ",") {
		if strings.EqualFold(strings.TrimSpace(tok), "deflate") {
			return true
		}
	}
	return false
}
// ErrBrowseMalformed reports a browse response that is not a well-formed
// stream of QUERYHIT descriptors: a truncated packet, a packet of another
// type, or a QUERYHIT the codec cannot parse. Callers should treat the
// whole listing as failed; a partial list is not returned.
var ErrBrowseMalformed = errors.New("gnutella: malformed browse stream")

// Browse fetches the file list of the servent at addr ("ip:port") with a
// Gnutella 1 browse request: GET / with Accept:
// application/x-gnutella-packets. The response is a stream of QUERYHIT
// descriptors, one per packet, and Browse returns the hits of every
// packet in stream order.
//
// An empty listing is a 200 with no packets, which returns an empty
// slice and no error. Any non-200 status is an error and no hits are
// returned. A stream that ends inside a descriptor, carries a non-QUERYHIT
// descriptor, or holds a QUERYHIT the codec cannot parse is refused with
// ErrBrowseMalformed rather than returned as a partial list.
//
// A nil client selects defaultDownloadClient, which is the same HTTP
// setup the download path uses: the engine's dial timeout, a bounded wait
// for response headers, and no transparent decompression. The request
// headers are the same servent convention: User-Agent and Connection.
// Browse does not route, cache or serve; it only reads one host's list.
func Browse(ctx context.Context, client *http.Client, addr string) ([]FileHit, error) {
	if addr == "" {
		return nil, errors.New("gnutella: browse: no source address")
	}
	rawURL := fmt.Sprintf("http://%s/", addr)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("gnutella: browse request %s: %w", rawURL, err)
	}
	req.Header.Set("User-Agent", version.UserAgent())
	req.Header.Set("Accept", browseAcceptValues[1])
	req.Header.Set("Connection", "Keep-Alive")

	if client == nil {
		client = defaultDownloadClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("gnutella: browse %s: %w", rawURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		// Drain a little so the connection can be reused, then refuse:
		// an error page is not a listing.
		_, _ = io.CopyN(io.Discard, resp.Body, 4096)
		return nil, fmt.Errorf("gnutella: browse %s: status %s", rawURL, resp.Status)
	}

	files, err := readBrowseStream(bufio.NewReader(resp.Body))
	if err != nil {
		return nil, fmt.Errorf("gnutella: browse %s: %w", rawURL, err)
	}
	return files, nil
}

// readBrowseStream parses a browse body: back-to-back descriptors, each a
// 23-byte header followed by its payload. A clean end of stream exactly on
// a descriptor boundary is the end of the listing; any other end is a
// truncation. Every packet must be a QUERYHIT whose declared hit count
// matches the hits the codec decoded from it.
func readBrowseStream(r io.Reader) ([]FileHit, error) {
	files := []FileHit{}
	for packet := 0; ; packet++ {
		hdr, err := DecodeHeader(r)
		if errors.Is(err, io.EOF) {
			return files, nil
		}
		if err != nil {
			return nil, fmt.Errorf("%w: packet %d header: %w", ErrBrowseMalformed, packet, err)
		}
		if hdr.Type != MsgQueryHit {
			return nil, fmt.Errorf("%w: packet %d is %s, want queryhit",
				ErrBrowseMalformed, packet, typeName(hdr.Type))
		}
		payload := make([]byte, hdr.Length)
		if _, err := io.ReadFull(r, payload); err != nil {
			return nil, fmt.Errorf("%w: packet %d payload: %w", ErrBrowseMalformed, packet, err)
		}
		qh, err := DecodeQueryHit(payload)
		if err != nil {
			return nil, fmt.Errorf("%w: packet %d: %w", ErrBrowseMalformed, packet, err)
		}
		// Packet-count check: the hit count the QUERYHIT declares must be
		// the number of hits it carries. The codec enforces this today;
		// the check keeps the listing honest if the codec ever stops.
		if len(qh.Hits) != int(qh.HitCount) {
			return nil, fmt.Errorf("%w: packet %d declares %d hits, carries %d",
				ErrBrowseMalformed, packet, qh.HitCount, len(qh.Hits))
		}
		files = append(files, qh.Hits...)
	}
}
