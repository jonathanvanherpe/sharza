// SPDX-License-Identifier: GPL-3.0-or-later

package jobfeed

import (
	"reflect"
	"testing"

	"github.com/jonathanvanherpe/sharza/internal/engine/gnutella"
)

func TestParseSource(t *testing.T) {
	cases := []struct {
		name    string
		uris    []string
		want    sourceSpec
		wantErr bool
	}{
		{"host port and name", []string{"gnutella://127.0.0.1:16399/seed-file-1"},
			sourceSpec{addrs: []string{"127.0.0.1:16399"}, name: "seed-file-1"}, false},
		{"default port", []string{"gnutella://10.0.0.2/a.bin"},
			sourceSpec{addrs: []string{"10.0.0.2:6346"}, name: "a.bin"}, false},
		{"two sources, one name", []string{"gnutella://10.0.0.2:1/a", "gnutella://10.0.0.3:2/a"},
			sourceSpec{addrs: []string{"10.0.0.2:1", "10.0.0.3:2"}, name: "a"}, false},
		{"sources name different files", []string{"gnutella://10.0.0.2:1/a", "gnutella://10.0.0.3:2/b"}, sourceSpec{}, true},
		{"no file name", []string{"gnutella://10.0.0.2:1/"}, sourceSpec{}, true},
		{"nested path", []string{"gnutella://10.0.0.2:1/dir/a"}, sourceSpec{}, true},
		{"no gnutella uri", []string{"magnet:?xt=urn:btih:abc"}, sourceSpec{}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := parseSource(c.uris)
			if (err != nil) != c.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, c.wantErr)
			}
			if !c.wantErr && !reflect.DeepEqual(got, c.want) {
				t.Errorf("got %+v, want %+v", got, c.want)
			}
		})
	}
}

func TestMatchHitNeedsExactNameAndJobSize(t *testing.T) {
	hits := []gnutella.QueryHit{{Hits: []gnutella.FileHit{
		{FileIndex: 1, FileSize: 10, FileName: "a.bin-other"},
		{FileIndex: 2, FileSize: 99, FileName: "a.bin"},
		{FileIndex: 3, FileSize: 10, FileName: "a.bin"},
	}}}

	if _, h, ok := matchHit(hits, "a.bin", 10); !ok || h.FileIndex != 3 {
		t.Errorf("size 10: got %+v ok=%v, want index 3", h, ok)
	}
	if _, h, ok := matchHit(hits, "a.bin", 0); !ok || h.FileIndex != 2 {
		t.Errorf("unknown job size: got %+v ok=%v, want the first exact name (index 2)", h, ok)
	}
	if _, _, ok := matchHit(hits, "a.bin", 7); ok {
		t.Error("a hit of the wrong size matched")
	}
	if _, _, ok := matchHit(hits, "a", 0); ok {
		t.Error("a prefix of the file name matched")
	}
}
