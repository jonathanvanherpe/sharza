// SPDX-License-Identifier: GPL-3.0-or-later

package integration

import (
	"bytes"
	"testing"

	"github.com/jonathanvanherpe/sharza/internal/blockmap"
	"github.com/jonathanvanherpe/sharza/internal/engine/bt"
	"github.com/jonathanvanherpe/sharza/internal/engine/ed2k"
	"github.com/jonathanvanherpe/sharza/internal/swarm"
)

func TestCrossNetworkEngines(t *testing.T) {
	const blockCount = 4
	blockSize := uint64(blockmap.DefaultBlockSize)
	fileSize := uint64(blockCount) * blockSize

	sw := swarm.New(fileSize, "bt", "ed2k")
	if sw.BlockCount() != blockCount {
		t.Fatalf("BlockCount = %d, want %d", sw.BlockCount(), blockCount)
	}

	btAdapter := bt.NewAdapter(fileSize, blockSize, blockSize, sw, "bt")
	edAdapter := ed2k.NewAdapter(fileSize, blockSize, blockSize, sw, "ed2k")
	if btAdapter == nil || edAdapter == nil {
		t.Fatal("nil adapter")
	}
	if btAdapter.Swarm != sw || edAdapter.Swarm != sw {
		t.Fatal("adapters do not share the same swarm")
	}

	btLeased := btAdapter.Lease("bt", 2)
	edLeased := edAdapter.Lease("ed2k", blockCount)

	seen := make(map[uint64]bool)
	for _, b := range btLeased {
		if seen[b] {
			t.Fatalf("duplicate lease within bt: %d", b)
		}
		seen[b] = true
	}
	for _, p := range edLeased {
		if seen[p] {
			t.Fatalf("block %d handed to both networks", p)
		}
		seen[p] = true
	}
	if len(seen) != blockCount {
		t.Fatalf("leased union covers %d blocks, want %d (bt=%v ed2k=%v)",
			len(seen), blockCount, btLeased, edLeased)
	}

	btPayload := []byte("bt-payload")
	for _, piece := range btLeased {
		if !btAdapter.Complete("bt", piece, btPayload) {
			t.Fatalf("Complete(bt, %d) returned false", piece)
		}
	}

	if btAdapter.Complete("bt", btLeased[0], []byte("bt-duplicate")) {
		t.Fatal("duplicate completion by bt accepted")
	}
	if !bytes.Equal(sw.Block(btLeased[0]), btPayload) {
		t.Fatalf("stored bytes overwritten: got %q, want %q", sw.Block(btLeased[0]), btPayload)
	}

	if sw.Complete("ed2k", btLeased[0], []byte("ed2k-duplicate")) {
		t.Fatal("cross-network duplicate completion accepted")
	}
	if !bytes.Equal(sw.Block(btLeased[0]), btPayload) {
		t.Fatalf("stored bytes overwritten by cross-network duplicate")
	}

	edPayload := []byte("ed2k-payload")
	for _, part := range edLeased {
		if !edAdapter.Complete("ed2k", part, edPayload) {
			t.Fatalf("Complete(ed2k, %d) returned false", part)
		}
	}

	if !sw.IsComplete() {
		t.Fatal("IsComplete() = false, want true")
	}
	if sw.VerifiedCount() != uint64(blockCount) {
		t.Fatalf("VerifiedCount = %d, want %d", sw.VerifiedCount(), blockCount)
	}
	for i := uint64(0); i < sw.BlockCount(); i++ {
		if sw.VerifiedBy(i) == "" {
			t.Fatalf("block %d has empty VerifiedBy()", i)
		}
	}
	if sw.VerifiedCount("bt") == 0 {
		t.Fatal("bt contributed no blocks")
	}
	if sw.VerifiedCount("ed2k") == 0 {
		t.Fatal("ed2k contributed no blocks")
	}
}
