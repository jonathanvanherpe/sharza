// SPDX-License-Identifier: GPL-3.0-or-later

package swarm

import (
	"bytes"
	"testing"

	"github.com/jonathanvanherpe/sharza/internal/blockmap"
	"github.com/jonathanvanherpe/sharza/internal/blockstore"
	"github.com/jonathanvanherpe/sharza/internal/scheduler"
)

func newSwarm(blocks uint64) *Swarm {
	bm := blockmap.New(blocks*blockmap.DefaultBlockSize, 0)
	bs := blockstore.New(bm)
	sc := scheduler.New(bm)
	return New(bs, sc)
}

func TestDisjointLeases(t *testing.T) {
	sw := newSwarm(4)
	a := sw.Lease("bt", 4)
	b := sw.Lease("ed2k", 4)
	seen := make(map[uint64]bool)
	for _, idx := range a {
		seen[idx] = true
	}
	for _, idx := range b {
		if seen[idx] {
			t.Fatalf("block %d handed to both networks", idx)
		}
	}
	if len(a)+len(b) != 4 {
		t.Fatalf("total leased = %d, want 4", len(a)+len(b))
	}
}

func TestPerNetworkVerification(t *testing.T) {
	sw := newSwarm(2)
	idxs := sw.Lease("bt", 1)
	if len(idxs) != 1 {
		t.Fatalf("lease len = %d, want 1", len(idxs))
	}
	idx := idxs[0]
	data := []byte("payload-bytes")
	if !sw.Complete("bt", idx, data) {
		t.Fatal("Complete returned false")
	}
	if !sw.BlockStore.IsVerified(idx, "bt") {
		t.Fatal("block not verified for bt")
	}
	if sw.BlockStore.IsVerified(idx, "ed2k") {
		t.Fatal("block verified for ed2k without completion")
	}
	got := sw.Block(idx)
	if !bytes.Equal(got, data) {
		t.Fatalf("Block = %q, want %q", got, data)
	}
	// completed block not handed out again
	more := sw.Lease("ed2k", 10)
	for _, b := range more {
		if b == idx {
			t.Fatal("completed block re-leased")
		}
	}
}

func TestNoDuplicateCompletion(t *testing.T) {
	sw := newSwarm(2)
	idxs := sw.Lease("bt", 1)
	if len(idxs) != 1 {
		t.Fatal("lease failed")
	}
	idx := idxs[0]
	data := []byte("x")
	if !sw.Complete("bt", idx, data) {
		t.Fatal("first Complete returned false")
	}
	if sw.Complete("bt", idx, data) {
		t.Fatal("duplicate completion by same network accepted")
	}
	if sw.Complete("ed2k", idx, data) {
		t.Fatal("duplicate completion by other network accepted")
	}
	if sw.VerifiedCount() != 1 {
		t.Fatalf("VerifiedCount = %d, want 1", sw.VerifiedCount())
	}
}

func TestCompletionOnlyAfterAllBlocks(t *testing.T) {
	sw := newSwarm(2)
	if sw.IsComplete() {
		t.Fatal("empty-ish: IsComplete true before any work")
	}
	idxs := sw.Lease("bt", 1)
	if len(idxs) != 1 {
		t.Fatal("lease failed")
	}
	sw.Complete("bt", idxs[0], []byte("a"))
	if sw.IsComplete() {
		t.Fatal("IsComplete true after partial completion")
	}
	if len(sw.Unverified()) != 1 {
		t.Fatalf("Unverified len = %d, want 1", len(sw.Unverified()))
	}
	if sw.VerifiedCount() != 1 {
		t.Fatalf("VerifiedCount = %d, want 1", sw.VerifiedCount())
	}
	more := sw.Lease("ed2k", 10)
	for _, idx := range more {
		sw.Complete("ed2k", idx, []byte("b"))
	}
	if !sw.IsComplete() {
		t.Fatal("IsComplete false after all blocks completed")
	}
	if len(sw.Unverified()) != 0 {
		t.Fatalf("Unverified len = %d, want 0", len(sw.Unverified()))
	}
	if sw.VerifiedCount() != 2 {
		t.Fatalf("VerifiedCount = %d, want 2", sw.VerifiedCount())
	}
}

func TestConstructorVariants(t *testing.T) {
	bm := blockmap.New(2*blockmap.DefaultBlockSize, 0)
	bs := blockstore.New(bm)
	sc := scheduler.New(bm)
	sw := New(bs, sc, "bt", "ed2k")
	if sw.BlockCount() != 2 {
		t.Fatalf("block count = %d", sw.BlockCount())
	}
	if sw.NetworkCount() != 2 {
		t.Fatalf("network count = %d", sw.NetworkCount())
	}
	sw2 := New(bm)
	if sw2.BlockCount() != 2 {
		t.Fatalf("block count = %d", sw2.BlockCount())
	}
	sw3 := New(2 * blockmap.DefaultBlockSize)
	if sw3.BlockCount() != 2 {
		t.Fatalf("block count = %d", sw3.BlockCount())
	}
	sw4 := New()
	if sw4.BlockCount() != 0 {
		t.Fatalf("block count = %d", sw4.BlockCount())
	}
}

// A Gnutella-only contribution to a job that has a verifiable source must stay
// unverified and unusable: no lease, no completion, no stored bytes. The
// verifiable network can still complete the job.
func TestGnutellaOnlyContributionUnverifiedWhenVerifiableSourceExists(t *testing.T) {
	sw := newSwarm(3)
	sw.AddNetwork("bt")
	sw.AddNetwork("gnutella")

	if got := sw.Lease("gnutella", 10); len(got) != 0 {
		t.Fatalf("Gnutella leased %v in a job with a verifiable source", got)
	}
	if sw.Complete("gnutella", 0, []byte("unverified")) {
		t.Fatal("Gnutella completion accepted")
	}
	if sw.MarkVerified("gnutella", 0) {
		t.Fatal("Gnutella MarkVerified accepted")
	}
	if sw.HasBlock(0) || sw.Block(0) != nil {
		t.Fatal("refused Gnutella bytes were stored")
	}
	if sw.IsVerified(0) || sw.VerifiedCount() != 0 {
		t.Fatal("refused Gnutella completion verified a block")
	}
	if sw.IsComplete() {
		t.Fatal("IsComplete true after Gnutella-only contribution")
	}
	if len(sw.Unverified()) != 3 {
		t.Fatalf("Unverified len = %d, want 3", len(sw.Unverified()))
	}

	// The verifiable network still completes the job.
	for _, b := range sw.Lease("bt", 3) {
		if !sw.Complete("bt", b, []byte{byte(b)}) {
			t.Fatalf("bt Complete(%d) returned false", b)
		}
	}
	if !sw.IsComplete() {
		t.Fatal("IsComplete false after bt completed every block")
	}
}

// In a mixed job, blocks verified by BitTorrent are kept, and Gnutella cannot
// take over or re-verify them. Gnutella does not get the remaining blocks
// either, so ed2k must finish them and they are attributed to ed2k only.
func TestMixedJobGnutellaBlocksNotAcceptedAsVerified(t *testing.T) {
	sw := newSwarm(3)
	sw.AddNetwork("bt")
	sw.AddNetwork("ed2k")
	sw.AddNetwork("gnutella")

	first := sw.Lease("bt", 1)
	if len(first) != 1 {
		t.Fatalf("bt lease = %v, want 1 block", first)
	}
	if !sw.Complete("bt", first[0], []byte("bt-bytes")) {
		t.Fatal("bt Complete returned false")
	}
	if got := sw.Lease("gnutella", 10); len(got) != 0 {
		t.Fatalf("Gnutella leased %v in a mixed job", got)
	}
	for i := uint64(0); i < sw.BlockCount(); i++ {
		if i == first[0] {
			continue
		}
		if sw.Complete("gnutella", i, []byte("gnu-bytes")) {
			t.Fatalf("Gnutella completion of block %d accepted", i)
		}
	}
	if sw.IsComplete() {
		t.Fatal("IsComplete true with Gnutella-only blocks outstanding")
	}
	for _, b := range sw.VerifiedBlocks() {
		if sw.VerifiedBy(b) == "gnutella" {
			t.Fatalf("block %d verified by gnutella", b)
		}
	}
	for _, b := range sw.Lease("ed2k", 10) {
		if !sw.Complete("ed2k", b, []byte{byte(b)}) {
			t.Fatalf("ed2k Complete(%d) returned false", b)
		}
	}
	if !sw.IsComplete() {
		t.Fatal("IsComplete false after ed2k finished the job")
	}
	if got := sw.VerifiedBy(first[0]); got != "bt" {
		t.Fatalf("VerifiedBy(bt block) = %q, want bt", got)
	}
}

// A block already leased to Gnutella before a verifiable source appears is
// refused at completion. The Gnutella lease is released, so the verifiable
// network can take the block.
func TestGnutellaCompletionRefusedAfterVerifiableSourceAppears(t *testing.T) {
	sw := newSwarm(2)
	leased := sw.Lease("gnutella", 1)
	if len(leased) != 1 {
		t.Fatalf("gnutella lease = %v, want 1 block", leased)
	}
	sw.AddNetwork("bt")
	idx := leased[0]
	if sw.Complete("gnutella", idx, []byte("late")) {
		t.Fatal("Gnutella completion accepted after a verifiable source appeared")
	}
	if sw.HasBlock(idx) || sw.IsVerified(idx) {
		t.Fatal("refused Gnutella completion stored or verified the block")
	}
	got := sw.Lease("bt", 2)
	found := false
	for _, b := range got {
		if b == idx {
			found = true
		}
	}
	if !found {
		t.Fatalf("bt could not lease released block %d (got %v)", idx, got)
	}
}

// Without a verifiable source the trust gate is off, so a Gnutella-only swarm
// keeps the behaviour the gnutella whole-file engine adapter depends on.
// Whether that behaviour is acceptable is an open question in docs/handoff.md.
func TestGnutellaOnlySwarmUnchangedWithoutVerifiableSource(t *testing.T) {
	sw := newSwarm(2)
	sw.AddNetwork("gnutella")
	for i := uint64(0); i < sw.BlockCount(); i++ {
		if !sw.Complete("gnutella", i, []byte("x")) {
			t.Fatalf("Complete(gnutella, %d) refused with no verifiable source", i)
		}
	}
	if !sw.IsComplete() {
		t.Fatal("IsComplete false for a Gnutella-only swarm that completed every block")
	}
}
