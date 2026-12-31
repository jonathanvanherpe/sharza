// SPDX-License-Identifier: GPL-3.0-or-later

package bt

import (
	"bytes"
	"os"
	"testing"
	"time"

	"github.com/anacrolix/torrent"
)

// fetchedFromPeers returns the cumulative useful piece bytes this torrent has
// read from peers over the connection-stats counter of the vendored
// anacrolix/torrent (v1.61.0): TorrentStats.ConnStats.BytesReadUsefulData.
func fetchedFromPeers(t *torrent.Torrent) int64 {
	st := t.Stats()
	return st.ConnStats.BytesReadUsefulData.Int64()
}

func TestTorrentSurvivesRestart(t *testing.T) {
	seederDataDir := t.TempDir()
	if err := os.WriteFile(seederDataDir+"/greeting", []byte(greetingFileContents), 0o644); err != nil {
		t.Fatal(err)
	}
	mi := greetingMetaInfo()

	seeder, err := New(Options{
		DataDir:         seederDataDir,
		ListenPort:      0,
		NoDHT:           true,
		DisableTrackers: true,
		Seed:            true,
	})
	if err != nil {
		t.Fatalf("seeder New: %v", err)
	}
	defer seeder.Close()

	var buf bytes.Buffer
	if err := mi.Write(&buf); err != nil {
		t.Fatal(err)
	}
	seederTorrent, err := seeder.AddTorrent(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatalf("seeder AddTorrent: %v", err)
	}
	seederTorrent.VerifyData()

	select {
	case <-seederTorrent.Complete().On():
	case <-time.After(30 * time.Second):
		t.Fatal("seeder did not complete")
	}

	// First session: a leecher with its own data dir downloads from the
	// seeder. This proves the fetched-byte counter moves when data really
	// comes from peers, so a zero delta after restart means something.
	leecherDataDir := t.TempDir()
	leecher, err := New(Options{
		DataDir:         leecherDataDir,
		ListenPort:      0,
		NoDHT:           true,
		DisableTrackers: true,
		NoUpload:        true,
	})
	if err != nil {
		t.Fatalf("leecher New: %v", err)
	}

	firstTorrent, err := leecher.AddTorrent(bytes.NewReader(buf.Bytes()))
	if err != nil {
		leecher.Close()
		t.Fatalf("leecher AddTorrent: %v", err)
	}
	firstTorrent.DownloadAll()
	firstTorrent.AddClientPeer(seeder.inner)

	select {
	case <-firstTorrent.Complete().On():
	case <-time.After(60 * time.Second):
		leecher.Close()
		t.Fatal("first session did not complete from seeder")
	}
	if got := fetchedFromPeers(firstTorrent); got != firstTorrent.Length() {
		t.Fatalf("first session fetched=%d from peers, want Length=%d", got, firstTorrent.Length())
	}

	resumeDir := t.TempDir()
	if err := leecher.SaveTorrents(resumeDir); err != nil {
		leecher.Close()
		t.Fatalf("SaveTorrents: %v", err)
	}
	leecher.Close()

	// Restart: a new client on the same on-disk data and resume state.
	restarted, err := New(Options{
		DataDir:         leecherDataDir,
		ListenPort:      0,
		NoDHT:           true,
		DisableTrackers: true,
		NoUpload:        true,
	})
	if err != nil {
		t.Fatalf("restarted New: %v", err)
	}
	defer restarted.Close()

	loaded, err := restarted.LoadTorrents(resumeDir)
	if err != nil {
		t.Fatalf("LoadTorrents: %v", err)
	}
	if len(loaded) != 1 {
		t.Fatalf("loaded = %d, want 1", len(loaded))
	}

	rt := loaded[0]
	baseline := fetchedFromPeers(rt)

	// Completion must come from the on-disk state alone, before any peer is
	// attached. Otherwise a zero-byte result could be produced by a torrent
	// that was never complete and simply had not asked for pieces yet.
	awaitCompleteFromDisk(t, rt, 30*time.Second)

	// Connect the restored torrent to the still-running seeder. If the
	// restart lost the on-disk state, the torrent would now re-fetch from
	// the seeder and the counter below would rise.
	// A complete torrent with nothing wanted does not dial peers, so no
	// connection is expected here. The zero-byte check is still meaningful:
	// awaitCompleteFromDisk already proved the torrent needs nothing, and the
	// settle window gives any unexpected request time to show up.
	rt.DownloadAll()
	rt.AddClientPeer(seeder.inner)
	time.Sleep(time.Second)

	if got := rt.BytesCompleted(); got != rt.Length() {
		t.Errorf("BytesCompleted=%d, want Length=%d", got, rt.Length())
	}
	if !rt.Complete().Bool() {
		t.Errorf("Complete() = false, want true")
	}
	t.Logf("post-restart ConnStats.BytesReadUsefulData=%d", fetchedFromPeers(rt))
	if delta := fetchedFromPeers(rt) - baseline; delta != 0 {
		t.Errorf("post-restart fetched from peers = %d bytes, want 0 (no re-download)", delta)
	}
	if err := rt.VerifyData(); err != nil {
		t.Errorf("VerifyData: %v", err)
	}
}

// awaitCompleteFromDisk fails the test unless tor becomes complete within
// timeout. It must be called before any peer is attached.
func awaitCompleteFromDisk(t *testing.T, tor *torrent.Torrent, timeout time.Duration) {
	t.Helper()
	select {
	case <-tor.Complete().On():
	case <-time.After(timeout):
		t.Fatalf("restored torrent not complete from disk after %v (bytes=%d/%d)",
			timeout, tor.BytesCompleted(), tor.Length())
	}
}

