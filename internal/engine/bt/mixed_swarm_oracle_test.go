// SPDX-License-Identifier: GPL-3.0-or-later

package bt

import (
	"bytes"
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/anacrolix/torrent"
)

// TestMixedSwarmBTSourceReachesTrustGate is the mixed-job swarm check: one
// swarm that declares both a Gnutella source and a live BitTorrent source.
//
// Before the BitTorrent source is live, Gnutella is refused: its leases are
// empty and its completions store nothing. Then Transmission on loopback
// seeds the file, a real BitTorrent download runs, and each verified piece is
// fed to the swarm through the BT adapter. The swarm must complete with every
// canonical block verified by "bt", and Gnutella must stay refused after the
// BitTorrent source has verified the file.
//
// The Gnutella-only case is deliberately not asserted here. A swarm with no
// verifiable network still trusts Gnutella blocks, which is the open decision
// recorded in docs/handoff.md. The job-level "unverified" verdict for a
// Gnutella-only job is covered by the supervisor tests.
//
// Skips when the Transmission daemon or transmission-create is missing. A skip
// is not a pass, so the run is reported as skipped, not green.
func TestMixedSwarmBTSourceReachesTrustGate(t *testing.T) {
	bin := os.Getenv("TRANSMISSION_BIN")
	if bin == "" {
		bin = transmissionOracleDefaultDaemon
	}
	info, err := os.Stat(bin)
	if err != nil || info.IsDir() || info.Mode()&0o111 == 0 {
		t.Skipf("%s is not an executable file; skipping mixed swarm oracle (a skip is not a pass)", bin)
	}
	transmissionCreate := filepath.Join(filepath.Dir(bin), "transmission-create")
	if st, err := os.Stat(transmissionCreate); err != nil || st.IsDir() || st.Mode()&0o111 == 0 {
		p, lookErr := exec.LookPath("transmission-create")
		if lookErr != nil {
			t.Skipf("transmission-create not found; skipping mixed swarm oracle")
		}
		transmissionCreate = p
	}

	// Deterministic content, so a mismatch is easy to read in a failure.
	content := make([]byte, 64*1024)
	for i := range content {
		content[i] = byte(i*7 + i>>8)
	}
	const name = "mixed-swarm"

	torrentBytes, peerPort := seedWithTransmission(t, bin, transmissionCreate, content, name)

	leecherDataDir := t.TempDir()
	leecher, err := New(Options{
		DataDir:         leecherDataDir,
		ListenPort:      0,
		NoDHT:           true,
		DisableTrackers: true,
		Seed:            false,
	})
	if err != nil {
		t.Fatalf("leecher New: %v", err)
	}
	defer leecher.Close()

	lt, err := leecher.AddTorrent(bytes.NewReader(torrentBytes))
	if err != nil {
		t.Fatalf("leecher AddTorrent: %v", err)
	}
	size := uint64(lt.Length())
	if size != uint64(len(content)) {
		t.Fatalf("torrent length = %d, want %d", size, len(content))
	}
	// Piece and block size are equal, so each canonical block is one piece.
	// Adapter.Complete hands the same bytes to every block of a piece, which
	// is only correct in this one-to-one case.
	pieceLen := uint64(lt.Info().PieceLength)
	if pieceLen == 0 || size%pieceLen != 0 {
		t.Fatalf("piece length %d does not divide file size %d", pieceLen, size)
	}

	// Both networks are declared up front, as the job's sources would be.
	a := NewAdapter(size, pieceLen, pieceLen, "bt", "gnutella")
	sw := a.Swarm
	if sw == nil {
		t.Fatal("nil swarm")
	}

	// Before any BitTorrent block is verified, Gnutella is refused.
	if got := sw.Lease("gnutella", 8); len(got) != 0 {
		t.Fatalf("gnutella lease before bt source = %v, want none", got)
	}
	if sw.Complete("gnutella", 0, content[:pieceLen]) {
		t.Fatal("gnutella completion accepted while a bt source is declared")
	}
	if sw.IsVerified(0) {
		t.Fatal("block 0 verified by a refused gnutella completion")
	}

	lt.DownloadAll()
	lt.AddPeers([]torrent.PeerInfo{{
		Addr:   &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: peerPort},
		Source: torrent.PeerSourceDirect,
	}})

	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	select {
	case <-lt.Complete().On():
	case <-ctx.Done():
		t.Fatalf("leecher did not complete: %v (bytes=%d/%d)", ctx.Err(), lt.BytesCompleted(), lt.Length())
	}
	if err := lt.VerifyData(); err != nil {
		t.Fatalf("VerifyData: %v", err)
	}

	// The live BitTorrent source feeds the swarm, one verified piece at a time.
	got, err := os.ReadFile(filepath.Join(leecherDataDir, lt.Name()))
	if err != nil {
		t.Fatalf("read downloaded file: %v", err)
	}
	if !bytes.Equal(got, content) {
		t.Fatal("downloaded bytes differ from the seeded content")
	}
	pieces := a.PieceCount()
	for p := uint64(0); p < pieces; p++ {
		start := p * pieceLen
		end := start + pieceLen
		if end > size {
			end = size
		}
		if !a.Complete("bt", p, got[start:end]) {
			t.Fatalf("bt completion of piece %d refused", p)
		}
	}

	if !sw.IsComplete() {
		t.Fatalf("swarm not complete after bt source: unverified=%v", sw.Unverified())
	}
	if !a.IsComplete("bt") {
		t.Fatal("bt adapter not complete after every piece")
	}
	for b := uint64(0); b < sw.BlockCount(); b++ {
		if by := sw.VerifiedBy(b); by != "bt" {
			t.Errorf("block %d verified by %q, want %q", b, by, "bt")
		}
	}

	// The gate stays shut after the bt source has verified the file.
	if sw.Complete("gnutella", 0, content[:pieceLen]) {
		t.Fatal("gnutella completion accepted after bt verified the swarm")
	}
	if got := sw.Lease("gnutella", 1); len(got) != 0 {
		t.Fatalf("gnutella lease after bt verified the swarm = %v, want none", got)
	}
}

// seedWithTransmission writes content, makes a torrent of it with
// transmission-create, and starts a loopback Transmission daemon that seeds
// it. It returns the torrent bytes and the daemon's peer port. The daemon is
// stopped when the test ends.
func seedWithTransmission(t *testing.T, bin, transmissionCreate string, content []byte, name string) ([]byte, int) {
	t.Helper()

	// Copy the daemon binary to a fresh path so an AppArmor profile attached to
	// the original location does not confine our loopback-only instance.
	binData, err := os.ReadFile(bin)
	if err != nil {
		t.Fatalf("read transmission binary: %v", err)
	}
	daemonBin := filepath.Join(t.TempDir(), "transmission-daemon")
	if err := os.WriteFile(daemonBin, binData, 0o755); err != nil {
		t.Fatalf("stage transmission binary: %v", err)
	}

	dataDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dataDir, name), content, 0o644); err != nil {
		t.Fatal(err)
	}
	watchDir := t.TempDir()
	torrentPath := filepath.Join(watchDir, name+".torrent")
	if out, err := exec.Command(transmissionCreate, "-o", torrentPath, filepath.Join(dataDir, name)).CombinedOutput(); err != nil {
		t.Fatalf("transmission-create: %v\n%s", err, out)
	}
	torrentBytes, err := os.ReadFile(torrentPath)
	if err != nil {
		t.Fatalf("read torrent: %v", err)
	}

	cfgDir := t.TempDir()
	peerPort := freePort(t)
	rpcPort := freePort(t)
	args := []string{
		"-f",
		"-g", cfgDir,
		"-w", dataDir,
		"-c", watchDir,
		"-i", "127.0.0.1",
		"-I", "::1",
		"-O", "-Y", "-M",
		"-T",
		"-r", "127.0.0.1",
		"-P", strconv.Itoa(peerPort),
		"-p", strconv.Itoa(rpcPort),
		"--no-incomplete-dir",
		"--log-level=error",
	}
	cmd := exec.Command(daemonBin, args...)
	logFile, _ := os.Create(filepath.Join(t.TempDir(), "transmission.log"))
	if logFile != nil {
		cmd.Stdout = logFile
		cmd.Stderr = logFile
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start transmission-daemon: %v", err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
		if logFile != nil {
			logFile.Close()
		}
	})

	// Wait for the daemon to ingest the watched torrent, then let it settle.
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(torrentPath + ".added"); err == nil {
			break
		}
		if _, err := os.Stat(torrentPath); os.IsNotExist(err) {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	time.Sleep(1 * time.Second)
	return torrentBytes, peerPort
}
