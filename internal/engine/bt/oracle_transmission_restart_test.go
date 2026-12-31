// SPDX-License-Identifier: GPL-3.0-or-later

package bt

import (
	"bytes"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/anacrolix/torrent"
)

// TestTransmissionRestartNoRedownload is the differential leg of the restart
// exit-gate criterion. Transmission keeps seeding for the whole test. Sharza
// leeches to completion, is closed, and is restarted on the same state dir.
// The restarted client must become complete from disk alone and must fetch
// zero further bytes from the peer once it is reconnected.
func TestTransmissionRestartNoRedownload(t *testing.T) {
	bin := os.Getenv("TRANSMISSION_BIN")
	if bin == "" {
		bin = transmissionOracleDefaultDaemon
	}
	info, err := os.Stat(bin)
	if err != nil || info.IsDir() || info.Mode()&0o111 == 0 {
		t.Skipf("%s is not an executable file; skipping transmission restart test (a skip is not a pass)", bin)
	}

	transmissionCreate := filepath.Join(filepath.Dir(bin), "transmission-create")
	if st, err := os.Stat(transmissionCreate); err != nil || st.IsDir() || st.Mode()&0o111 == 0 {
		if p, err := exec.LookPath("transmission-create"); err == nil {
			transmissionCreate = p
		} else {
			t.Skipf("transmission-create not found alongside TRANSMISSION_BIN or on PATH; skipping transmission restart test")
		}
	}

	// Stage a copy so an AppArmor profile on the original path does not
	// confine this loopback-only instance (same as TestTransmissionOracle).
	binData, err := os.ReadFile(bin)
	if err != nil {
		t.Fatalf("read transmission binary: %v", err)
	}
	daemonBin := filepath.Join(t.TempDir(), "transmission-daemon")
	if err := os.WriteFile(daemonBin, binData, 0o755); err != nil {
		t.Fatalf("stage transmission binary: %v", err)
	}

	seedContent := []byte("hello, transmission restart oracle\n")
	seedName := "greeting"

	dataDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dataDir, seedName), seedContent, 0o644); err != nil {
		t.Fatal(err)
	}

	watchDir := t.TempDir()
	torrentPath := filepath.Join(watchDir, seedName+".torrent")
	if out, err := exec.Command(transmissionCreate, "-o", torrentPath, filepath.Join(dataDir, seedName)).CombinedOutput(); err != nil {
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

	// Wait for the daemon to ingest the watched torrent, as the oracle does.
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

	peer := torrent.PeerInfo{
		Addr:   &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: peerPort},
		Source: torrent.PeerSourceDirect,
	}

	// Session 1: a fresh download from Transmission to completion.
	leecherDataDir := t.TempDir()
	leecher, err := New(Options{
		DataDir:         leecherDataDir,
		ListenPort:      0,
		NoDHT:           true,
		DisableTrackers: true,
	})
	if err != nil {
		t.Fatalf("leecher New: %v", err)
	}
	firstTorrent, err := leecher.AddTorrent(bytes.NewReader(torrentBytes))
	if err != nil {
		leecher.Close()
		t.Fatalf("leecher AddTorrent: %v", err)
	}
	firstTorrent.DownloadAll()
	firstTorrent.AddPeers([]torrent.PeerInfo{peer})

	select {
	case <-firstTorrent.Complete().On():
	case <-time.After(120 * time.Second):
		leecher.Close()
		t.Fatalf("first session did not complete (bytes=%d/%d)", firstTorrent.BytesCompleted(), firstTorrent.Length())
	}
	if got := fetchedFromPeers(firstTorrent); got != firstTorrent.Length() {
		leecher.Close()
		t.Fatalf("first session fetched=%d from peers, want Length=%d", got, firstTorrent.Length())
	}

	resumeDir := t.TempDir()
	if err := leecher.SaveTorrents(resumeDir); err != nil {
		leecher.Close()
		t.Fatalf("SaveTorrents: %v", err)
	}
	// Stop the Sharza side. Transmission keeps running.
	leecher.Close()

	// Restart the Sharza side on the same state dir.
	restarted, err := New(Options{
		DataDir:         leecherDataDir,
		ListenPort:      0,
		NoDHT:           true,
		DisableTrackers: true,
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

	// Completion must come from disk before the peer is reattached.
	awaitCompleteFromDisk(t, rt, 30*time.Second)

	// As in TestTorrentSurvivesRestart, a complete torrent dials no peers, so
	// the zero-byte check rests on awaitCompleteFromDisk plus a settle window.
	rt.DownloadAll()
	rt.AddPeers([]torrent.PeerInfo{peer})
	time.Sleep(time.Second)

	if got := rt.BytesCompleted(); got != rt.Length() {
		t.Errorf("BytesCompleted=%d, want Length=%d", got, rt.Length())
	}
	t.Logf("post-restart ConnStats.BytesReadUsefulData=%d (first session %d)", fetchedFromPeers(rt), fetchedFromPeers(firstTorrent))
	if delta := fetchedFromPeers(rt) - baseline; delta != 0 {
		t.Errorf("post-restart fetched from transmission = %d bytes, want 0 (no re-download)", delta)
	}
	if err := rt.VerifyData(); err != nil {
		t.Errorf("VerifyData: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(leecherDataDir, rt.Name()))
	if err != nil {
		t.Fatalf("read restored file: %v", err)
	}
	if !bytes.Equal(data, seedContent) {
		t.Errorf("restored bytes = %q, want %q", string(data), string(seedContent))
	}
}
