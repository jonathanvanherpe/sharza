// SPDX-License-Identifier: GPL-3.0-or-later

package bt

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/anacrolix/torrent"
)

// Paths to the Transmission 4.x tools on the host. The test is env-free: it
// either runs against these binaries or skips loudly.
const (
	uploadOracleDaemon = "/usr/bin/transmission-daemon"
	uploadOracleCreate = "/usr/bin/transmission-create"
	uploadOracleRemote = "/usr/bin/transmission-remote"
)

// uploadOracleContent is deterministic and spans several pieces, so the
// upload path serves more than one piece request.
func uploadOracleContent(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*131 + i>>8)
	}
	return b
}

// uploadOracleExecutable reports whether path is an executable regular file.
func uploadOracleExecutable(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir() && st.Mode()&0o111 != 0
}

// uploadOracleSettings writes a settings.json that turns off every discovery
// path except loopback peering. CLI flags cannot disable PEX, so it lives here.
func uploadOracleSettings(t *testing.T, cfgDir string, peerPort, rpcPort int) {
	t.Helper()
	settings := map[string]any{
		"dht-enabled":                 false,
		"lpd-enabled":                 false,
		"pex-enabled":                 false,
		"utp-enabled":                 false,
		"port-forwarding-enabled":     false,
		"blocklist-enabled":           false,
		"rpc-enabled":                 true,
		"rpc-authentication-required": false,
		"rpc-whitelist-enabled":       true,
		"rpc-whitelist":               "127.0.0.1",
		"rpc-bind-address":            "127.0.0.1",
		"rpc-port":                    rpcPort,
		"peer-port":                   peerPort,
		"peer-port-random-on-start":   false,
		"bind-address-ipv4":           "127.0.0.1",
	}
	b, err := json.MarshalIndent(settings, "", "    ")
	if err != nil {
		t.Fatalf("marshal settings: %v", err)
	}
	if err := os.WriteFile(filepath.Join(cfgDir, "settings.json"), b, 0o600); err != nil {
		t.Fatalf("write settings.json: %v", err)
	}
}

// uploadOracleRemoteList runs `transmission-remote <addr> -l` and returns its output.
func uploadOracleRemoteList(addr string) (string, error) {
	out, err := exec.Command(uploadOracleRemote, addr, "-l").CombinedOutput()
	return string(out), err
}

func TestTransmissionUploadOracle(t *testing.T) {
	for _, p := range []string{uploadOracleDaemon, uploadOracleCreate, uploadOracleRemote} {
		if !uploadOracleExecutable(p) {
			t.Skipf("%s is not an executable file; skipping transmission upload oracle (a skip is not a pass)", p)
		}
	}

	// Run a copy of the daemon from a fresh path so an AppArmor profile
	// attached to /usr/bin does not confine this loopback-only instance.
	binData, err := os.ReadFile(uploadOracleDaemon)
	if err != nil {
		t.Fatalf("read transmission-daemon: %v", err)
	}
	daemonBin := filepath.Join(t.TempDir(), "transmission-daemon")
	if err := os.WriteFile(daemonBin, binData, 0o755); err != nil {
		t.Fatalf("stage transmission-daemon: %v", err)
	}

	const name = "upload-oracle"
	content := uploadOracleContent(1 << 20)

	// Sharza is the seeder. Its data directory holds the file, and the
	// torrent comes from transmission-create so the infohash is Transmission's.
	seederDataDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(seederDataDir, name), content, 0o644); err != nil {
		t.Fatal(err)
	}
	torrentDir := t.TempDir()
	torrentPath := filepath.Join(torrentDir, name+".torrent")
	if out, err := exec.Command(uploadOracleCreate, "-o", torrentPath, filepath.Join(seederDataDir, name)).CombinedOutput(); err != nil {
		t.Fatalf("transmission-create: %v\n%s", err, out)
	}
	torrentBytes, err := os.ReadFile(torrentPath)
	if err != nil {
		t.Fatalf("read torrent: %v", err)
	}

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

	seederTorrent, err := seeder.AddTorrent(bytes.NewReader(torrentBytes))
	if err != nil {
		t.Fatalf("seeder AddTorrent: %v", err)
	}
	seederTorrent.VerifyData()
	select {
	case <-seederTorrent.Complete().On():
	case <-time.After(30 * time.Second):
		t.Fatalf("seeder did not complete (bytes=%d/%d)", seederTorrent.BytesCompleted(), seederTorrent.Length())
	}

	// Transmission is the leecher. It has no seed data, so it can only
	// finish by downloading from Sharza.
	cfgDir := t.TempDir()
	leecherDataDir := t.TempDir()
	watchDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(watchDir, name+".torrent"), torrentBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	peerPort := freePort(t)
	rpcPort := freePort(t)
	uploadOracleSettings(t, cfgDir, peerPort, rpcPort)

	args := []string{
		"-f",
		"-g", cfgDir,
		"-w", leecherDataDir,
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

	rpcAddr := fmt.Sprintf("127.0.0.1:%d", rpcPort)
	// Wait until the daemon answers RPC and has ingested the torrent. Sharza
	// dials only after that, since Transmission rejects peers for unknown infohashes.
	deadline := time.Now().Add(30 * time.Second)
	for {
		out, err := uploadOracleRemoteList(rpcAddr)
		if err == nil && strings.Contains(out, name) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("transmission did not ingest torrent: last list err=%v out=%q", err, out)
		}
		time.Sleep(200 * time.Millisecond)
	}

	// Sharza dials Transmission's peer port on loopback. Transmission has no
	// CLI to add a peer, so the seeder side makes the connection.
	seederTorrent.AddPeers([]torrent.PeerInfo{{
		Addr:   &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: peerPort},
		Source: torrent.PeerSourceDirect,
	}})

	// Transmission reports completion through RPC once every piece verifies.
	completeBy := time.Now().Add(120 * time.Second)
	var last string
	for {
		out, err := uploadOracleRemoteList(rpcAddr)
		last = out
		if err == nil && uploadOracleRowComplete(out, name) {
			break
		}
		if time.Now().After(completeBy) {
			t.Fatalf("transmission did not complete torrent via Sharza upload: last list=%q", last)
		}
		time.Sleep(200 * time.Millisecond)
	}

	// The bytes Transmission wrote must match the seed exactly.
	data, err := os.ReadFile(filepath.Join(leecherDataDir, name))
	if err != nil {
		t.Fatalf("read transmission output: %v", err)
	}
	if !bytes.Equal(data, content) {
		t.Errorf("transmission output differs from seed: got %d bytes, want %d", len(data), len(content))
	}

	// Sharza must have sent payload bytes. This separates real upload from a
	// case where the data came from elsewhere.
	stats := seederTorrent.Stats()
	if sent := stats.BytesWrittenData.Int64(); sent < int64(len(content)) {
		t.Errorf("seeder BytesWrittenData=%d, want at least %d", sent, len(content))
	}
}

// uploadOracleRowComplete reports whether the transmission-remote -l row for
// name shows 100% done.
func uploadOracleRowComplete(list, name string) bool {
	for _, line := range strings.Split(list, "\n") {
		if strings.Contains(line, name) && strings.Contains(line, "100%") {
			return true
		}
	}
	return false
}
