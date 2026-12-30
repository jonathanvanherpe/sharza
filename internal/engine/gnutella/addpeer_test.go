// SPDX-License-Identifier: GPL-3.0-or-later

package gnutella

import (
	"context"
	"testing"
	"time"
)

// TestAddPeerRefusedBeforeRunAndAfterStop checks the AddPeer guard. A dial loop
// must not be added before the engine runs, nor once Run has begun to stop,
// because Run waits on those goroutines and an add after the wait would race it.
func TestAddPeerRefusedBeforeRunAndAfterStop(t *testing.T) {
	eng := New()
	if err := eng.AddPeer(context.Background(), "127.0.0.1:1"); err == nil {
		t.Fatal("AddPeer before Run succeeded, want an error")
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- eng.Run(ctx, Options{Listen: "127.0.0.1:0", Logf: t.Logf})
	}()
	select {
	case <-eng.Ready():
	case <-time.After(testDeadline):
		t.Fatal("engine did not bind")
	}
	if err := eng.AddPeer(ctx, "127.0.0.1:1"); err != nil {
		t.Fatalf("AddPeer while running: %v", err)
	}
	if err := eng.AddPeer(ctx, "127.0.0.1:1"); err != nil {
		t.Fatalf("AddPeer again for the same address: %v", err)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
	case <-time.After(testDeadline):
		t.Fatal("engine did not stop")
	}
	if err := eng.AddPeer(context.Background(), "127.0.0.1:2"); err == nil {
		t.Fatal("AddPeer after Run stopped succeeded, want an error")
	}
}
