// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package protocol

import (
	"net"
	"testing"
	"time"
)

// A peer that stopped reading (a lost network path) must not keep Close waiting for a writer or a close frame.
func TestWSConnCloseDoesNotWaitForAStalledPeer(t *testing.T) {
	for name, blockWriter := range map[string]bool{"a write is blocked": true, "no write in progress": false} {
		t.Run(name, func(t *testing.T) {
			local, peer := net.Pipe()
			defer peer.Close()
			ws := NewWSConn(local, false)
			if blockWriter {
				go func() { _, _ = ws.Write([]byte("never read")) }()
				time.Sleep(50 * time.Millisecond)
			}
			closed := make(chan struct{})
			go func() {
				_ = ws.Close()
				close(closed)
			}()
			select {
			case <-closed:
			case <-time.After(3 * time.Second):
				t.Fatal("Close is still waiting for the stalled peer")
			}
		})
	}
}
