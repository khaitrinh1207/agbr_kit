// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package mcpbridge

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
)

func TestApproveJournalAccessUsesOnlyTheBridgesOwnConnection(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		var body protocol.JournalApproveRequest
		_ = json.NewDecoder(r.Body).Decode(&body)
		if r.Method != http.MethodPost || r.URL.Path != "/api/live/journal-approve" || body.Code != "ABCD-2345" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(protocol.JournalApproval{SessionID: "sess-1", SessionName: "checkout", Approved: body.Confirm})
	}))
	defer srv.Close()

	bridge, err := NewBridge(BridgeOptions{Client: srv.Client(), BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}

	// A process that has created no browser session has nothing to approve and stays off the network.
	_, err = bridge.ApproveJournalAccess(context.Background(), "ABCD-2345", true)
	if !errors.Is(err, protocol.ErrJournalCodeNotFound) || requests.Load() != 0 {
		t.Fatalf("no session: err=%v requests=%d", err, requests.Load())
	}

	bridge.contexts[""].setSessionID("sess-1")
	described, err := bridge.ApproveJournalAccess(context.Background(), "ABCD-2345", false)
	if err != nil || described.SessionName != "checkout" || described.Approved {
		t.Fatalf("describe=%+v err=%v", described, err)
	}
	approved, err := bridge.ApproveJournalAccess(context.Background(), "ABCD-2345", true)
	if err != nil || !approved.Approved {
		t.Fatalf("approve=%+v err=%v", approved, err)
	}
	if _, err := bridge.ApproveJournalAccess(context.Background(), "WRNG-2222", true); !errors.Is(err, protocol.ErrJournalCodeNotFound) {
		t.Fatalf("unknown code: %v", err)
	}
}
