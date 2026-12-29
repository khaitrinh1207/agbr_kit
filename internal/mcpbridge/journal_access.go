// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package mcpbridge

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
)

// ApproveJournalAccess sends an approval over the connection that created this bridge's sessions.
// The server grants it only when the code belongs to a session of exactly that connection.
func (b *Bridge) ApproveJournalAccess(ctx context.Context, code string, confirm bool) (protocol.JournalApproval, error) {
	var approval protocol.JournalApproval
	if !b.hasBrowserSession() {
		return approval, protocol.ErrJournalCodeNotFound
	}
	payload, err := json.Marshal(protocol.JournalApproveRequest{Code: code, Confirm: confirm})
	if err != nil {
		return approval, err
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.baseURL+"/api/live/journal-approve", bytes.NewReader(payload))
	if err != nil {
		return approval, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := b.client.Do(req)
	if err != nil {
		return approval, err
	}
	defer resp.Body.Close()
	body := io.LimitReader(resp.Body, 4096)
	switch resp.StatusCode {
	case http.StatusOK:
		err = json.NewDecoder(body).Decode(&approval)
	case http.StatusNotFound:
		err = protocol.ErrJournalCodeNotFound
	default:
		_, _ = io.Copy(io.Discard, body)
		err = fmt.Errorf("journal approval returned HTTP %d", resp.StatusCode)
	}
	return approval, err
}

func (b *Bridge) hasBrowserSession() bool {
	b.mu.Lock()
	slots := make([]*contextSlot, 0, len(b.contexts))
	for _, slot := range b.contexts {
		slots = append(slots, slot)
	}
	b.mu.Unlock()
	for _, slot := range slots {
		if slot.getSessionID() != "" {
			return true
		}
	}
	return false
}
