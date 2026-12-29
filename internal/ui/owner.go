// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package ui

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/khaitrinh1207/agbr_kit/internal/protocol"
)

const (
	ownerSocketPrefix = "o-"
	ownerSocketSuffix = ".sock"
	// sun_path holds 104 bytes on macOS and 108 on Linux, including the terminator.
	maxOwnerSocketPath = 103
	ownerCallTimeout   = 10 * time.Second
	ownerMessageLimit  = 4 * 1024
	ownerNotFound      = "not_found"
)

// OwnerApprover forwards one approval request over the connection that owns the sessions.
type OwnerApprover func(ctx context.Context, code string, confirm bool) (protocol.JournalApproval, error)

// ErrOwnerDeclined means the person at the terminal did not confirm.
var ErrOwnerDeclined = errors.New("approval declined")

type ownerReply struct {
	Approval protocol.JournalApproval `json:"approval"`
	Error    string                   `json:"error,omitempty"`
}

// OwnerChannelDir is where running `agbr mcp` processes listen for `agbr journal approve`.
func OwnerChannelDir() (string, error) {
	base, err := DefaultRegistryDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "owner"), nil
}

// privateDir refuses a directory that is a link or belongs to someone else: only its owner can chmod it.
func privateDir(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	return os.Chmod(dir, 0o700)
}

// OwnerChannel is one process's listening socket.
type OwnerChannel struct {
	listener net.Listener
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	once     sync.Once
	closeErr error
}

// ListenOwnerChannel serves approval requests on an owner-only socket inside dir.
func ListenOwnerChannel(dir string, approve OwnerApprover) (*OwnerChannel, error) {
	suffix := make([]byte, 4)
	if _, err := rand.Read(suffix); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, fmt.Sprintf("%s%d-%s%s", ownerSocketPrefix, os.Getpid(), hex.EncodeToString(suffix), ownerSocketSuffix))
	if len(path) > maxOwnerSocketPath {
		return nil, fmt.Errorf("owner socket path is longer than %d bytes; set %s to a shorter directory", maxOwnerSocketPath, EnvRegistryDir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := privateDir(dir); err != nil {
		return nil, err
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = listener.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	channel := &OwnerChannel{listener: listener, cancel: cancel}
	channel.wg.Add(1)
	go channel.serve(ctx, approve)
	return channel, nil
}

func (c *OwnerChannel) serve(ctx context.Context, approve OwnerApprover) {
	defer c.wg.Done()
	for {
		conn, err := c.listener.Accept()
		if err != nil {
			return
		}
		c.wg.Add(1)
		go func() {
			defer c.wg.Done()
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(ownerCallTimeout))
			var request protocol.JournalApproveRequest
			line, err := bufio.NewReader(io.LimitReader(conn, ownerMessageLimit)).ReadBytes('\n')
			if err != nil || json.Unmarshal(line, &request) != nil {
				return
			}
			callCtx, cancel := context.WithTimeout(ctx, ownerCallTimeout)
			defer cancel()
			var reply ownerReply
			reply.Approval, err = approve(callCtx, request.Code, request.Confirm)
			switch {
			case errors.Is(err, protocol.ErrJournalCodeNotFound):
				reply.Error = ownerNotFound
			case err != nil:
				reply.Error = err.Error()
			}
			_ = json.NewEncoder(conn).Encode(reply)
		}()
	}
}

// Close stops listening and removes the socket.
func (c *OwnerChannel) Close() error {
	c.once.Do(func() {
		c.cancel()
		c.closeErr = c.listener.Close()
		c.wg.Wait()
	})
	return c.closeErr
}

func callOwner(ctx context.Context, path string, request protocol.JournalApproveRequest) (ownerReply, error) {
	var reply ownerReply
	callCtx, cancel := context.WithTimeout(ctx, ownerCallTimeout)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(callCtx, "unix", path)
	if err != nil {
		return reply, err
	}
	defer conn.Close()
	deadline, _ := callCtx.Deadline()
	_ = conn.SetDeadline(deadline)
	if err := json.NewEncoder(conn).Encode(request); err != nil {
		return reply, err
	}
	err = json.NewDecoder(io.LimitReader(conn, ownerMessageLimit)).Decode(&reply)
	return reply, err
}

func (r ownerReply) err() error {
	switch r.Error {
	case "":
		return nil
	case ownerNotFound:
		return protocol.ErrJournalCodeNotFound
	default:
		return errors.New(r.Error)
	}
}

// ApproveViaOwnerChannel finds the process whose sessions know code and approves it after ask.
func ApproveViaOwnerChannel(ctx context.Context, dir, code string, ask func(protocol.JournalApproval) bool) (protocol.JournalApproval, error) {
	var none protocol.JournalApproval
	if err := privateDir(dir); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return none, protocol.ErrJournalCodeNotFound
		}
		return none, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return none, err
	}
	failure := protocol.ErrJournalCodeNotFound
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, ownerSocketPrefix) || !strings.HasSuffix(name, ownerSocketSuffix) {
			continue
		}
		path := filepath.Join(dir, name)
		reply, err := callOwner(ctx, path, protocol.JournalApproveRequest{Code: code})
		if err != nil {
			continue // a socket left behind by a process that is gone
		}
		if err := reply.err(); err != nil {
			if !errors.Is(err, protocol.ErrJournalCodeNotFound) {
				failure = err
			}
			continue
		}
		if !ask(reply.Approval) {
			return none, ErrOwnerDeclined
		}
		confirmed, err := callOwner(ctx, path, protocol.JournalApproveRequest{Code: code, Confirm: true})
		if err != nil {
			return none, err
		}
		return confirmed.Approval, confirmed.err()
	}
	return none, failure
}
