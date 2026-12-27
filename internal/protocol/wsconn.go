// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

package protocol

import (
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6455 Sec-WebSocket-Accept mandates SHA-1.
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

const (
	wsMagicGUID     = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	wsOpcodeCont    = 0x0
	wsOpcodeBinary  = 0x2
	wsOpcodeClose   = 0x8
	wsOpcodePing    = 0x9
	wsOpcodePong    = 0xA
	wsMaxFrameBytes = 16 * 1024 * 1024

	wsCloseFrameTimeout = time.Second
)

// ComputeWebSocketAccept returns the RFC 6455 Sec-WebSocket-Accept header for key.
func ComputeWebSocketAccept(key string) string {
	h := sha1.New() //nolint:gosec // Required by RFC 6455 Section 1.3.
	_, _ = io.WriteString(h, key+wsMagicGUID)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// GenerateWebSocketKey returns a random 16-byte base64 Sec-WebSocket-Key value.
func GenerateWebSocketKey() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(raw[:]), nil
}

// WSConn adapts an RFC 6455 WebSocket stream into a raw binary net.Conn for yamux.
// Clients mask outgoing frames per RFC 6455 Section 5.1; servers send unmasked frames.
type WSConn struct {
	conn     net.Conn
	isClient bool

	readMu    sync.Mutex
	readRem   int64
	readMask  [4]byte
	readMOff  int
	readHasM  bool
	writeMu   sync.Mutex
	closeOnce sync.Once
}

// NewWSConn wraps an already-upgraded WebSocket net.Conn as a binary stream net.Conn.
func NewWSConn(conn net.Conn, isClient bool) *WSConn {
	return &WSConn{conn: conn, isClient: isClient}
}

func (c *WSConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	for c.readRem == 0 {
		if err := c.nextDataFrameLocked(); err != nil {
			return 0, err
		}
	}
	want := len(p)
	if int64(want) > c.readRem {
		want = int(c.readRem)
	}
	n, err := c.conn.Read(p[:want])
	if n > 0 {
		if c.readHasM {
			for i := 0; i < n; i++ {
				p[i] ^= c.readMask[(c.readMOff+i)%4]
			}
			c.readMOff = (c.readMOff + n) % 4
		}
		c.readRem -= int64(n)
	}
	return n, err
}

func (c *WSConn) nextDataFrameLocked() error {
	for {
		var hdr [2]byte
		if _, err := io.ReadFull(c.conn, hdr[:]); err != nil {
			return err
		}
		opcode := hdr[0] & 0x0f
		masked := (hdr[1] & 0x80) != 0
		payloadLen := int64(hdr[1] & 0x7f)

		switch payloadLen {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(c.conn, ext[:]); err != nil {
				return err
			}
			payloadLen = int64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(c.conn, ext[:]); err != nil {
				return err
			}
			u := binary.BigEndian.Uint64(ext[:])
			if u > wsMaxFrameBytes {
				return errors.New("websocket frame exceeds maximum size")
			}
			payloadLen = int64(u)
		}
		if payloadLen > wsMaxFrameBytes {
			return errors.New("websocket frame exceeds maximum size")
		}

		var maskKey [4]byte
		if masked {
			if _, err := io.ReadFull(c.conn, maskKey[:]); err != nil {
				return err
			}
		}

		switch opcode {
		case wsOpcodeBinary, wsOpcodeCont:
			if payloadLen == 0 {
				continue
			}
			c.readRem = payloadLen
			c.readHasM = masked
			c.readMask = maskKey
			c.readMOff = 0
			return nil
		case wsOpcodePing:
			payload := make([]byte, payloadLen)
			if _, err := io.ReadFull(c.conn, payload); err != nil {
				return err
			}
			if masked {
				for i := range payload {
					payload[i] ^= maskKey[i%4]
				}
			}
			_ = c.writeFrame(wsOpcodePong, payload)
		case wsOpcodePong:
			if payloadLen > 0 {
				if _, err := io.CopyN(io.Discard, c.conn, payloadLen); err != nil {
					return err
				}
			}
		case wsOpcodeClose:
			if payloadLen > 0 {
				_, _ = io.CopyN(io.Discard, c.conn, payloadLen)
			}
			_ = c.writeFrame(wsOpcodeClose, nil)
			return io.EOF
		default:
			return fmt.Errorf("unexpected websocket opcode 0x%x", opcode)
		}
	}
}

func (c *WSConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err := c.writeFrame(wsOpcodeBinary, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *WSConn) writeFrame(opcode byte, payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	return c.writeFrameLocked(opcode, payload)
}

func (c *WSConn) writeFrameLocked(opcode byte, payload []byte) error {
	header := make([]byte, 0, 14)
	header = append(header, 0x80|opcode)
	maskBit := byte(0)
	if c.isClient {
		maskBit = 0x80
	}
	n := len(payload)
	switch {
	case n < 126:
		header = append(header, maskBit|byte(n))
	case n <= 0xffff:
		header = append(header, maskBit|126, byte(n>>8), byte(n))
	default:
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		header = append(header, maskBit|127)
		header = append(header, ext[:]...)
	}

	if c.isClient {
		var maskKey [4]byte
		if _, err := rand.Read(maskKey[:]); err != nil {
			return err
		}
		header = append(header, maskKey[:]...)
		masked := make([]byte, n)
		for i := 0; i < n; i++ {
			masked[i] = payload[i] ^ maskKey[i%4]
		}
		buf := make([]byte, len(header)+len(masked))
		copy(buf, header)
		copy(buf[len(header):], masked)
		_, err := c.conn.Write(buf)
		return err
	}

	if _, err := c.conn.Write(header); err != nil {
		return err
	}
	if n > 0 {
		_, err := c.conn.Write(payload)
		return err
	}
	return nil
}

func (c *WSConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		// A stalled peer can block a writer that holds writeMu, or the close frame itself, so the
		// frame is best effort: only closing the connection releases that writer.
		if c.writeMu.TryLock() {
			_ = c.conn.SetWriteDeadline(time.Now().Add(wsCloseFrameTimeout))
			_ = c.writeFrameLocked(wsOpcodeClose, nil)
			c.writeMu.Unlock()
		}
		err = c.conn.Close()
	})
	return err
}

func (c *WSConn) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *WSConn) RemoteAddr() net.Addr               { return c.conn.RemoteAddr() }
func (c *WSConn) SetDeadline(t time.Time) error      { return c.conn.SetDeadline(t) }
func (c *WSConn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *WSConn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }
