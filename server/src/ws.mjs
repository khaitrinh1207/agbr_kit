// Copyright 2026 Khai Trinh
// SPDX-License-Identifier: Apache-2.0

import crypto from "node:crypto";

const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_INBOUND_FRAME_BYTES = 2 * 1024 * 1024;
export const SOCKET_HIGH_WATER_BYTES = 96 * 1024;

export const WS_OPCODE = Object.freeze({
  CONTINUATION: 0x0,
  TEXT: 0x1,
  BINARY: 0x2,
  CLOSE: 0x8,
  PING: 0x9,
  PONG: 0xa,
});

export const WS_CLOSE = Object.freeze({
  NORMAL: 1000,
  PROTOCOL_ERROR: 1002,
  MESSAGE_TOO_BIG: 1009,
});

export const STREAM_MAGIC = 0x58; // 'X'
export const MSG_TYPE_FRAME = 0x01;
export const MSG_TYPE_ACK = 0x02;
export const FRAME_HEADER_BYTES = 24;

export const CODEC_JPEG = 0;
export const CODEC_WEBP = 1;

export function exactBase64ByteLength(encoded) {
  const len = encoded.length;
  if (len === 0) return 0;
  let pad = 0;
  if (encoded.charCodeAt(len - 1) === 61) pad += 1;
  if (len > 1 && encoded.charCodeAt(len - 2) === 61) pad += 1;
  return Math.floor((len * 3) / 4) - pad;
}

export function clampInt(value, { min, max, fallback }) {
  const n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, Math.round(n)));
}

function wsFrameHeaderLength(payloadLen) {
  if (payloadLen < 126) return 2;
  if (payloadLen < 65536) return 4;
  return 10;
}

function writeWsFrameHeader(out, opcode, payloadLen) {
  out[0] = 0x80 | (opcode & 0x0f);
  if (payloadLen < 126) {
    out[1] = payloadLen;
  } else if (payloadLen < 65536) {
    out[1] = 126;
    out.writeUInt16BE(payloadLen, 2);
  } else {
    out[1] = 127;
    out.writeUInt32BE(0, 2);
    out.writeUInt32BE(payloadLen >>> 0, 6);
  }
}

export function encodeWsFrame(opcode, payloadBuf) {
  const len = payloadBuf.length;
  const headerLen = wsFrameHeaderLength(len);
  const out = Buffer.allocUnsafe(headerLen + len);
  writeWsFrameHeader(out, opcode, len);
  if (len > 0) payloadBuf.copy(out, headerLen);
  return out;
}

function writeScreencastHeader(
  out,
  offset,
  { seq, flags, codec, deviceWidth, deviceHeight, offsetTop, pageScaleFactor, sentAtMs }
) {
  out[offset] = STREAM_MAGIC;
  out[offset + 1] = MSG_TYPE_FRAME;
  out[offset + 2] = flags & 0xff;
  out[offset + 3] = codec & 0xff;
  out.writeUInt32BE(seq >>> 0, offset + 4);
  out.writeUInt16BE(clampInt(deviceWidth, { min: 0, max: 65535, fallback: 1280 }), offset + 8);
  out.writeUInt16BE(clampInt(deviceHeight, { min: 0, max: 65535, fallback: 800 }), offset + 10);
  out.writeInt16BE(clampInt(offsetTop, { min: -32768, max: 32767, fallback: 0 }), offset + 12);
  out.writeUInt16BE(
    clampInt(Math.round((Number(pageScaleFactor) || 1) * 100), { min: 1, max: 65535, fallback: 100 }),
    offset + 14
  );
  out.writeDoubleBE(sentAtMs, offset + 16);
}

/**
 * Packs a 24-byte binary screencast header and image payload into a single RFC 6455 binary WS frame.
 * Accepts either zero-copy `base64Data` (decodes directly into the output buffer) or pre-decoded `jpegBuf`.
 */
export function encodeBinaryScreencastWsFrame({
  seq,
  flags = 0,
  codec = CODEC_JPEG,
  deviceWidth = 1280,
  deviceHeight = 800,
  offsetTop = 0,
  pageScaleFactor = 1,
  sentAtMs = Date.now(),
  jpegBuf = null,
  base64Data = null,
}) {
  const headerMeta = { seq, flags, codec, deviceWidth, deviceHeight, offsetTop, pageScaleFactor, sentAtMs };

  if (typeof base64Data === "string" && !jpegBuf) {
    const estImageLen = exactBase64ByteLength(base64Data);
    const estPayloadLen = FRAME_HEADER_BYTES + estImageLen;
    const wsHeaderLen = wsFrameHeaderLength(estPayloadLen);
    const out = Buffer.allocUnsafe(wsHeaderLen + estPayloadLen);
    const written = out.write(base64Data, wsHeaderLen + FRAME_HEADER_BYTES, estImageLen, "base64");
    if (written === estImageLen) {
      writeWsFrameHeader(out, WS_OPCODE.BINARY, estPayloadLen);
      writeScreencastHeader(out, wsHeaderLen, headerMeta);
      return out;
    }
    // Fallback if input base64 contained whitespace/padding anomalies.
    const decoded = Buffer.from(base64Data, "base64");
    return encodeBinaryScreencastWsFrame({ ...headerMeta, jpegBuf: decoded });
  }

  const imageBuf = jpegBuf || Buffer.alloc(0);
  const payloadLen = FRAME_HEADER_BYTES + imageBuf.length;
  const wsHeaderLen = wsFrameHeaderLength(payloadLen);
  const out = Buffer.allocUnsafe(wsHeaderLen + payloadLen);
  writeWsFrameHeader(out, WS_OPCODE.BINARY, payloadLen);
  writeScreencastHeader(out, wsHeaderLen, headerMeta);
  if (imageBuf.length > 0) {
    imageBuf.copy(out, wsHeaderLen + FRAME_HEADER_BYTES);
  }
  return out;
}

// Minimal zero-dependency RFC 6455 WebSocket server over an upgraded UDS/TCP socket
// with missed-PONG zombie watchdog.
export function acceptWebSocket(req, socket, head, options = {}) {
  const key = String(req.headers["sec-websocket-key"] || "").trim();
  if (!key) {
    socket.end("HTTP/1.1 400 Bad WebSocket Key\r\nConnection: close\r\n\r\n");
    return null;
  }

  const pingIntervalMs = clampInt(options.pingIntervalMs, { min: 10, max: 300_000, fallback: 20_000 });
  const maxMissedPongs = clampInt(options.maxMissedPongs, { min: 1, max: 10, fallback: 3 });

  const accept = crypto.createHash("sha1").update(key + WS_GUID).digest("base64");
  socket.setNoDelay?.(true);
  socket.setKeepAlive?.(true, 15_000);
  socket.write(
    [
      "HTTP/1.1 101 Switching Protocols",
      "Upgrade: websocket",
      "Connection: Upgrade",
      `Sec-WebSocket-Accept: ${accept}`,
      "\r\n",
    ].join("\r\n")
  );

  let closed = false;
  let rxBuf = Buffer.alloc(0);
  let fragOpcode = 0;
  let fragChunks = [];
  let fragBytes = 0;
  let missedPongs = 0;

  const handlers = { text: [], binary: [], close: [], drain: [] };

  function emitClose(reason = "closed") {
    if (closed) return;
    closed = true;
    clearInterval(pingTimer);
    for (const fn of handlers.close) {
      try {
        fn(reason);
      } catch {
        /* ignore */
      }
    }
  }

  function writeRaw(buf) {
    if (closed || socket.destroyed || !socket.writable) return false;
    try {
      return socket.write(buf);
    } catch {
      emitClose("write-error");
      return false;
    }
  }

  function sendClose(code = WS_CLOSE.NORMAL) {
    if (closed || socket.destroyed || !socket.writable) return;
    const payload = Buffer.allocUnsafe(2);
    payload.writeUInt16BE(code, 0);
    writeRaw(encodeWsFrame(WS_OPCODE.CLOSE, payload));
    try {
      socket.end();
    } catch {
      /* ignore */
    }
  }

  function dispatchMessage(opcode, payload) {
    if (opcode === WS_OPCODE.TEXT) {
      const text = payload.toString("utf8");
      for (const fn of handlers.text) {
        try {
          fn(text);
        } catch {
          /* ignore */
        }
      }
    } else if (opcode === WS_OPCODE.BINARY) {
      for (const fn of handlers.binary) {
        try {
          fn(payload);
        } catch {
          /* ignore */
        }
      }
    }
  }

  function parseFrames() {
    while (rxBuf.length >= 2 && !closed) {
      const headerByte = rxBuf[0];
      const lengthByte = rxBuf[1];
      const fin = (headerByte & 0x80) !== 0;
      const opcode = headerByte & 0x0f;
      const masked = (lengthByte & 0x80) !== 0;
      let payloadLen = lengthByte & 0x7f;
      let offset = 2;

      if (!masked) {
        sendClose(WS_CLOSE.PROTOCOL_ERROR);
        emitClose("unmasked-client-frame");
        return;
      }
      if (payloadLen === 126) {
        if (rxBuf.length < 4) return;
        payloadLen = rxBuf.readUInt16BE(2);
        offset = 4;
      } else if (payloadLen === 127) {
        if (rxBuf.length < 10) return;
        const hi = rxBuf.readUInt32BE(2);
        const lo = rxBuf.readUInt32BE(6);
        if (hi !== 0 || lo > MAX_INBOUND_FRAME_BYTES) {
          sendClose(WS_CLOSE.MESSAGE_TOO_BIG);
          emitClose("frame-too-large");
          return;
        }
        payloadLen = lo;
        offset = 10;
      }

      if (payloadLen > MAX_INBOUND_FRAME_BYTES) {
        sendClose(WS_CLOSE.MESSAGE_TOO_BIG);
        emitClose("frame-too-large");
        return;
      }

      const frameTotal = offset + 4 + payloadLen;
      if (rxBuf.length < frameTotal) return;

      const maskKey = rxBuf.subarray(offset, offset + 4);
      const raw = rxBuf.subarray(offset + 4, frameTotal);
      const payload = Buffer.allocUnsafe(payloadLen);
      for (let i = 0; i < payloadLen; i++) {
        payload[i] = raw[i] ^ maskKey[i & 3];
      }
      rxBuf = rxBuf.subarray(frameTotal);

      if (opcode === WS_OPCODE.CLOSE) {
        sendClose(WS_CLOSE.NORMAL);
        emitClose("client-close");
        return;
      }
      if (opcode === WS_OPCODE.PING) {
        missedPongs = 0;
        writeRaw(encodeWsFrame(WS_OPCODE.PONG, payload));
        continue;
      }
      if (opcode === WS_OPCODE.PONG) {
        missedPongs = 0;
        continue;
      }

      // Any valid client application frame proves peer liveness.
      missedPongs = 0;

      if (opcode === WS_OPCODE.TEXT || opcode === WS_OPCODE.BINARY) {
        if (fin) {
          dispatchMessage(opcode, payload);
        } else {
          fragOpcode = opcode;
          fragChunks = [payload];
          fragBytes = payload.length;
        }
      } else if (opcode === WS_OPCODE.CONTINUATION && fragOpcode) {
        fragBytes += payload.length;
        if (fragBytes > MAX_INBOUND_FRAME_BYTES) {
          sendClose(WS_CLOSE.MESSAGE_TOO_BIG);
          emitClose("fragment-too-large");
          return;
        }
        fragChunks.push(payload);
        if (fin) {
          const full = Buffer.concat(fragChunks, fragBytes);
          const op = fragOpcode;
          fragOpcode = 0;
          fragChunks = [];
          fragBytes = 0;
          dispatchMessage(op, full);
        }
      } else {
        sendClose(WS_CLOSE.PROTOCOL_ERROR);
        emitClose("unknown-opcode");
        return;
      }
    }
  }

  const pingTimer = setInterval(() => {
    if (closed) return;
    if (missedPongs >= maxMissedPongs) {
      sendClose(WS_CLOSE.NORMAL);
      try {
        socket.destroy();
      } catch {
        /* ignore */
      }
      emitClose("pong-timeout");
      return;
    }
    missedPongs += 1;
    writeRaw(encodeWsFrame(WS_OPCODE.PING, Buffer.alloc(0)));
  }, pingIntervalMs);
  pingTimer.unref?.();

  socket.on("data", (chunk) => {
    if (closed) return;
    rxBuf = rxBuf.length === 0 ? Buffer.from(chunk) : Buffer.concat([rxBuf, chunk]);
    parseFrames();
  });
  socket.on("drain", () => {
    if (closed) return;
    for (const fn of handlers.drain) {
      try {
        fn();
      } catch {
        /* ignore */
      }
    }
  });
  socket.on("end", () => emitClose("end"));
  socket.on("close", () => emitClose("close"));
  socket.on("error", () => emitClose("error"));

  if (head && head.length > 0) {
    rxBuf = Buffer.from(head);
    queueMicrotask(() => parseFrames());
  }
  socket.resume();

  return {
    get closed() {
      return closed;
    },
    get bufferedAmount() {
      return socket.destroyed ? 0 : socket.writableLength;
    },
    sendText(text) {
      return writeRaw(encodeWsFrame(WS_OPCODE.TEXT, Buffer.from(String(text), "utf8")));
    },
    sendJson(obj) {
      return writeRaw(encodeWsFrame(WS_OPCODE.TEXT, Buffer.from(JSON.stringify(obj), "utf8")));
    },
    sendBinary(buf) {
      return writeRaw(encodeWsFrame(WS_OPCODE.BINARY, buf));
    },
    sendRawFrame(buf) {
      return writeRaw(buf);
    },
    close(code = WS_CLOSE.NORMAL) {
      sendClose(code);
      emitClose("server-close");
    },
    onText(fn) {
      handlers.text.push(fn);
    },
    onBinary(fn) {
      handlers.binary.push(fn);
    },
    onDrain(fn) {
      handlers.drain.push(fn);
    },
    onClose(fn) {
      handlers.close.push(fn);
    },
  };
}
