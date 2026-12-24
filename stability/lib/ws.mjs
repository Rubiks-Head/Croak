
import net from "node:net";
import crypto from "node:crypto";
import { EventEmitter } from "node:events";

const GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

export function wsAcceptKey(key) {
  return crypto.createHash("sha1").update(key + GUID).digest("base64");
}

export class MinimalWs extends EventEmitter {
  constructor(url) {
    super();
    const u = new URL(url);
    if (u.protocol !== "ws:") throw new Error(`unsupported WS scheme ${u.protocol}`);
    this.url = url;
    this.host = u.hostname;
    this.port = Number(u.port) || 80;
    this.path = u.pathname + u.search;
    this.socket = null;
    this.buf = Buffer.alloc(0);
    this.upgraded = false;
    this.closing = false;
    this.fragments = [];
    this.fragmentOpcode = 0;
    this.handshakeMs = 0;
  }

  connect(timeoutMs = 5000) {
    return new Promise((resolve, reject) => {
      const key = crypto.randomBytes(16).toString("base64");
      let done = false;
      const fail = (err) => {
        if (done) return;
        done = true;
        this.destroy();
        reject(err);
      };
      const t0 = Date.now();
      this.socket = net.connect({ host: this.host, port: this.port }, () => {
        const req =
          `GET ${this.path} HTTP/1.1\r\n` +
          `Host: ${this.host}:${this.port}\r\n` +
          "Upgrade: websocket\r\n" +
          "Connection: Upgrade\r\n" +
          `Sec-WebSocket-Key: ${key}\r\n` +
          "Sec-WebSocket-Version: 13\r\n\r\n";
        this.socket.write(req);
      });
      this.socket.setTimeout(timeoutMs, () => fail(new Error("WS handshake timeout")));
      this.socket.on("error", (e) => fail(e));
      const onSocketData = (chunk) => {
        if (!this.upgraded) {
          this.buf = Buffer.concat([this.buf, chunk]);
          const end = this.buf.indexOf("\r\n\r\n");
          if (end < 0) {
            if (this.buf.length > 65536) fail(new Error("WS handshake too large"));
            return;
          }
          const head = this.buf.subarray(0, end).toString("latin1");
          this.buf = this.buf.subarray(end + 4);
          const lines = head.split("\r\n");
          if (!/^HTTP\/1\.1 101/.test(lines[0])) {
            fail(new Error(`WS handshake rejected: ${lines[0]}`));
            return;
          }
          const headers = new Map();
          for (const line of lines.slice(1)) {
            const i = line.indexOf(":");
            if (i > 0) headers.set(line.slice(0, i).trim().toLowerCase(), line.slice(i + 1).trim());
          }
          if (headers.get("sec-websocket-accept") !== wsAcceptKey(key)) {
            fail(new Error("WS handshake: bad Sec-WebSocket-Accept"));
            return;
          }
          this.upgraded = true;
          this.handshakeMs = Date.now() - t0;
          this.socket.setTimeout(0);
          this.socket.on("close", () => this.finishClose());
          done = true;
          resolve();
          if (this.buf.length) this.onData(Buffer.alloc(0));
        } else {
          this.onData(chunk);
        }
      };
      this.socket.on("data", onSocketData);
      this.socket.on("close", () => {
        if (!done) fail(new Error("WS closed before 101"));
      });
    });
  }

  onData(chunk) {
    if (chunk.length) this.buf = Buffer.concat([this.buf, chunk]);
    while (true) {
      const b = this.buf;
      if (b.length < 2) return;
      const fin = (b[0] & 0x80) !== 0;
      const opcode = b[0] & 0x0f;
      const masked = (b[1] & 0x80) !== 0;
      let len = b[1] & 0x7f;
      let off = 2;
      if (len === 126) {
        if (b.length < 4) return;
        len = b.readUInt16BE(2);
        off = 4;
      } else if (len === 127) {
        if (b.length < 10) return;
        len = Number(b.readBigUInt64BE(2));
        off = 10;
      }
      if (len > (32 << 20)) {
        this.destroy();
        return;
      }
      const maskLen = masked ? 4 : 0;
      if (b.length < off + maskLen + len) return;
      let payload = Buffer.from(b.subarray(off + maskLen, off + maskLen + len));
      if (masked) {
        const key = b.subarray(off, off + 4);
        for (let i = 0; i < payload.length; ++i) payload[i] ^= key[i & 3];
      }
      this.buf = b.subarray(off + maskLen + len);

      if (opcode === 0x9) {
        this.writeFrame(0xa, payload);
        continue;
      }
      if (opcode === 0xa) continue;
      if ((opcode & 0x8) !== 0) {
        if (!fin) { this.destroy(); return; }
        let code = 1005, reason = "";
        if (payload.length >= 2) {
          code = payload.readUInt16BE(0);
          reason = payload.subarray(2).toString("utf8");
        }
        this.closing = true;
        this.finishClose(code, reason);
        return;
      }
      if (opcode !== 0) {
        this.fragmentOpcode = opcode;
        this.fragments = [];
      }
      this.fragments.push(payload);
      if (fin) {
        const full = Buffer.concat(this.fragments);
        const op = this.fragmentOpcode;
        this.fragments = [];
        this.fragmentOpcode = 0;
        if (op === 0x2 || op === 0x1) this.emit("message", full, op);
      }
    }
  }

  writeFrame(opcode, payload = Buffer.alloc(0)) {
    if (!this.socket || this.socket.destroyed || this.closing) return false;
    const mask = crypto.randomBytes(4);
    let header;
    if (payload.length < 126) {
      header = Buffer.allocUnsafe(6);
      header[0] = 0x80 | opcode;
      header[1] = 0x80 | payload.length;
      mask.copy(header, 2);
    } else if (payload.length <= 65535) {
      header = Buffer.allocUnsafe(8);
      header[0] = 0x80 | opcode;
      header[1] = 0x80 | 126;
      header.writeUInt16BE(payload.length, 2);
      mask.copy(header, 4);
    } else {
      header = Buffer.allocUnsafe(14);
      header[0] = 0x80 | opcode;
      header[1] = 0x80 | 127;
      header.writeBigUInt64BE(BigInt(payload.length), 2);
      mask.copy(header, 10);
    }
    const masked = Buffer.allocUnsafe(payload.length);
    for (let i = 0; i < payload.length; ++i) masked[i] = payload[i] ^ mask[i & 3];
    try {
      this.socket.write(Buffer.concat([header, masked]));
      return true;
    } catch {
      return false;
    }
  }

  sendBinary(payload) {
    return this.writeFrame(0x2, Buffer.isBuffer(payload) ? payload : Buffer.from(payload));
  }

  close(code = 1000, reason = "soak-done") {
    if (this.closing) return;
    this.closing = true;
    const body = Buffer.allocUnsafe(2 + Buffer.byteLength(reason));
    body.writeUInt16BE(code, 0);
    body.write(reason, 2, "utf8");
    this.writeFrame(0x8, body);
    if (this.socket && !this.socket.destroyed) this.socket.end();
  }

  destroy() {
    this.closing = true;
    if (this.socket) {
      this.socket.removeAllListeners();
      if (!this.socket.destroyed) this.socket.destroy();
    }
  }

  finishClose(code = 1006, reason = "") {
    if (this.closed) return;
    this.closed = true;
    const unexpected = !this.closing;
    this.closing = true;
    if (this.socket && !this.socket.destroyed) this.socket.destroy();
    this.emit("close", { code, reason, unexpected });
  }
}
