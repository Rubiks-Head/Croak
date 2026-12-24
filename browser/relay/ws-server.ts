
import { createHash, randomBytes } from "node:crypto";
import type { Duplex } from "node:stream";

const GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

export type WSMessage = { opcode: number; payload: Buffer };

export class WSConnection {
  private buf = Buffer.alloc(0);
  private readonly maskOut: boolean;
  private readonly sock: Duplex;
  private readonly onMessage: (msg: WSMessage) => void;
  private readonly onClose: () => void;
  closed = false;

  constructor(
    sock: Duplex,
    maskOut: boolean,
    onMessage: (msg: WSMessage) => void,
    onClose: () => void,
  ) {
    this.sock = sock;
    this.maskOut = maskOut;
    this.onMessage = onMessage;
    this.onClose = onClose;
    sock.on("data", (chunk: Buffer) => {
      this.buf = Buffer.concat([this.buf, chunk]);
      this.drain();
    });
    sock.on("close", () => {
      this.closed = true;
      this.onClose();
    });
    sock.on("error", () => {
      this.closed = true;
      this.onClose();
    });
  }

  private drain(): void {
    for (;;) {
      if (this.buf.length < 2) return;
      const b0 = this.buf[0];
      const b1 = this.buf[1];
      const fin = (b0 & 0x80) !== 0;
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f;
      let off = 2;
      if (len === 126) {
        if (this.buf.length < 4) return;
        len = this.buf.readUInt16BE(2);
        off = 4;
      } else if (len === 127) {
        if (this.buf.length < 10) return;
        const hi = this.buf.readUInt32BE(2);
        const lo = this.buf.readUInt32BE(6);
        len = hi * 0x100000000 + lo;
        off = 10;
      }
      if (len > 32 << 20) {
        this.close();
        return;
      }
      const maskOff = masked ? 4 : 0;
      if (this.buf.length < off + maskOff + len) return;
      let payload = Buffer.from(this.buf.subarray(off + maskOff, off + maskOff + len));
      if (masked) {
        const key = this.buf.subarray(off, off + 4);
        for (let i = 0; i < payload.length; i++) payload[i] ^= key[i & 3];
      }
      this.buf = this.buf.subarray(off + maskOff + len);

      if (opcode === 0x9) {
        this.writeFrame(0xa, payload);
        continue;
      }
      if (opcode === 0xa) continue;
      if (opcode === 0x8) {
        this.close();
        return;
      }
      if (!fin) continue;
      this.onMessage({ opcode, payload });
    }
  }

  writeFrame(opcode: number, payload: Buffer): void {
    if (this.closed || this.sock.destroyed) return;
    const len = payload.length;
    let header: Buffer;
    if (len < 126) {
      header = Buffer.alloc(2);
      header[1] = len;
    } else if (len < 65536) {
      header = Buffer.alloc(4);
      header[1] = 126;
      header.writeUInt16BE(len, 2);
    } else {
      header = Buffer.alloc(10);
      header[1] = 127;
      header.writeUInt32BE(Math.floor(len / 0x100000000), 2);
      header.writeUInt32BE(len >>> 0, 6);
    }
    header[0] = 0x80 | (opcode & 0x0f);
    if (this.maskOut) {
      header[1] |= 0x80;
      const key = randomBytes(4);
      const masked = Buffer.allocUnsafe(len);
      for (let i = 0; i < len; i++) masked[i] = payload[i] ^ key[i & 3];
      this.sock.write(Buffer.concat([header, key, masked]));
    } else {
      this.sock.write(Buffer.concat([header, payload]));
    }
  }

  close(code = 1000, reason = ""): void {
    if (this.closed) return;
    const body = Buffer.alloc(2 + Buffer.byteLength(reason));
    body.writeUInt16BE(code, 0);
    body.write(reason, 2);
    this.writeFrame(0x8, body);
    this.closed = true;
    this.sock.end();
    this.onClose();
  }
}

export function acceptWS(
  req: { headers: Record<string, string | string[] | undefined> },
  socket: Duplex,
  onMessage: (msg: WSMessage) => void,
  onClose: () => void,
): WSConnection | null {
  const key = req.headers["sec-websocket-key"];
  const upgrade = req.headers["upgrade"];
  if (typeof key !== "string" || !String(upgrade).toLowerCase().includes("websocket")) {
    socket.end("HTTP/1.1 400 Bad Request\r\n\r\n");
    return null;
  }
  const accept = createHash("sha1").update(key + GUID).digest("base64");
  socket.write(
    "HTTP/1.1 101 Switching Protocols\r\n" +
      "Upgrade: websocket\r\n" +
      "Connection: Upgrade\r\n" +
      `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
  );
  return new WSConnection(socket, false, onMessage, onClose);
}
