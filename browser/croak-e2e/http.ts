
import type { RawHeaders } from "../frame.ts";

const httpTE = new TextEncoder();
const MAX_HEAD_BYTES = 65536;
const MAX_LINE_BYTES = 8192;
const MAX_WS_MESSAGE = 16 * 1024 * 1024;
const HTTP_TOKEN = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;

export type HTTPResponseHead = {
  status: number;
  statusText: string;
  headers: RawHeaders;
};

export type WSMessage =
  | { type: "text"; data: string }
  | { type: "binary"; data: Uint8Array }
  | { type: "close"; code: number; reason: string }
  | { type: "ping" }
  | { type: "pong" };

const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const SKIP_REQUEST_HEADERS = new Set([
  "host", "connection", "keep-alive", "proxy-connection",
  "transfer-encoding", "content-length", "upgrade",
]);

export function rawResponseHeaders(headers: RawHeaders): RawHeaders & { location?: string } {
  const out: RawHeaders & { location?: string } = [];
  for (const [k, v] of headers) {
    const key = k.toLowerCase();
    out.push([key, v]);
    if (key === "location" && out.location === undefined) out.location = v;
  }
  return out;
}

export function serializeHTTPRequest(
  remote: URL,
  method: string,
  body: Uint8Array | null,
  headers: RawHeaders,
  connection = "close",
): Uint8Array {
  if (!HTTP_TOKEN.test(method)) throw new Error("CroakE2E: invalid HTTP method");
  const target = remote.pathname + remote.search;
  if (/[\x00-\x20\x7f]/.test(target)) throw new Error("CroakE2E: invalid HTTP request target");
  const lines = [`${method.toUpperCase()} ${target} HTTP/1.1`, `Host: ${remote.host}`, `Connection: ${connection}`];
  if (connection === "Upgrade") lines.push("Upgrade: websocket");
  for (const [name, value] of headers) {
    const lower = name.toLowerCase();
    if (SKIP_REQUEST_HEADERS.has(lower)) continue;
    if (!HTTP_TOKEN.test(name) || /[\x00-\x08\x0a-\x1f\x7f]/.test(value)) {
      throw new Error("CroakE2E: invalid HTTP header");
    }
    lines.push(`${name}: ${value}`);
  }
  if (body !== null) lines.push(`Content-Length: ${body.byteLength}`);
  for (const line of lines) {
    if (line.length > MAX_LINE_BYTES) throw new Error("CroakE2E: HTTP header line too large");
  }
  const head = httpTE.encode(lines.join("\r\n") + "\r\n\r\n");
  if (head.byteLength > MAX_HEAD_BYTES) throw new Error("CroakE2E: HTTP header block too large");
  if (body === null || body.byteLength === 0) return head;
  const out = new Uint8Array(head.byteLength + body.byteLength);
  out.set(head);
  out.set(body, head.byteLength);
  return out;
}

function indexOfSeq(data: Uint8Array, seq: number[]): number {
  const n = data.byteLength - seq.length;
  for (let i = 0; i <= n; i++) {
    let ok = true;
    for (let j = 0; j < seq.length; j++) {
      if (data[i + j] !== seq[j]) { ok = false; break; }
    }
    if (ok) return i;
  }
  return -1;
}

const CRLF = [0x0d, 0x0a];
const CRLF2 = [0x0d, 0x0a, 0x0d, 0x0a];

function parseHead(text: string): HTTPResponseHead {
  if (text.length > MAX_HEAD_BYTES) throw new Error("CroakE2E: HTTP header block too large");
  const lines = text.split("\r\n");
  const statusLine = lines.shift() ?? "";
  if (statusLine.length > MAX_LINE_BYTES) throw new Error("CroakE2E: HTTP header line too large");
  const match = /^HTTP\/[0-9.]+[ \t]+(\d{3})(?:[ \t]+(.*))?$/.exec(statusLine.trim());
  if (!match) throw new Error("CroakE2E: malformed HTTP status line");
  const headers: RawHeaders = [];
  for (const line of lines) {
    if (!line) continue;
    if (line.length > MAX_LINE_BYTES) throw new Error("CroakE2E: HTTP header line too large");
    const colon = line.indexOf(":");
    if (colon <= 0) throw new Error("CroakE2E: malformed HTTP header");
    headers.push([line.slice(0, colon).trim().toLowerCase(), line.slice(colon + 1).trim()]);
  }
  return { status: Number(match[1]), statusText: match[2] ?? "", headers };
}

const EMPTY = new Uint8Array(0);

export class HTTPResponseReader {
  private chunks: Uint8Array[] = [];
  private off = 0;
  private headText = "";
  private lineText = "";
  private readonly headTD = new TextDecoder("latin1");
  private readonly lineTD = new TextDecoder("latin1");
  private mode: "head" | "length" | "chunked" | "close" | "done" = "head";
  private chunkState: "size" | "data" | "crlf" | "trailers" = "size";
  private remaining = 0;
  private eof = false;
  private readonly readPlaintext: () => Promise<Uint8Array | null>;
  private readonly noBody: boolean;

  constructor(readPlaintext: () => Promise<Uint8Array | null>, noBody = false) {
    this.readPlaintext = readPlaintext;
    this.noBody = noBody;
  }

  private pending(): Uint8Array {
    return this.chunks.length > 0 ? this.chunks[0].subarray(this.off) : EMPTY;
  }

  private append(chunk: Uint8Array): void {
    if (chunk.byteLength > 0) this.chunks.push(chunk);
  }

  private skip(n: number): void {
    this.off += n;
    while (this.chunks.length > 0 && this.off >= this.chunks[0].byteLength) {
      this.off -= this.chunks[0].byteLength;
      this.chunks.shift();
    }
  }

  private takeLine(): string | null {
    for (;;) {
      const p = this.pending();
      const idx = indexOfSeq(p, CRLF);
      if (idx >= 0) {
        if (this.lineText.length + idx > MAX_LINE_BYTES) throw new Error("CroakE2E: HTTP header line too large");
        const line = this.lineText + this.lineTD.decode(p.subarray(0, idx), { stream: true }) + this.lineTD.decode();
        this.lineText = "";
        this.skip(idx + 2);
        return line;
      }
      const take = Math.max(0, p.byteLength - 1);
      if (take > 0) {
        if (this.lineText.length + take > MAX_LINE_BYTES) throw new Error("CroakE2E: HTTP header line too large");
        this.lineText += this.lineTD.decode(p.subarray(0, take), { stream: true });
        this.skip(take);
      }
      return null;
    }
  }

  private configure(head: HTTPResponseHead): void {
    if (this.noBody || head.status === 204 || head.status === 304 || (head.status >= 100 && head.status < 200)) {
      this.mode = "done";
      return;
    }
    const te = head.headers.filter(([k]) => k === "transfer-encoding").map(([, v]) => v.toLowerCase());
    if (te.length > 0 && te[te.length - 1].split(",").map((s) => s.trim()).includes("chunked")) {
      this.mode = "chunked";
      this.chunkState = "size";
      return;
    }
    const cls = head.headers.filter(([k]) => k === "content-length").map(([, v]) => v.trim());
    if (cls.length > 1) throw new Error("CroakE2E: duplicate Content-Length");
    if (cls.length === 1) {
      if (!/^\d+$/.test(cls[0])) throw new Error("CroakE2E: invalid Content-Length");
      this.remaining = Number(cls[0]);
      if (!Number.isSafeInteger(this.remaining)) throw new Error("CroakE2E: Content-Length too large");
      this.mode = this.remaining === 0 ? "done" : "length";
      return;
    }
    this.mode = "close";
  }

  async readHead(): Promise<HTTPResponseHead> {
    for (;;) {
      const p = this.pending();
      const idx = indexOfSeq(p, CRLF2);
      if (idx >= 0) {
        if (this.headText.length + idx > MAX_HEAD_BYTES) throw new Error("CroakE2E: HTTP header block too large");
        this.headText += this.headTD.decode(p.subarray(0, idx), { stream: true });
        const text = this.headText + this.headTD.decode();
        this.headText = "";
        const head = parseHead(text);
        this.skip(idx + 4);
        if (head.status >= 100 && head.status < 200 && head.status !== 101) continue;
        this.configure(head);
        return head;
      }
      const take = Math.max(0, p.byteLength - 3);
      if (take > 0) {
        if (this.headText.length + take > MAX_HEAD_BYTES) throw new Error("CroakE2E: HTTP header block too large");
        this.headText += this.headTD.decode(p.subarray(0, take), { stream: true });
        this.skip(take);
      }
      if (this.eof) throw new Error("CroakE2E: truncated HTTP response headers");
      const chunk = await this.readPlaintext();
      if (chunk === null) this.eof = true;
      else this.append(chunk);
    }
  }

  private parseChunked(): Uint8Array | null {
    for (;;) {
      const p = this.pending();
      if (this.chunkState === "size") {
        const line = this.takeLine();
        if (line === null) return null;
        const token = line.split(";")[0].trim();
        if (!/^[0-9a-fA-F]+$/.test(token)) throw new Error("CroakE2E: invalid chunk size");
        const size = parseInt(token, 16);
        if (!Number.isSafeInteger(size)) throw new Error("CroakE2E: chunk size too large");
        if (size === 0) { this.chunkState = "trailers"; continue; }
        this.remaining = size;
        this.chunkState = "data";
        continue;
      }
      if (this.chunkState === "data") {
        if (p.byteLength === 0) return null;
        const n = Math.min(p.byteLength, this.remaining);
        const out = p.subarray(0, n);
        this.skip(n);
        this.remaining -= n;
        if (this.remaining === 0) this.chunkState = "crlf";
        return out;
      }
      if (this.chunkState === "crlf") {
        if (p.byteLength < 2) return null;
        if (p[0] !== 0x0d || p[1] !== 0x0a) throw new Error("CroakE2E: malformed chunk terminator");
        this.skip(2);
        this.chunkState = "size";
        continue;
      }
      const line = this.takeLine();
      if (line === null) return null;
      if (line.length === 0) this.mode = "done";
      return null;
    }
  }

  async readBody(): Promise<Uint8Array | null> {
    for (;;) {
      if (this.mode === "done") return null;
      const p = this.pending();
      if (this.mode === "length") {
        if (p.byteLength > 0) {
          const n = Math.min(p.byteLength, this.remaining);
          const out = p.subarray(0, n);
          this.skip(n);
          this.remaining -= n;
          if (this.remaining === 0) this.mode = "done";
          return out;
        }
      } else if (this.mode === "close") {
        if (p.byteLength > 0) {
          const out = p;
          this.skip(p.byteLength);
          return out;
        }
      } else if (this.mode === "chunked") {
        const out = this.parseChunked();
        if (out !== null) return out;
        if (this.mode === "done") return null;
      }
      if (this.eof) {
        if (this.mode === "close") { this.mode = "done"; return null; }
        throw new Error("CroakE2E: truncated HTTP response body");
      }
      const chunk = await this.readPlaintext();
      if (chunk === null) this.eof = true;
      else this.append(chunk);
    }
  }
}

export function toBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.byteLength; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

export function fromBase64(text: string): Uint8Array {
  const bin = atob(text);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function encodeWSFrame(
  data: Uint8Array, opcode: number, masked: boolean, fin = true,
  dest?: Uint8Array, destOff = 0,
): Uint8Array {
  const len = data.byteLength;
  const headerLen = 2 + (len < 126 ? 0 : len < 65536 ? 2 : 8) + (masked ? 4 : 0);
  const out = dest ?? new Uint8Array(headerLen + len);
  out[destOff] = (fin ? 0x80 : 0) | (opcode & 0x0f);
  let off = destOff + 2;
  const dv = new DataView(out.buffer, out.byteOffset);
  if (len < 126) out[destOff + 1] = (masked ? 0x80 : 0) | len;
  else if (len < 65536) {
    out[destOff + 1] = (masked ? 0x80 : 0) | 126;
    dv.setUint16(off, len, false);
    off += 2;
  } else {
    out[destOff + 1] = (masked ? 0x80 : 0) | 127;
    dv.setBigUint64(off, BigInt(len), false);
    off += 8;
  }
  const body = destOff + headerLen;
  if (masked) {
    const key = new Uint8Array(4);
    globalThis.crypto?.getRandomValues(key);
    out.set(key, off);
    const src = new DataView(data.buffer, data.byteOffset, len);
    const word = key[0] | (key[1] << 8) | (key[2] << 16) | (key[3] << 24);
    let i = 0;
    for (; i + 4 <= len; i += 4) dv.setUint32(body + i, (src.getUint32(i, true) ^ word) >>> 0, true);
    for (; i < len; i++) out[body + i] = data[i] ^ key[i & 3];
  } else out.set(data, body);
  return dest ? out.subarray(destOff, body + len) : out;
}

function unmaskWS(payload: Uint8Array, mask: Uint8Array): Uint8Array {
  const len = payload.byteLength;
  const out = new Uint8Array(len);
  const src = new DataView(payload.buffer, payload.byteOffset, len);
  const dst = new DataView(out.buffer);
  const word = mask[0] | (mask[1] << 8) | (mask[2] << 16) | (mask[3] << 24);
  let i = 0;
  for (; i + 4 <= len; i += 4) dst.setUint32(i, (src.getUint32(i, true) ^ word) >>> 0, true);
  for (; i < len; i++) out[i] = payload[i] ^ mask[i & 3];
  return out;
}

export class WSFrameParser {
  private buf: Uint8Array = EMPTY;
  private off = 0;
  private fragments: Uint8Array[] = [];
  private fragmentBytes = 0;
  private fragmentOpcode = 0;

  feed(chunk: Uint8Array): WSMessage[] {
    const messages: WSMessage[] = [];
    const avail = this.buf.byteLength - this.off;
    if (chunk.byteLength > 0) {
      if (avail === 0) {
        this.buf = chunk;
        this.off = 0;
      } else {
        const next = new Uint8Array(avail + chunk.byteLength);
        next.set(this.buf.subarray(this.off));
        next.set(chunk, avail);
        this.buf = next;
        this.off = 0;
      }
    }
    for (;;) {
      const p = this.buf.subarray(this.off);
      if (p.byteLength < 2) break;
      const fin = (p[0] & 0x80) !== 0;
      const opcode = p[0] & 0x0f;
      const masked = (p[1] & 0x80) !== 0;
      if ((p[0] & 0x70) !== 0) throw new Error("CroakE2E: unsupported WebSocket RSV bits");
      let len = p[1] & 0x7f;
      let headerLen = 2;
      if (len === 126) {
        if (p.byteLength < 4) break;
        len = new DataView(p.buffer, p.byteOffset, 4).getUint16(2, false);
        headerLen = 4;
      } else if (len === 127) {
        if (p.byteLength < 10) break;
        const big = new DataView(p.buffer, p.byteOffset, 10).getBigUint64(2, false);
        if (big > BigInt(MAX_WS_MESSAGE)) throw new Error("CroakE2E: WebSocket frame too large");
        len = Number(big);
        headerLen = 10;
      }
      if (opcode >= 0x8 && (!fin || len > 125)) throw new Error("CroakE2E: invalid WebSocket control frame");
      const bodyOff = headerLen + (masked ? 4 : 0);
      const total = bodyOff + len;
      if (p.byteLength < total) break;
      let payload = p.subarray(bodyOff, total);
      if (masked) payload = unmaskWS(payload, p.subarray(headerLen, headerLen + 4));
      this.off += total;
      if (opcode === 0x9) { messages.push({ type: "ping" }); continue; }
      if (opcode === 0xa) { messages.push({ type: "pong" }); continue; }
      if (opcode === 0x8) {
        const code = payload.byteLength >= 2
          ? new DataView(payload.buffer, payload.byteOffset, 2).getUint16(0, false) : 1005;
        messages.push({ type: "close", code, reason: new TextDecoder().decode(payload.subarray(2)) });
        continue;
      }
      if (opcode === 0x1 || opcode === 0x2) {
        this.fragmentOpcode = opcode;
        this.fragments = [];
        this.fragmentBytes = 0;
      } else if (opcode !== 0x0 || this.fragmentOpcode === 0) {
        throw new Error("CroakE2E: unknown WebSocket opcode");
      }
      if (this.fragmentBytes + payload.byteLength > MAX_WS_MESSAGE) {
        throw new Error("CroakE2E: WebSocket message too large");
      }
      if (fin && this.fragments.length === 0) {
        const op = opcode === 0x0 ? this.fragmentOpcode : opcode;
        this.fragmentOpcode = 0;
        messages.push(op === 0x1 ? { type: "text", data: new TextDecoder().decode(payload) }
          : { type: "binary", data: payload });
        continue;
      }
      this.fragments.push(payload);
      this.fragmentBytes += payload.byteLength;
      if (fin) {
        const data = new Uint8Array(this.fragmentBytes);
        let pos = 0;
        for (const part of this.fragments) { data.set(part, pos); pos += part.byteLength; }
        const op = this.fragmentOpcode;
        this.fragments = [];
        this.fragmentBytes = 0;
        this.fragmentOpcode = 0;
        messages.push(op === 0x1 ? { type: "text", data: new TextDecoder().decode(data) } : { type: "binary", data });
      }
    }
    if (this.off >= this.buf.byteLength) { this.buf = EMPTY; this.off = 0; }
    else if (this.off > 65536 && this.off >= this.buf.byteLength - this.off) {
      this.buf = this.buf.slice(this.off);
      this.off = 0;
    }
    return messages;
  }
}

export async function computeWSAccept(key: string): Promise<string> {
  const data = await globalThis.crypto?.subtle?.digest("SHA-1", httpTE.encode(key + WS_GUID));
  if (!data) throw new Error("CroakE2E: WebCrypto SHA-1 unavailable for WebSocket handshake");
  return toBase64(new Uint8Array(data));
}
