
import {
  CREDIT_STEP,
  MAX_CHUNK,
  Op,
  type ErrorDesc,
  type Frame,
  type HTTPHeadDesc,
  type WebSocketDataType,
  type WSOpenedDesc,
  type WSCloseDesc,
  decodeCredit,
  decodeFrame,
  decodeJSON,
  encodeCredit,
  toBytes,
} from "../frame.ts";
import type { CroakFullCore } from "./full-wasm.ts";

export const qtTE = new TextEncoder();
export const qtTD = new TextDecoder();
const QT_CLOSE_ABNORMAL = 1006;
const MAX_FRAME = MAX_CHUNK + 4096;

export type HTTPStream = {
  kind: "http";
  id: number;
  muxId: bigint;
  creditWaiters: (() => void)[];
  cancelBody: (() => void) | null;
  fail: (err: Error) => void;
  head?: (desc: HTTPHeadDesc) => void;
  cleanupAbort?: () => void;
  queue: Uint8Array[];
  onData: ((chunk: Uint8Array) => void) | null;
  onEnd: (() => void) | null;
  endController?: ReadableStreamDefaultController<Uint8Array>;
  ended: boolean;
  aborted: boolean;
  done: boolean;
};

export type WSStream = {
  kind: "ws";
  id: number;
  onopen: (protocol: string, extensions: string) => void;
  onmessage: (data: WebSocketDataType) => void;
  onclose: (code: number, reason: string) => void;
  onerror: (error: string) => void;
};

export type Stream = HTTPStream | WSStream;

export type QuicStreamHost = {
  core: CroakFullCore | null;
  sendFrame: (op: Op, id: number, payload?: Uint8Array) => void;
  finishHTTP: (s: HTTPStream) => void;
};

export function qtBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== "undefined") return Buffer.from(bytes).toString("base64");
  let bin = "";
  for (let i = 0; i < bytes.byteLength; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

export function encodeVarint(value: number): Uint8Array {
  const v = BigInt(Math.max(0, Math.floor(value)));
  if (v < 64n) return new Uint8Array([Number(v)]);
  if (v < 16384n) return new Uint8Array([0x40 | Number(v >> 8n), Number(v & 0xffn)]);
  if (v < 1073741824n) {
    return new Uint8Array([
      0x80 | Number(v >> 24n), Number((v >> 16n) & 0xffn),
      Number((v >> 8n) & 0xffn), Number(v & 0xffn),
    ]);
  }
  const out = new Uint8Array(8);
  out[0] = 0xc0;
  for (let i = 1; i < 8; i++) out[i] = Number((v >> BigInt((7 - i) * 8)) & 0xffn);
  return out;
}

export class LengthPrefixParser {
  private pending: Uint8Array[] = [];
  private buffered = 0;

  private readonly onFrame: (f: Frame) => void;

  constructor(onFrame: (f: Frame) => void) {
    this.onFrame = onFrame;
  }

  push(chunk: Uint8Array): void {
    const buf = new Uint8Array(this.buffered + chunk.byteLength);
    let off = 0;
    for (const p of this.pending) { buf.set(p, off); off += p.byteLength; }
    buf.set(chunk, off);
    let pos = 0;
    for (;;) {
      if (pos >= buf.byteLength) break;
      const first = buf[pos];
      const tag = first & 0xc0;
      const prefixLen = tag === 0 ? 1 : tag === 0x40 ? 2 : tag === 0x80 ? 4 : 8;
      if (pos + prefixLen > buf.byteLength) break;
      let len = first & 0x3f;
      for (let i = 1; i < prefixLen; i++) len = len * 256 + buf[pos + i];
      if (len < 5 || len > MAX_FRAME) throw new RangeError(`CroakQuic: invalid frame length ${len}`);
      if (pos + prefixLen + len > buf.byteLength) break;
      this.onFrame(decodeFrame(buf.subarray(pos + prefixLen, pos + prefixLen + len)));
      pos += prefixLen + len;
    }
    this.pending = pos < buf.byteLength ? [buf.slice(pos)] : [];
    this.buffered = buf.byteLength - pos;
  }
}

export function dispatchQuicFrame(host: QuicStreamHost, f: Frame, s: Stream): void {
  switch (f.op) {
    case Op.Credit:
      if (s.kind === "http" && host.core) {
        host.core.grantMuxCredit(s.muxId, decodeCredit(f.payload));
        for (const w of s.creditWaiters.splice(0)) w();
      }
      break;
    case Op.HTTPHead:
      if (s.kind === "http") s.head?.(decodeJSON<HTTPHeadDesc>(f.payload));
      break;
    case Op.WSOpened: {
      if (s.kind !== "ws") break;
      const d = decodeJSON<WSOpenedDesc>(f.payload);
      s.onopen(d.protocol, d.extensions);
      break;
    }
    case Op.Data:
    case Op.DataText: {
      if (s.kind === "http") {
        if (f.op === Op.DataText || s.aborted) break;
        if (s.onData) { const fn = s.onData; s.onData = null; fn(f.payload); }
        else s.queue.push(f.payload);
      } else if (f.op === Op.DataText) {
        s.onmessage(qtTD.decode(f.payload));
      } else s.onmessage(f.payload.slice().buffer);
      break;
    }
    case Op.End:
      if (s.kind === "http") {
        s.ended = true;
        host.finishHTTP(s);
        if (s.onEnd) { const fn = s.onEnd; s.onEnd = null; fn(); }
      }
      break;
    case Op.WSClose:
      if (s.kind === "ws") {
        const d = decodeJSON<WSCloseDesc>(f.payload);
        s.onclose(d.code, d.reason);
      }
      break;
    case Op.Abort:
      if (s.kind === "http") {
        s.aborted = true;
        host.finishHTTP(s);
        s.fail(new Error("CroakQuic: stream aborted by relay"));
      } else {
        s.onerror("CroakQuic: stream aborted by relay");
        s.onclose(QT_CLOSE_ABNORMAL, "aborted");
      }
      break;
    case Op.Error: {
      const d = decodeJSON<ErrorDesc>(f.payload);
      const err = new Error(d.message);
      err.name = d.name || "Error";
      if (s.kind === "http") {
        host.finishHTTP(s);
        s.fail(err);
      } else {
        s.onerror(err.message);
        s.onclose(QT_CLOSE_ABNORMAL, err.message);
      }
      break;
    }
  }
}

async function takeCredit(host: QuicStreamHost, s: HTTPStream, want: number): Promise<number> {
  for (;;) {
    if (s.aborted) throw new Error("CroakQuic: stream aborted");
    const n = host.core!.takeMuxCredit(s.muxId, want);
    if (n > 0) return n;
    await new Promise<void>((resolve) => s.creditWaiters.push(resolve));
  }
}

async function sendChunked(host: QuicStreamHost, s: HTTPStream, id: number, bytes: Uint8Array): Promise<void> {
  for (let off = 0; off < bytes.byteLength;) {
    const n = await takeCredit(host, s, Math.min(MAX_CHUNK, bytes.byteLength - off));
    host.sendFrame(Op.Data, id, bytes.subarray(off, off + n));
    off += n;
  }
}

export async function sendRequestBody(
  host: QuicStreamHost,
  s: HTTPStream,
  id: number,
  body: BodyInit | null,
): Promise<void> {
  if (body != null) {
    if (typeof ReadableStream !== "undefined" && body instanceof ReadableStream) {
      const reader = body.getReader();
      s.cancelBody = () => { void reader.cancel().catch(() => {}); };
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        const chunk = typeof value === "string" ? qtTE.encode(value) : new Uint8Array(value as ArrayBuffer);
        await sendChunked(host, s, id, chunk);
      }
    } else {
      const bytes = await toBytes(body);
      if (bytes !== null) await sendChunked(host, s, id, bytes);
    }
  }
  if (!s.aborted) host.sendFrame(Op.End, id);
}

export function bindResponseBody(host: QuicStreamHost, s: HTTPStream, id: number): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    start: (controller) => { s.endController = controller; },
    pull: () => {
      host.sendFrame(Op.Credit, id, encodeCredit(CREDIT_STEP));
      if (s.queue.length > 0) s.endController!.enqueue(s.queue.shift()!);
      else if (s.ended) {
        try { s.endController!.close(); } catch {}
        host.finishHTTP(s);
      } else s.onData = (chunk) => { s.onData = null; if (!s.aborted) s.endController!.enqueue(chunk); };
    },
    cancel: () => {
      try { host.sendFrame(Op.Abort, id); } catch {}
      host.finishHTTP(s);
    },
  }, { highWaterMark: 1 });
}
