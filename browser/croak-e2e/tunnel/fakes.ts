
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import type { E2ETLSExports } from "../tls.ts";
import {
  WISP_CLOSE, WISP_CONNECT, WISP_CONTINUE, WISP_DATA, WISP_INFO,
  decodeWispClose, decodeWispConnect, decodeWispPacket, encodeWispContinue,
  encodeWispPacket, type WispPacket,
} from "./wisp.ts";

export const te = new TextEncoder();
export const td = new TextDecoder();
export const XOR = 0x5a;
export const SPKI = new Uint8Array([9, 8, 7, 6, 5, 4, 3, 2]);
export const CA_PEM = "-----BEGIN CERTIFICATE-----\nMOCKCA\n-----END CERTIFICATE-----\n";
export const REAL_CA = new Uint8Array(readFileSync(new URL("../../../dist/cacert.bin", import.meta.url)));

export type FakeConn = { host: string; out: Uint8Array[]; input: Uint8Array; stepCount: number; serverHelloSeen: boolean; error: string };
export type FakeTLS = {
  exports: E2ETLSExports; conns: FakeConn[]; ca: Uint8Array | null;
  verifyMode: number | null; freeCtx: number; freeConn: number;
};

export function xorBytes(data: Uint8Array): Uint8Array {
  const out = new Uint8Array(data.byteLength);
  for (let i = 0; i < data.byteLength; i++) out[i] = data[i] ^ XOR;
  return out;
}

export function tlsRecord(type: number, payload: Uint8Array): Uint8Array {
  const out = new Uint8Array(5 + payload.byteLength);
  out[0] = type; out[1] = 0x03; out[2] = 0x03;
  new DataView(out.buffer).setUint16(3, payload.byteLength, false);
  out.set(payload, 5);
  return out;
}

export function tlsRecords(stream: Uint8Array): { type: number; body: Uint8Array; next: Uint8Array }[] {
  const out: { type: number; body: Uint8Array; next: Uint8Array }[] = [];
  let buf: Uint8Array = stream;
  for (;;) {
    if (buf.byteLength < 5) break;
    const len = new DataView(buf.buffer, buf.byteOffset, 5).getUint16(3, false);
    if (buf.byteLength < 5 + len) break;
    out.push({ type: buf[0], body: buf.subarray(5, 5 + len), next: buf.subarray(5 + len) });
    buf = buf.subarray(5 + len);
  }
  return out;
}

export function makeFakeTLS(opts: { failHandshake?: string } = {}): FakeTLS {
  const memory = new WebAssembly.Memory({ initial: 320 });
  const contexts = new Map<number, number>();
  const conns = new Map<number, FakeConn>();
  const fake: FakeTLS = { exports: null as unknown as E2ETLSExports, conns: [], ca: null, verifyMode: null, freeCtx: 0, freeConn: 0 };
  let handle = 1;
  let scratchBump = 12 * 1024 * 1024;
  const put = (ptr: number, data: Uint8Array) => new Uint8Array(memory.buffer, ptr, data.byteLength).set(data);
  const get = (ptr: number, len: number) => new Uint8Array(memory.buffer, ptr, len).slice();
  fake.exports = {
    memory,
    croak_tls_ctx_new: () => { const id = handle++; contexts.set(id, 1); return id; },
    croak_tls_ctx_set_ca: (ctx, ptr, len) => { if (!contexts.has(ctx)) return 0; fake.ca = get(ptr, len); return 1; },
    croak_tls_ctx_set_verify: (ctx, mode) => { if (!contexts.has(ctx)) return 0; fake.verifyMode = mode; return 1; },
    croak_tls_ctx_free: () => { fake.freeCtx++; },
    croak_tls_conn_new: (ctx, hp, hl, ap, al) => {
      if (!contexts.has(ctx)) return 0;
      const id = handle++;
      const c: FakeConn = { host: td.decode(get(hp, hl)), out: [], input: new Uint8Array(0), stepCount: 0, serverHelloSeen: false, error: "" };
      assert.ok(td.decode(get(ap, al)).includes("http/1.1"));
      conns.set(id, c); fake.conns.push(c);
      return id;
    },
    croak_tls_conn_free: () => { fake.freeConn++; },
    croak_tls_conn_in: (conn, ptr, len) => {
      const c = conns.get(conn)!;
      const next = new Uint8Array(c.input.byteLength + len);
      next.set(c.input); next.set(get(ptr, len), c.input.byteLength);
      c.input = next;
      if (tlsRecords(c.input).some((r) => r.type === 0x16)) c.serverHelloSeen = true;
      return 1;
    },
    croak_tls_conn_out: (conn, outPtr, cap) => {
      const chunk = conns.get(conn)!.out.shift();
      if (!chunk) return 0;
      const n = Math.min(cap, chunk.byteLength);
      put(outPtr, chunk.subarray(0, n));
      if (n < chunk.byteLength) conns.get(conn)!.out.unshift(chunk.subarray(n));
      return n;
    },
    croak_tls_conn_step: (conn) => {
      const c = conns.get(conn)!;
      if (opts.failHandshake) { c.error = opts.failHandshake; return -1; }
      if (c.stepCount === 0) { c.stepCount = 1; c.out.push(tlsRecord(0x16, te.encode(`CH:${c.host}`))); return 0; }
      return c.serverHelloSeen ? 1 : 0;
    },
    croak_tls_conn_write: (conn, ptr, len) => {
      conns.get(conn)!.out.push(tlsRecord(0x17, xorBytes(get(ptr, len))));
      return len;
    },
    croak_tls_conn_read: (conn, outPtr, cap) => {
      const c = conns.get(conn)!;
      const records = tlsRecords(c.input);
      if (records.length === 0) return 0;
      const r = records[0];
      c.input = r.next;
      if (r.type === 0x15) return -1;
      if (r.type !== 0x17) return 0;
      const plain = xorBytes(r.body);
      const n = Math.min(cap, plain.byteLength);
      put(outPtr, plain.subarray(0, n));
      if (n < plain.byteLength) {
        const rest = tlsRecord(0x17, xorBytes(plain.subarray(n)));
        const next = new Uint8Array(rest.byteLength + c.input.byteLength);
        next.set(rest); next.set(c.input, rest.byteLength);
        c.input = next;
      }
      return n;
    },
    croak_tls_conn_error: (conn, outPtr, cap) => {
      const msg = te.encode(conns.get(conn)?.error ?? "");
      put(outPtr, msg.subarray(0, cap));
      return Math.min(cap, msg.byteLength);
    },
    croak_scratch_alloc: (n) => { const p = scratchBump; scratchBump += (n + 15) & ~15; return p; },
    croak_scratch_free: () => {},
    croak_tls_conn_peer_spki: (_conn, outPtr, cap) => { put(outPtr, SPKI.subarray(0, cap)); return Math.min(cap, SPKI.byteLength); },
  };
  return fake;
}

export type WispState = {
  urls: string[]; protocols: (string | string[] | undefined)[]; packets: WispPacket[];
  connects: ReturnType<typeof decodeWispConnect>[]; data: Uint8Array[]; closes: number[];
  clientInfo: Uint8Array | null; plaintext: Uint8Array[]; requests: string[];
};
export type WispOptions = {
  window?: number;
  responder?: (req: string, id: number, send: (cipher: Uint8Array) => void, ws: WispWS) => void;
  onData?: (p: WispPacket, ws: WispWS) => void;
  closeOnEnd?: boolean;
};

export class WispWS {
  static OPEN = 1; OPEN = 1; readyState = 0; binaryType = "arraybuffer";
  onopen: (() => void) | null = null; onclose: (() => void) | null = null; onerror: (() => void) | null = null;
  onmessage: ((ev: { data: ArrayBuffer }) => void) | null = null;
  readonly url: string; private readonly state: WispState; private readonly opts: WispOptions;
  private buffers = new Map<number, Uint8Array>(); private handshakes = new Set<number>();

  constructor(url: string, protocols: string | string[] | undefined, state: WispState, opts: WispOptions) {
    this.url = url; this.state = state; this.opts = opts;
    state.urls.push(url); state.protocols.push(protocols);
    queueMicrotask(() => {
      this.readyState = 1;
      this.onopen?.();
      this.deliver(WISP_INFO, 0, new Uint8Array([2, 0]));
    });
  }

  send(data: ArrayBuffer | Uint8Array): void {
    const p = decodeWispPacket(new Uint8Array(data as ArrayBuffer));
    this.state.packets.push(p);
    if (p.streamId === 0) {
      if (p.type === WISP_INFO) {
        this.state.clientInfo = p.payload;
        this.deliver(WISP_CONTINUE, 0, encodeWispContinue(this.opts.window ?? 4));
      }
      return;
    }
    if (p.type === WISP_CONNECT) {
      this.state.connects.push(decodeWispConnect(p.payload));
      this.deliver(WISP_CONTINUE, p.streamId, encodeWispContinue(this.opts.window ?? 4));
      return;
    }
    if (p.type === WISP_CLOSE) { this.state.closes.push(decodeWispClose(p.payload)); return; }
    if (p.type !== WISP_DATA) return;
    this.state.data.push(p.payload);
    this.opts.onData?.(p, this);
    const prev = this.buffers.get(p.streamId) ?? new Uint8Array(0);
    const next = new Uint8Array(prev.byteLength + p.payload.byteLength);
    next.set(prev); next.set(p.payload, prev.byteLength);
    let rest = next;
    for (;;) {
      const records = tlsRecords(rest);
      if (records.length === 0) break;
      const r = records[0]; rest = r.next;
      if (r.type === 0x16 && !this.handshakes.has(p.streamId)) {
        this.handshakes.add(p.streamId);
        this.sendCipher(p.streamId, tlsRecord(0x16, te.encode("SH")));
      } else if (r.type === 0x17) {
        const bytes = xorBytes(r.body); const plaintext = td.decode(bytes);
        this.state.plaintext.push(bytes); this.state.requests.push(plaintext);
        const send = (cipher: Uint8Array) => this.sendCipher(p.streamId, cipher);
        if (this.opts.responder) this.opts.responder(plaintext, p.streamId, send, this);
        else send(tlsRecord(0x17, xorBytes(te.encode("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))));
        if (this.opts.closeOnEnd !== false) this.deliver(WISP_CLOSE, p.streamId, new Uint8Array([0x02]));
      }
    }
    this.buffers.set(p.streamId, rest);
  }

  sendCipher(id: number, cipher: Uint8Array): void {
    for (let off = 0; off < cipher.byteLength; off += 16384) {
      this.deliver(WISP_DATA, id, cipher.subarray(off, off + 16384));
    }
  }

  deliver(type: number, streamId: number, payload: Uint8Array = new Uint8Array(0)): void {
    this.onmessage?.({ data: encodeWispPacket(type, streamId, payload).buffer });
  }

  close(): void { this.readyState = 3; this.onclose?.(); }
}

export function makeWisp(opts: WispOptions = {}): { WS: typeof WebSocket; state: WispState } {
  const state: WispState = {
    urls: [], protocols: [], packets: [], connects: [], data: [], closes: [],
    clientInfo: null, plaintext: [], requests: [],
  };
  return { WS: class extends WispWS {
    constructor(url: string, protocols?: string | string[]) { super(url, protocols, state, opts); }
  } as unknown as typeof WebSocket, state };
}

export async function readAll(body: ReadableStream<Uint8Array>): Promise<Uint8Array> {
  const reader = body.getReader(); const parts: Uint8Array[] = []; let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    parts.push(value); total += value.byteLength;
  }
  const out = new Uint8Array(total); let off = 0;
  for (const p of parts) { out.set(p, off); off += p.byteLength; }
  return out;
}

export async function waitFor(cond: () => boolean, limit = 300): Promise<void> {
  for (let i = 0; i < limit && !cond(); i++) await new Promise((r) => setImmediate(r));
  assert.ok(cond(), "condition not met before timeout");
}
