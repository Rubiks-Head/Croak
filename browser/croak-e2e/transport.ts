
import {
  type ProxyTransport,
  type RawHeaders,
  type TransferrableResponse,
  type WebSocketDataType,
  toBytes,
} from "../frame.ts";
import { loadCroakFullCore } from "../croak/full-wasm.ts";
import {
  HTTPResponseReader,
  fromBase64,
  rawResponseHeaders,
  serializeHTTPRequest,
} from "./http.ts";
import {
  CACERT_SHA256,
  E2ETLSConnection,
  E2ETLSContext,
  TLS_IO_CAP,
  verifyCABundle,
  type E2ETLSExports,
} from "./tls.ts";
import { abortError, type Tunnel } from "./tunnel/common.ts";
import { E2EWSSession } from "./tunnel/ws-session.ts";
import {
  WISP_CONTINUE,
  WISP_INFO,
  WISP_MAJOR,
  WispTunnel,
  decodeWispContinue,
  decodeWispPacket,
  encodeWispInfo,
  encodeWispPacket,
} from "./tunnel/wisp.ts";

export type { E2ETLSExports } from "./tls.ts";

export type CroakOptions = {
  endpoint?: string;
  WebSocket?: typeof WebSocket;
  wasmURL?: string;
  wasmBytes?: Uint8Array;
  caURL?: string;
  caPem?: string | Uint8Array;
  caSHA256?: string | null;
  verify?: boolean;
  pinSPKI?: string | Uint8Array;
  tlsCore?: E2ETLSExports;
};

let embeddedWasmBytes: Uint8Array | null = null;
let embeddedCABytes: Uint8Array | null = null;

type PendingSession = { abort: () => void };

const wsTE = new TextEncoder();
const toSocketBytes = (data: unknown): Uint8Array | null => {
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  if (typeof data === "string") return wsTE.encode(data);
  return null;
};

export class Croak implements ProxyTransport {
  static setEmbeddedAssets(wasmBytes: Uint8Array, caBytes: Uint8Array): void {
    embeddedWasmBytes = wasmBytes.byteLength > 0 ? wasmBytes : null;
    embeddedCABytes = caBytes.byteLength > 0 ? caBytes : null;
  }

  meta(): Record<string, never> { return {}; }

  ready = false;
  core: E2ETLSContext | null = null;
  private socket: WebSocket | null = null;
  private nextID = 1;
  private wispWindow = 0;
  private tunnels = new Map<number, Tunnel>();
  private sessions = new Set<PendingSession>();
  private opening: Promise<void> | null = null;
  private readonly WS: typeof WebSocket;
  private readonly endpoint?: string;
  private readonly wasmURL?: string; private readonly wasmBytes?: Uint8Array;
  private readonly caURL?: string; private readonly caPem?: string | Uint8Array;
  private readonly caSHA256: string | null;
  private readonly verify: boolean; private readonly pinSPKI?: string | Uint8Array;
  private readonly tlsCore?: E2ETLSExports;

  constructor(opts: CroakOptions) {
    this.endpoint = opts.endpoint;
    this.WS = opts.WebSocket ?? globalThis.WebSocket;
    this.wasmURL = opts.wasmURL; this.wasmBytes = opts.wasmBytes;
    this.caURL = opts.caURL; this.caPem = opts.caPem;
    this.caSHA256 = opts.caSHA256 === undefined ? CACERT_SHA256 : opts.caSHA256;
    this.verify = opts.verify ?? true; this.pinSPKI = opts.pinSPKI;
    this.tlsCore = opts.tlsCore;
    if (!this.WS) throw new Error("CroakE2E: no WebSocket implementation available");
  }

  async init(): Promise<void> {
    if (this.ready && this.socket?.readyState === this.WS.OPEN && this.core) return;
    if (this.opening) return this.opening;
    this.opening = (async () => {
      const explicitWasm = this.wasmURL !== undefined || this.wasmBytes !== undefined;
      const exports = this.tlsCore ?? (await loadCroakFullCore(explicitWasm
        ? { wasmURL: this.wasmURL, wasmBytes: this.wasmBytes }
        : { wasmBytes: embeddedWasmBytes ?? undefined },
      )).full as unknown as E2ETLSExports;
      const ca = await this.loadCA();
      if (!this.core) this.core = new E2ETLSContext(exports, ca, this.verify);
      const url = this.wispURL();
      await new Promise<void>((resolve, reject) => {
        const ws = new this.WS(url, "wisp-v2");
        ws.binaryType = "arraybuffer";
        let settled = false;
        let infoReceived = false;
        let infoSent = false;
        let continueReceived = false;
        const rejectHandshake = (msg: string) => {
          if (!settled) { settled = true; reject(new Error(msg)); }
        };
        const settleOpen = () => {
          if (settled) return;
          settled = true;
          this.socket = ws;
          this.ready = true;
          resolve();
        };
        ws.onopen = () => { this.socket = ws; };
        ws.onerror = () => rejectHandshake("CroakE2E: Wisp WebSocket error");
        ws.onclose = () => {
          this.ready = false;
          this.socket = null;
          this.wispWindow = 0;
          rejectHandshake("CroakE2E: Wisp WebSocket closed before open");
          this.failAll("CroakE2E: Wisp WebSocket closed");
        };
        ws.onmessage = (ev) => {
          const bytes = toSocketBytes(ev.data);
          if (!bytes) return;
          let p;
          try { p = decodeWispPacket(bytes); } catch { return; }
          if (p.streamId === 0) {
            if (p.type === WISP_INFO && !infoReceived) {
              if (p.payload[0] !== WISP_MAJOR) {
                rejectHandshake("CroakE2E: unsupported Wisp version");
                return;
              }
              infoReceived = true;
              if (!infoSent) { infoSent = true; this.trySendPacket(WISP_INFO, 0, encodeWispInfo()); }
              if (continueReceived) settleOpen();
            } else if (p.type === WISP_CONTINUE && !continueReceived) {
              this.wispWindow = decodeWispContinue(p.payload);
              continueReceived = true;
              if (infoReceived) settleOpen();
            }
            return;
          }
          const tunnel = this.tunnels.get(p.streamId);
          if (tunnel instanceof WispTunnel) tunnel.onPacket(p);
        };
      });
    })().finally(() => { this.opening = null; });
    return this.opening;
  }

  close(): void {
    this.failAll("CroakE2E: transport closed");
    this.socket?.close();
    this.socket = null;
    this.ready = false;
    this.core?.free();
    this.core = null;
  }

  private async loadCA(): Promise<Uint8Array> {
    let ca: Uint8Array;
    if (this.caPem !== undefined) {
      ca = typeof this.caPem === "string" ? wsTE.encode(this.caPem) : this.caPem;
    } else if (this.caURL !== undefined) {
      const res = await fetch(this.caURL);
      if (!res.ok) throw new Error(`CroakE2E: failed to fetch CA bundle ${this.caURL} (${res.status})`);
      ca = new Uint8Array(await res.arrayBuffer());
    } else if (embeddedCABytes) {
      ca = embeddedCABytes;
    } else {
      const url = "/dist/cacert.bin";
      const res = await fetch(url);
      if (!res.ok) throw new Error(`CroakE2E: failed to fetch CA bundle ${url} (${res.status})`);
      ca = new Uint8Array(await res.arrayBuffer());
    }
    return verifyCABundle(ca, this.caSHA256);
  }

  private wispURL(): string {
    if (this.endpoint) return this.endpoint;
    const loc = globalThis.location;
    if (!loc) throw new Error("CroakE2E: Wisp endpoint is required");
    const scheme = loc.protocol === "https:" ? "wss:" : "ws:";
    return `${scheme}//${loc.host}/wisp/`;
  }

  private failAll(reason: string): void {
    const err = new Error(reason);
    for (const s of this.sessions) s.abort();
    this.sessions.clear();
    for (const t of this.tunnels.values()) t.fail(err);
    this.tunnels.clear();
  }

  sendPacket(type: number, streamId: number, payload?: Uint8Array): void {
    const ws = this.socket;
    if (!ws || ws.readyState !== ws.OPEN) throw new Error("CroakE2E: Wisp WebSocket is not open");
    ws.send(encodeWispPacket(type, streamId, payload));
  }

  trySendPacket(type: number, streamId: number, payload?: Uint8Array): void {
    try { this.sendPacket(type, streamId, payload); } catch {}
  }

  addSession(s: PendingSession): void { this.sessions.add(s); }
  removeSession(s: PendingSession): void { this.sessions.delete(s); }

  openTunnel(host: string, port: number): Tunnel {
    const id = this.nextID++;
    const tunnel = new WispTunnel(this, id);
    tunnel.credits = this.wispWindow;
    this.tunnels.set(id, tunnel);
    tunnel.open({ host, port });
    return tunnel;
  }

  createTLS(host: string): E2ETLSConnection {
    if (!this.core) throw new Error("CroakE2E: transport not initialized");
    return new E2ETLSConnection(this.core, host, "http/1.1");
  }

  async handshake(tunnel: Tunnel, conn: E2ETLSConnection): Promise<void> {
    await tunnel.ready;
    for (;;) {
      const step = conn.step();
      const flush = this.flushTLS(tunnel, conn);
      if (flush) await flush;
      if (step === 1) return;
      if (step < 0) throw new Error(`CroakE2E: TLS handshake failed: ${conn.error() || step}`);
      const chunk = await tunnel.nextCiphertext();
      if (chunk === null) throw new Error("CroakE2E: Wisp stream closed during TLS handshake");
      conn.feed(chunk);
    }
  }

  checkPin(conn: E2ETLSConnection): void {
    if (this.pinSPKI === undefined) return;
    const expected = typeof this.pinSPKI === "string"
      ? (this.pinSPKI.startsWith("0x") ? fromBase64(this.pinSPKI.slice(2)) : fromBase64(this.pinSPKI))
      : this.pinSPKI;
    const actual = conn.peerSPKI();
    if (actual.byteLength !== expected.byteLength) throw new Error("CroakE2E: peer SPKI pin mismatch");
    let diff = 0;
    for (let i = 0; i < actual.byteLength; i++) diff |= actual[i] ^ expected[i];
    if (diff !== 0) throw new Error("CroakE2E: peer SPKI pin mismatch");
  }

  private flushTLS(tunnel: Tunnel, conn: E2ETLSConnection): Promise<void> | null {
    if (!conn.hasOut) return null;
    const buf = tunnel.outBuffer();
    const n = conn.drainTo(buf);
    return n > 0 ? tunnel.sendBuffered(buf, n) : null;
  }

  async writePlaintext(tunnel: Tunnel, conn: E2ETLSConnection, bytes: Uint8Array): Promise<void> {
    for (let off = 0; off < bytes.byteLength; ) {
      const n = conn.write(bytes.subarray(off));
      if (n > 0) {
        off += n;
        const flush = this.flushTLS(tunnel, conn);
        if (flush) await flush;
      } else if (n === 0) {
        const flush = this.flushTLS(tunnel, conn);
        if (flush) await flush;
        const step = conn.step();
        if (step < 0) throw new Error(`CroakE2E: TLS write failed: ${conn.error() || step}`);
      } else throw new Error(`CroakE2E: TLS write failed (${n}): ${conn.error()}`);
    }
    const flush = this.flushTLS(tunnel, conn);
    if (flush) await flush;
  }

  async writeWSMessage(tunnel: Tunnel, conn: E2ETLSConnection, data: Uint8Array, opcode: number): Promise<void> {
    const cap = TLS_IO_CAP - 14;
    const len = data.byteLength;
    let off = 0;
    let first = true;
    for (;;) {
      const n = Math.min(cap, len - off);
      const last = off + n >= len;
      const ret = conn.writeWSFrame(data.subarray(off, off + n), first ? opcode : 0x0, last);
      if (ret <= 0) throw new Error(`CroakE2E: TLS write failed (${ret}): ${conn.error()}`);
      off += n;
      const flush = this.flushTLS(tunnel, conn);
      if (flush) await flush;
      if (last) break;
      first = false;
    }
  }

  async readPlaintext(tunnel: Tunnel, conn: E2ETLSConnection): Promise<Uint8Array | null> {
    for (;;) {
      const flush = this.flushTLS(tunnel, conn);
      if (flush) await flush;
      const r = conn.read();
      if (r.data) return r.data;
      if (r.eof) return null;
      const chunk = await tunnel.nextCiphertext();
      if (chunk === null) return null;
      conn.feed(chunk);
    }
  }

  async request(
    remote: URL,
    method: string,
    body: BodyInit | null,
    headers: RawHeaders,
    signal: AbortSignal | undefined,
  ): Promise<TransferrableResponse> {
    if (signal?.aborted) throw abortError();
    await this.init();
    if (remote.protocol !== "https:") {
      throw new Error("CroakE2E: request() requires https: (all tunnel traffic is TLS ciphertext)");
    }
    const host = remote.hostname.replace(/^\[|\]$/g, "");
    const port = Number(remote.port) || 443;
    const bodyBytes = await toBytes(body);
    if (signal?.aborted) throw abortError();
    const tunnel = this.openTunnel(host, port);
    const conn = this.createTLS(host);
    const session: PendingSession = { abort: () => tunnel.abort() };
    this.addSession(session);
    let controller: ReadableStreamDefaultController<Uint8Array> | null = null;
    const onAbort = () => {
      try { controller?.error(abortError()); } catch {}
      session.abort();
    };
    signal?.addEventListener("abort", onAbort, { once: true });
    const cleanup = () => {
      this.removeSession(session);
      this.tunnels.delete(tunnel.id);
      conn.free();
      signal?.removeEventListener("abort", onAbort);
    };
    try {
      await this.handshake(tunnel, conn);
      this.checkPin(conn);
      const req = serializeHTTPRequest(remote, method, bodyBytes, headers);
      await this.writePlaintext(tunnel, conn, req);
      const reader = new HTTPResponseReader(
        () => this.readPlaintext(tunnel, conn),
        method.toUpperCase() === "HEAD",
      );
      const head = await reader.readHead();
      const stream = new ReadableStream<Uint8Array>({
        start: (c) => { controller = c; },
        pull: async (c) => {
          try {
            const chunk = await reader.readBody();
            if (chunk === null) {
              try { c.close(); } catch {}
              cleanup();
            } else c.enqueue(chunk);
          } catch (err) {
            try { c.error(err); } catch {}
            cleanup();
          }
        },
        cancel: () => { tunnel.abort(); cleanup(); },
      }, { highWaterMark: 1 });
      return {
        status: head.status,
        statusText: head.statusText,
        headers: rawResponseHeaders(head.headers),
        body: stream,
      };
    } catch (err) {
      cleanup();
      if (signal?.aborted) throw abortError();
      throw err;
    }
  }

  connect(
    url: URL,
    protocols: string[],
    requestHeaders: RawHeaders,
    onopen: (protocol: string, extensions: string) => void,
    onmessage: (data: WebSocketDataType) => void,
    onclose: (code: number, reason: string) => void,
    onerror: (error: string) => void,
  ): [(data: WebSocketDataType) => void, (code: number, reason: string) => void] {
    const session = new E2EWSSession(
      this, url, protocols, requestHeaders, onopen, onmessage, onclose, onerror,
    );
    session.start();
    return [(data) => session.send(data), (code, reason) => session.close(code, reason)];
  }
}

export default Croak;
