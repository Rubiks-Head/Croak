
import {
  INITIAL_WINDOW,
  MAX_CHUNK,
  Op,
  type Frame,
  type HTTPOpenDesc,
  type ProxyTransport,
  type RawHeaders,
  type TransferrableResponse,
  type WebSocketDataType,
  type WSOpenDesc,
  type WSCloseDesc,
  decodeFrame,
  encodeCredit,
  encodeFrame,
  encodeJSON,
} from "../frame.ts";
import { CroakTransport, formatHeaders, formatRawHeaders, normalizeHeaders } from "../croak-transport.ts";
import { type CroakStats, loadCroakCore } from "./wasm.ts";
import { CroakFullCore, loadCroakFullCore } from "./full-wasm.ts";
import {
  LengthPrefixParser,
  bindResponseBody,
  dispatchQuicFrame,
  encodeVarint,
  qtBase64,
  qtTE,
  sendRequestBody,
  type HTTPStream,
  type QuicStreamHost,
  type Stream,
} from "./quic-streams.ts";

export type CroakQuicRequestTelemetry = {
  method: string;
  url: string;
  h3Frame: Uint8Array;
  qpackBlock: Uint8Array;
  windowVarint: Uint8Array;
  muxId: bigint;

  tlsClientHello: Uint8Array | null;
};

export type CroakQuicTransportOptions = {

  endpoint: string;

  fallbackEndpoint?: string;
  WebTransport?: typeof WebTransport;
  WebSocket?: typeof WebSocket;
  wasmURL?: string;
  wasmBytes?: Uint8Array;

  fallbackWasmBytes?: Uint8Array;
  preferWebSocket?: boolean;

  requireWebTransport?: boolean;

  connectTimeoutMs?: number;

  datagramCredits?: boolean;

  rawHeaders?: boolean;
  onCroakRequest?: (info: CroakQuicRequestTelemetry) => void;
};

type CroakQuicOpenDesc = HTTPOpenDesc & {
  croak: { h3: string; qpack: string; window: string; tls?: string };
};
type Writer = { write: (chunk: Uint8Array) => Promise<void>; close: () => Promise<void> };
const MAX_DATAGRAM = 1200;

export class CroakQuicTransport implements ProxyTransport, QuicStreamHost {
  meta(): Record<string, never> {
    return {};
  }

  ready = false;

  mode: "webtransport" | "websocket" | null = null;
  webTransportObserved = false;
  fallbackReason: string | null = null;
  core: CroakFullCore | null = null;
  wt: WebTransport | null = null;
  fallback: CroakTransport | null = null;

  private readonly WT?: typeof WebTransport;
  private readonly WS: typeof WebSocket;
  private readonly endpoint: string;
  private readonly fallbackEndpoint?: string;
  private readonly wasmURL?: string;
  private readonly wasmBytes?: Uint8Array;
  private readonly fallbackWasmBytes?: Uint8Array;
  private readonly preferWebSocket: boolean;
  private readonly requireWebTransport: boolean;
  private readonly connectTimeoutMs: number;
  private readonly datagramCredits: boolean;
  private readonly rawHeaders: boolean;
  private readonly onCroakRequest?: (info: CroakQuicRequestTelemetry) => void;

  private opening: Promise<void> | null = null;
  private nextID = 1;
  private streams = new Map<number, Stream>();
  private controlWriter: Writer | null = null;
  private datagramWriter: Writer | null = null;
  private extraWriters = new Set<Writer>();
  private writeChain: Promise<void> = Promise.resolve();
  private parser: LengthPrefixParser | null = null;

  constructor(opts: CroakQuicTransportOptions) {
    this.endpoint = opts.endpoint;
    this.fallbackEndpoint = opts.fallbackEndpoint;
    this.WT = opts.WebTransport ?? globalThis.WebTransport;
    this.WS = opts.WebSocket ?? globalThis.WebSocket;
    this.wasmURL = opts.wasmURL;
    this.wasmBytes = opts.wasmBytes;
    this.fallbackWasmBytes = opts.fallbackWasmBytes;
    this.preferWebSocket = opts.preferWebSocket ?? false;
    this.requireWebTransport = opts.requireWebTransport ?? false;
    this.connectTimeoutMs = opts.connectTimeoutMs ?? 5000;
    this.datagramCredits = opts.datagramCredits ?? true;
    this.rawHeaders = opts.rawHeaders ?? true;
    this.onCroakRequest = opts.onCroakRequest;
  }

  get croakStats(): CroakStats | null {
    return this.core?.stats ?? null;
  }

  async init(): Promise<void> {
    if (this.ready && (this.mode === "websocket" || this.wt)) return;
    if (this.opening) return this.opening;
    this.opening = this.openCore().finally(() => { this.opening = null; });
    return this.opening;
  }

  private async openCore(): Promise<void> {
    if (!this.core) this.core = await loadCroakFullCore({ wasmURL: this.wasmURL, wasmBytes: this.wasmBytes });
    if (this.preferWebSocket || !this.WT || !this.endpoint.startsWith("https:")) {
      if (this.requireWebTransport) throw new Error("CroakQuic: WebTransport required but unavailable");
      await this.startFallback("WebTransport unavailable (no constructor / non-HTTPS endpoint / preferWebSocket)");
      return;
    }
    try {
      const wt = new this.WT(this.endpoint);
      void wt.ready.catch(() => {});
      let timer: ReturnType<typeof setTimeout> | undefined;
      await Promise.race([
        wt.ready,
        new Promise<never>((_, reject) => {
          timer = setTimeout(() => reject(new Error("WebTransport.ready timed out")), this.connectTimeoutMs);
        }),
      ]).finally(() => { if (timer) clearTimeout(timer); });
      this.wt = wt;
      this.mode = "webtransport";
      this.webTransportObserved = true;
      this.fallbackReason = null;
      await this.openWebTransportStreams(wt);
      void wt.closed.then(() => this.failAll("CroakQuic: WebTransport session closed")).catch(() => {});
      this.ready = true;
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      try { this.wt?.close({ closeCode: 0, reason: "CroakQuic: init failed" }); } catch {}
      this.wt = null;
      this.closeWriters();
      if (this.requireWebTransport) throw new Error(`CroakQuic: WebTransport required but failed: ${reason}`);
      await this.startFallback(reason);
    }
  }

  private async startFallback(reason: string): Promise<void> {
    if (!this.fallback) {
      const endpoint = this.fallbackEndpoint ??
        this.endpoint.replace(/^https:/, "wss:").replace(/^http:/, "ws:");
      this.fallback = new CroakTransport({
        endpoint,
        WebSocket: this.WS,
        wasmURL: this.wasmURL,
        wasmBytes: this.fallbackWasmBytes,
        rawHeaders: this.rawHeaders,
        onCroakRequest: (info) => this.onCroakRequest?.({ ...info, tlsClientHello: null }),
      });
    }
    await this.fallback.init();
    this.mode = "websocket";
    this.webTransportObserved = false;
    this.fallbackReason = reason;
    this.ready = true;
  }

  private async openWebTransportStreams(wt: WebTransport): Promise<void> {
    this.parser = new LengthPrefixParser((f) => this.handleFrame(f));
    const bidi = await wt.createBidirectionalStream();
    this.controlWriter = bidi.writable.getWriter() as unknown as Writer;
    void this.readStream(bidi.readable);
    if (wt.datagrams) {
      try { this.datagramWriter = wt.datagrams.writable.getWriter() as unknown as Writer; } catch {}
      void this.readDatagrams(wt.datagrams.readable);
    }
    void this.readIncomingBidi(wt.incomingBidirectionalStreams);
  }

  private async readStream(readable: ReadableStream<Uint8Array>): Promise<void> {
    try {
      const reader = readable.getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) this.parser?.push(value);
      }
    } catch (err) {
      this.failAll(err instanceof Error ? err : new Error(String(err)));
    }
  }

  private async readDatagrams(readable: ReadableStream<Uint8Array>): Promise<void> {
    try {
      const reader = readable.getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) this.handleFrame(decodeFrame(value));
      }
    } catch (err) {
      this.failAll(err instanceof Error ? err : new Error(String(err)));
    }
  }

  private async readIncomingBidi(readable: ReadableStream<WebTransportBidirectionalStream>): Promise<void> {
    try {
      const reader = readable.getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          this.extraWriters.add(value.writable.getWriter() as unknown as Writer);
          void this.readStream(value.readable);
        }
      }
    } catch {}
  }

  close(): void {
    this.failAll("CroakQuic: transport closed");
    this.closeWriters();
    const wt = this.wt;
    this.wt = null;
    this.mode = null;
    this.ready = false;
    this.fallback?.close();
    this.fallback = null;
    try { wt?.close({ closeCode: 0, reason: "CroakQuic: closed" }); } catch {}
  }

  private closeWriters(): void {
    for (const w of [this.controlWriter, this.datagramWriter, ...this.extraWriters]) {
      try { void w?.close().catch(() => {}); } catch {}
    }
    this.controlWriter = null;
    this.datagramWriter = null;
    this.extraWriters.clear();
  }

  private failAll(reason: string): void {
    for (const s of this.streams.values()) {
      if (s.kind === "http") s.fail(new Error(reason));
      else { s.onerror(reason); s.onclose(1006, reason); }
    }
    this.streams.clear();
  }

  writeToControl(raw: Uint8Array): void {
    const writer = this.controlWriter;
    if (!writer) throw new Error("CroakQuic: WebTransport control stream is not open");
    const prefix = encodeVarint(raw.byteLength);
    const chunk = new Uint8Array(prefix.byteLength + raw.byteLength);
    chunk.set(prefix);
    chunk.set(raw, prefix.byteLength);
    const next = this.writeChain.catch(() => {}).then(() => writer.write(chunk));
    this.writeChain = next;
    void next.catch((err) => this.failAll(err instanceof Error ? err.message : String(err)));
  }

  sendFrame(op: Op, id: number, payload: Uint8Array = new Uint8Array(0)): void {
    const raw = encodeFrame(op, id, payload);
    if (op === Op.Credit && this.datagramCredits && this.datagramWriter && raw.byteLength <= MAX_DATAGRAM) {
      const writer = this.datagramWriter;
      void writer.write(raw).catch(() => {
        this.datagramWriter = null;
        try { this.writeToControl(raw); } catch {}
      });
      return;
    }
    this.writeToControl(raw);
  }

  finishHTTP(s: HTTPStream): void {
    if (s.done) return;
    s.done = true;
    s.cancelBody?.();
    if (this.core) this.core.closeMuxStream(s.muxId);
  }

  private handleFrame(f: Frame): void {
    const s = this.streams.get(f.id);
    if (!s) return;
    dispatchQuicFrame(this, f, s);
    if (f.op === Op.Abort || f.op === Op.Error || f.op === Op.WSClose) this.streams.delete(f.id);
  }

  async request(
    remote: URL,
    method: string,
    body: BodyInit | null,
    headers: RawHeaders,
    signal: AbortSignal | undefined,
  ): Promise<TransferrableResponse> {
    await this.init();
    if (this.mode === "websocket") {
      return this.fallback!.request(remote, method, body, headers, signal);
    }
    const core = this.core!;
    const id = this.nextID++;
    const encoding = core.encodeH3Request({
      method,
      scheme: remote.protocol.slice(0, -1),
      authority: remote.host,
      path: remote.pathname + remote.search,
    }, INITIAL_WINDOW);
    let clientHello: Uint8Array | null = null;
    try { clientHello = core.tlsClientHello(remote.host, "h3"); } catch {}
    const muxId = core.openMuxStream();
    this.onCroakRequest?.({ method, url: remote.href, ...encoding, muxId, tlsClientHello: clientHello });
    const desc: CroakQuicOpenDesc = {
      method,
      url: remote.href,
      headers: normalizeHeaders(headers),
      croak: {
        h3: qtBase64(encoding.h3Frame),
        qpack: qtBase64(encoding.qpackBlock),
        window: qtBase64(encoding.windowVarint),
        ...(clientHello ? { tls: qtBase64(clientHello) } : {}),
      },
    };

    return await new Promise<TransferrableResponse>((resolve, reject) => {
      let settled = false;
      const s: HTTPStream = {
        kind: "http", id, muxId, creditWaiters: [], cancelBody: null,
        fail: (err: Error) => {
          s.cleanupAbort?.();
          s.aborted = true;
          for (const w of s.creditWaiters.splice(0)) w();
          s.queue.length = 0;
          this.finishHTTP(s);
          if (s.endController) { try { s.endController.error(err); } catch {} }
          if (!settled) { settled = true; reject(err); }
        },
        queue: [], onData: null, onEnd: null, ended: false, aborted: false, done: false,
        head: (d) => {
          s.cleanupAbort?.();
          const stream = bindResponseBody(this, s, id);
          s.onEnd = () => { s.ended = true; };
          if (!settled) {
            settled = true;
            const headers = this.rawHeaders ? formatRawHeaders(d.headers) : formatHeaders(d.headers);
            resolve({ status: d.status, statusText: d.statusText, headers, body: stream });
          }
        },
      };
      this.streams.set(id, s);
      const onAbort = () => {
        try { this.sendFrame(Op.Abort, id); } catch {}
        s.fail(new DOMException("The operation was aborted.", "AbortError"));
        this.streams.delete(id);
      };
      signal?.addEventListener("abort", onAbort, { once: true });
      s.cleanupAbort = () => signal?.removeEventListener("abort", onAbort);

      try {
        this.sendFrame(Op.HTTPOpen, id, encodeJSON(desc));
        this.sendFrame(Op.Credit, id, encodeCredit(INITIAL_WINDOW));
        void sendRequestBody(this, s, id, body).catch((err) => {
          try { this.sendFrame(Op.Abort, id); } catch {}
          s.fail(err instanceof Error ? err : new Error(String(err)));
          signal?.removeEventListener("abort", onAbort);
        });
      } catch (err) {
        signal?.removeEventListener("abort", onAbort);
        s.fail(err instanceof Error ? err : new Error(String(err)));
      }
    });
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
    if (this.mode === "websocket" && this.fallback) {
      return this.fallback.connect(url, protocols, requestHeaders, onopen, onmessage, onclose, onerror);
    }
    const id = this.nextID++;
    const send = (data: WebSocketDataType) => {
      if (typeof data === "string") {
        this.sendFrame(Op.DataText, id, qtTE.encode(data));
        return;
      }
      if (!(data instanceof Uint8Array) && !(data instanceof ArrayBuffer)) {
        throw new TypeError("CroakQuic: unsupported WebSocket send data");
      }
      const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
      for (let off = 0; off < bytes.byteLength; off += MAX_CHUNK) {
        this.sendFrame(Op.Data, id, bytes.subarray(off, off + MAX_CHUNK));
      }
    };
    const close = (code: number, reason: string) => {
      try { this.sendFrame(Op.WSClose, id, encodeJSON({ code, reason } satisfies WSCloseDesc)); } catch {}
      this.streams.delete(id);
    };
    this.streams.set(id, { kind: "ws", id, onopen, onmessage, onclose, onerror });
    this.sendFrame(Op.WSOpen, id, encodeJSON({
      url: url.href,
      protocols,
      headers: normalizeHeaders(requestHeaders),
    } satisfies WSOpenDesc));
    return [send, close];
  }
}

export default CroakQuicTransport;
