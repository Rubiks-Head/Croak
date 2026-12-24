
import {
  CREDIT_STEP, INITIAL_WINDOW, MAX_CHUNK, Op,
  type ErrorDesc, type HTTPHeadDesc, type HTTPOpenDesc, type ProxyTransport, type RawHeaders,
  type TransferrableResponse, type WebSocketDataType, type WSOpenDesc, type WSOpenedDesc, type WSCloseDesc,
  decodeCredit, decodeFrame, decodeJSON, encodeCredit, encodeFrame, encodeJSON, toBytes,
} from "./frame.ts";
import { type CroakStats, loadCroakCore } from "./croak/wasm.ts";

export type CroakTransportOptions = {
  endpoint: string;
  protocols?: string[];
  WebSocket?: typeof WebSocket;
  wasmURL?: string;
  wasmBytes?: Uint8Array;

  rawHeaders?: boolean;
  onCroakRequest?: (info: CroakRequestTelemetry) => void;
};

export type CroakRequestTelemetry = {
  method: string;
  url: string;
  h3Frame: Uint8Array;
  qpackBlock: Uint8Array;
  windowVarint: Uint8Array;
  muxId: bigint;
};

type CroakOpenDesc = HTTPOpenDesc & { croak?: { h3: string; qpack: string; window: string } };

type HTTPStream = {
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

type WSStream = {
  kind: "ws";
  id: number;
  onopen: (protocol: string, extensions: string) => void;
  onmessage: (data: WebSocketDataType) => void;
  onclose: (code: number, reason: string) => void;
  onerror: (error: string) => void;
  send: (data: WebSocketDataType) => void;
  close: (code: number, reason: string) => void;
};

type Stream = HTTPStream | WSStream;

const CLOSE_ABNORMAL = 1006;
const transportTE = new TextEncoder();
const transportTD = new TextDecoder();

export function formatHeaders(headers: RawHeaders): Record<string, string | string[]> {
  const out: Record<string, string | string[]> = {};
  for (const [k, v] of headers) {
    const existing = out[k];
    if (existing === undefined) out[k] = v;
    else out[k] = Array.isArray(existing) ? [...existing, v] : [existing, v];
  }
  return out;
}

export function formatRawHeaders(headers: RawHeaders): RawHeaders & { location?: string } {
  const out = [] as RawHeaders & { location?: string };
  for (const [k, v] of headers) {
    const key = k.toLowerCase();
    out.push([key, v]);
    if (key === "location" && out.location === undefined) out.location = v;
  }
  return out;
}

export function normalizeHeaders(headers: unknown): RawHeaders {
  const out: RawHeaders = [];
  if (Array.isArray(headers)) {
    for (const item of headers) {
      if (Array.isArray(item) && typeof item[0] === "string") {
        if (Array.isArray(item[1])) {
          for (const v of item[1]) out.push([item[0], String(v)]);
        } else out.push([item[0], String(item[1] ?? "")]);
      }
    }
  } else if (headers && typeof headers === "object") {
    for (const [k, v] of Object.entries(headers as Record<string, unknown>)) {
      if (Array.isArray(v)) for (const item of v) out.push([k, String(item)]);
      else if (v !== undefined && v !== null) out.push([k, String(v)]);
    }
  }
  return out;
}

function toBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== "undefined") return Buffer.from(bytes).toString("base64");
  let bin = "";
  for (let i = 0; i < bytes.byteLength; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

export class CroakTransport implements ProxyTransport {

  meta(): Record<string, never> {
    return {};
  }

  ready = false;
  core: import("./croak/wasm.ts").CroakCore | null = null;
  private socket: WebSocket | null = null;
  private nextID = 1;
  private streams = new Map<number, Stream>();
  private opening: Promise<void> | null = null;
  private readonly WS: typeof WebSocket;
  private readonly endpoint: string;
  private readonly protocols?: string[];
  private readonly wasmURL?: string;
  private readonly wasmBytes?: Uint8Array;
  private readonly rawHeaders: boolean;
  private readonly onCroakRequest?: (info: CroakRequestTelemetry) => void;

  constructor(opts: CroakTransportOptions) {
    this.endpoint = opts.endpoint;
    this.protocols = opts.protocols;
    this.WS = opts.WebSocket ?? globalThis.WebSocket;
    this.wasmURL = opts.wasmURL;
    this.wasmBytes = opts.wasmBytes;
    this.rawHeaders = opts.rawHeaders ?? true;
    this.onCroakRequest = opts.onCroakRequest;
    if (!this.WS) throw new Error("Croak: no WebSocket implementation available");
  }

  get croakStats(): CroakStats | null {
    return this.core?.stats ?? null;
  }

  async init(): Promise<void> {
    if (this.ready && this.socket?.readyState === this.WS.OPEN && this.core) return;
    if (this.opening) return this.opening;
    this.opening = (async () => {
      if (!this.core) {
        this.core = await loadCroakCore({ wasmURL: this.wasmURL, wasmBytes: this.wasmBytes });
      }
      await new Promise<void>((resolve, reject) => {
        const ws = this.protocols ? new this.WS(this.endpoint, this.protocols) : new this.WS(this.endpoint);
        ws.binaryType = "arraybuffer";
        let settled = false;
        ws.onopen = () => { settled = true; this.socket = ws; this.ready = true; resolve(); };
        ws.onerror = () => { if (!settled) { settled = true; reject(new Error("Croak: control WebSocket error")); } };
        ws.onclose = () => {
          this.ready = false;
          this.socket = null;
          if (!settled) { settled = true; reject(new Error("Croak: control WebSocket closed before open")); }
          this.failAll("Croak: control WebSocket closed");
        };
        ws.onmessage = (ev) => this.handleMessage(ev.data);
      });
    })().finally(() => { this.opening = null; });
    return this.opening;
  }

  close(): void {
    this.failAll("Croak: transport closed");
    this.socket?.close();
    this.socket = null;
    this.ready = false;
  }

  private failAll(reason: string): void {
    for (const s of this.streams.values()) {
      if (s.kind === "http") s.fail(new Error(reason));
      else {
        s.onerror(reason);
        s.onclose(CLOSE_ABNORMAL, reason);
      }
    }
    this.streams.clear();
  }

  private send(op: Op, id: number, payload: Uint8Array = new Uint8Array(0)): void {
    const ws = this.socket;
    if (!ws || ws.readyState !== ws.OPEN) throw new Error("Croak: control WebSocket is not open");
    ws.send(encodeFrame(op, id, payload));
  }

  private trySend(op: Op, id: number, payload?: Uint8Array): void {
    try { this.send(op, id, payload); } catch {}
  }

  private finishHTTP(s: HTTPStream): void {
    if (s.done) return;
    s.done = true;
    s.cancelBody?.();
    if (this.core) this.core.closeMuxStream(s.muxId);
  }

  private handleMessage(data: unknown): void {
    let bytes: Uint8Array;
    if (data instanceof ArrayBuffer) bytes = new Uint8Array(data);
    else if (ArrayBuffer.isView(data)) bytes = new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
    else if (typeof data === "string") bytes = transportTE.encode(data);
    else return;
    const f = decodeFrame(bytes);
    const s = this.streams.get(f.id);
    if (s) this.dispatchFrame(f, s);
  }

  private dispatchFrame(f: { op: Op; id: number; payload: Uint8Array }, s: Stream): void {
    switch (f.op) {
      case Op.Credit:
        if (s.kind === "http" && this.core) {
          this.core.grantMuxCredit(s.muxId, decodeCredit(f.payload));
          const waiters = s.creditWaiters.splice(0);
          for (const w of waiters) w();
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
          if (s.onData) {
            const fn = s.onData;
            s.onData = null;
            fn(f.payload);
          } else s.queue.push(f.payload);
        } else if (f.op === Op.DataText) {
          s.onmessage(transportTD.decode(f.payload));
        } else {
          s.onmessage(f.payload.slice().buffer);
        }
        break;
      }
      case Op.End:
        if (s.kind === "http") {
          s.ended = true;
          this.finishHTTP(s);
          if (s.onEnd) {
            const fn = s.onEnd;
            s.onEnd = null;
            fn();
          }
        }
        break;
      case Op.WSClose:
        if (s.kind === "ws") {
          const d = decodeJSON<WSCloseDesc>(f.payload);
          s.onclose(d.code, d.reason);
          this.streams.delete(f.id);
        }
        break;
      case Op.Abort:
        if (s.kind === "http") {
          s.aborted = true;
          this.finishHTTP(s);
          s.fail(new Error("Croak: stream aborted by relay"));
          this.streams.delete(f.id);
        } else {
          s.onerror("Croak: stream aborted by relay");
          s.onclose(CLOSE_ABNORMAL, "aborted");
          this.streams.delete(f.id);
        }
        break;
      case Op.Error: {
        const d = decodeJSON<ErrorDesc>(f.payload);
        const err = new Error(d.message);
        err.name = d.name || "Error";
        if (s.kind === "http") {
          this.finishHTTP(s);
          s.fail(err);
          this.streams.delete(f.id);
        } else {
          s.onerror(err.message);
          s.onclose(CLOSE_ABNORMAL, err.message);
          this.streams.delete(f.id);
        }
        break;
      }
    }
  }

  private async takeCredit(s: HTTPStream, want: number): Promise<number> {
    const core = this.core!;
    for (;;) {
      if (s.aborted) throw new Error("Croak: stream aborted");
      const n = core.takeMuxCredit(s.muxId, want);
      if (n > 0) return n;
      await new Promise<void>((resolve) => s.creditWaiters.push(resolve));
    }
  }

  private async sendChunked(s: HTTPStream, id: number, bytes: Uint8Array): Promise<void> {
    for (let off = 0; off < bytes.byteLength; ) {
      const n = await this.takeCredit(s, Math.min(MAX_CHUNK, bytes.byteLength - off));
      this.send(Op.Data, id, bytes.subarray(off, off + n));
      off += n;
    }
  }

  private async sendBody(s: HTTPStream, id: number, body: BodyInit | null): Promise<void> {
    if (body != null) {
      if (typeof ReadableStream !== "undefined" && body instanceof ReadableStream) {
        const reader = body.getReader();
        s.cancelBody = () => {
          void reader.cancel().catch(() => {});
        };
        for (;;) {
          const { done, value } = await reader.read();
          if (done) break;
          const chunk = typeof value === "string"
            ? transportTE.encode(value)
            : new Uint8Array(value as ArrayBuffer);
          await this.sendChunked(s, id, chunk);
        }
      } else {
        const bytes = await toBytes(body);
        if (bytes !== null) await this.sendChunked(s, id, bytes);
      }
    }
    if (!s.aborted) this.send(Op.End, id);
  }

  private bindBody(s: HTTPStream, id: number): ReadableStream<Uint8Array> {
    return new ReadableStream<Uint8Array>({
      start: (controller) => { s.endController = controller; },
      pull: () => {
        this.send(Op.Credit, id, encodeCredit(CREDIT_STEP));
        if (s.queue.length > 0) s.endController!.enqueue(s.queue.shift()!);
        else if (s.ended) {
          try { s.endController!.close(); } catch {}
          this.finishHTTP(s);
          this.streams.delete(id);
        } else {
          s.onData = (chunk) => {
            s.onData = null;
            if (!s.aborted) s.endController!.enqueue(chunk);
          };
        }
      },
      cancel: () => {
        this.trySend(Op.Abort, id);
        this.finishHTTP(s);
        this.streams.delete(id);
      },
    }, { highWaterMark: 1 });
  }

  async request(
    remote: URL,
    method: string,
    body: BodyInit | null,
    headers: RawHeaders,
    signal: AbortSignal | undefined,
  ): Promise<TransferrableResponse> {
    await this.init();
    const core = this.core!;
    const id = this.nextID++;
    const encoding = core.encodeH3Request({
      method,
      scheme: remote.protocol.slice(0, -1),
      authority: remote.host,
      path: remote.pathname + remote.search,
    }, INITIAL_WINDOW);
    const muxId = core.openMuxStream();
    this.onCroakRequest?.({ method, url: remote.href, ...encoding, muxId });
    const desc: CroakOpenDesc = {
      method,
      url: remote.href,
      headers: normalizeHeaders(headers),
      croak: {
        h3: toBase64(encoding.h3Frame),
        qpack: toBase64(encoding.qpackBlock),
        window: toBase64(encoding.windowVarint),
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
          const stream = this.bindBody(s, id);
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
        this.trySend(Op.Abort, id);
        s.fail(new DOMException("The operation was aborted.", "AbortError"));
        this.streams.delete(id);
      };
      signal?.addEventListener("abort", onAbort, { once: true });
      s.cleanupAbort = () => signal?.removeEventListener("abort", onAbort);

      try {
        this.send(Op.HTTPOpen, id, encodeJSON(desc));

        this.send(Op.Credit, id, encodeCredit(INITIAL_WINDOW));
        void this.sendBody(s, id, body).catch((err) => {
          this.trySend(Op.Abort, id);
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
    const id = this.nextID++;
    const send = (data: WebSocketDataType) => {
      if (typeof data === "string") {
        this.send(Op.DataText, id, transportTE.encode(data));
        return;
      }
      if (!(data instanceof Uint8Array) && !(data instanceof ArrayBuffer)) {
        throw new TypeError("Croak: unsupported WebSocket send data");
      }
      const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
      for (let off = 0; off < bytes.byteLength; off += MAX_CHUNK) {
        this.send(Op.Data, id, bytes.subarray(off, off + MAX_CHUNK));
      }
    };
    const close = (code: number, reason: string) => {
      this.trySend(Op.WSClose, id, encodeJSON({ code, reason } satisfies WSCloseDesc));
      this.streams.delete(id);
    };
    this.streams.set(id, { kind: "ws", id, onopen, onmessage, onclose, onerror, send, close });
    this.send(Op.WSOpen, id, encodeJSON({
      url: url.href,
      protocols,
      headers: normalizeHeaders(requestHeaders),
    } satisfies WSOpenDesc));
    return [send, close];
  }
}

export default CroakTransport;
