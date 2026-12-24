
import {
  type ErrorDesc,
  CREDIT_STEP,
  type HTTPHeadDesc,
  type HTTPOpenDesc,
  INITIAL_WINDOW,
  MAX_CHUNK,
  Op,
  type ProxyTransport,
  type RawHeaders,
  type TransferrableResponse,
  type WebSocketDataType,
  type WSOpenDesc,
  type WSOpenedDesc,
  type WSCloseDesc,
  decodeCredit,
  decodeFrame,
  decodeJSON,
  encodeCredit,
  encodeFrame,
  encodeJSON,
  toBytes,
} from "./frame.ts";

export type GlobalTransportOptions = {

  endpoint: string;

  protocols?: string[];

  WebSocket?: typeof WebSocket;
};

type HTTPStream = {
  kind: "http";
  id: number;
  credits: number;
  creditWaiters: (() => void)[];
  fail: (err: Error) => void;
  queue: Uint8Array[];
  onData: ((chunk: Uint8Array) => void) | null;
  onEnd: (() => void) | null;
  endController?: ReadableStreamDefaultController<Uint8Array>;
  ended: boolean;
  aborted: boolean;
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

function formatHeaders(headers: RawHeaders): Record<string, string | string[]> {
  const out: Record<string, string | string[]> = {};
  for (const [k, v] of headers) {
    const existing = out[k];
    if (existing === undefined) out[k] = v;
    else out[k] = Array.isArray(existing) ? [...existing, v] : [existing, v];
  }
  return out;
}

function normalizeHeaders(headers: unknown): RawHeaders {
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

export class GlobalTransport implements ProxyTransport {

  meta(): Record<string, never> {
    return {};
  }

  ready = false;
  private socket: WebSocket | null = null;
  private nextID = 1;
  private streams = new Map<number, Stream>();
  private opening: Promise<void> | null = null;
  private readonly WS: typeof WebSocket;
  private readonly endpoint: string;
  private readonly protocols?: string[];

  constructor(opts: GlobalTransportOptions) {
    this.endpoint = opts.endpoint;
    this.protocols = opts.protocols;
    this.WS = opts.WebSocket ?? globalThis.WebSocket;
    if (!this.WS) throw new Error("CGT: no WebSocket implementation available");
  }

  async init(): Promise<void> {
    if (this.ready && this.socket?.readyState === this.WS.OPEN) return;
    if (this.opening) return this.opening;
    this.opening = new Promise<void>((resolve, reject) => {
      const ws = this.protocols
        ? new this.WS(this.endpoint, this.protocols)
        : new this.WS(this.endpoint);
      ws.binaryType = "arraybuffer";
      let settled = false;
      ws.onopen = () => {
        settled = true;
        this.socket = ws;
        this.ready = true;
        this.opening = null;
        resolve();
      };
      ws.onerror = () => {
        const err = new Error("CGT: control WebSocket error");
        if (!settled) {
          settled = true;
          this.opening = null;
          reject(err);
        }
      };
      ws.onclose = () => {
        this.ready = false;
        this.socket = null;
        this.opening = null;
        if (!settled) {
          settled = true;
          reject(new Error("CGT: control WebSocket closed before open"));
        }
        this.failAll("CGT: control WebSocket closed");
      };
      ws.onmessage = (ev) => this.handleMessage(ev.data);
    });
    return this.opening;
  }

  close(): void {
    this.failAll("CGT: transport closed");
    this.socket?.close();
    this.socket = null;
    this.ready = false;
  }

  private failAll(reason: string): void {
    for (const s of this.streams.values()) {
      if (s.kind === "http") {
        s.fail(new Error(reason));
      } else {
        s.onerror(reason);
        s.onclose(CLOSE_ABNORMAL, reason);
      }
    }
    this.streams.clear();
  }

  private send(op: Op, id: number, payload: Uint8Array = new Uint8Array(0)): void {
    const ws = this.socket;
    if (!ws || ws.readyState !== ws.OPEN) {
      throw new Error("CGT: control WebSocket is not open");
    }
    ws.send(encodeFrame(op, id, payload));
  }

  private trySend(op: Op, id: number, payload?: Uint8Array): void {
    try {
      this.send(op, id, payload);
    } catch {}
  }

  private handleMessage(data: unknown): void {
    let bytes: Uint8Array;
    if (data instanceof ArrayBuffer) bytes = new Uint8Array(data);
    else if (ArrayBuffer.isView(data)) {
      bytes = new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
    } else if (typeof data === "string") {
      bytes = new TextEncoder().encode(data);
    } else return;

    const f = decodeFrame(bytes);
    const s = this.streams.get(f.id);
    if (!s) return;
    this.dispatchFrame(f, s);
  }

  private dispatchFrame(f: { op: Op; id: number; payload: Uint8Array }, s: Stream): void {

    switch (f.op) {
      case Op.Credit:
        if (s.kind === "http") this.grantCredit(s, decodeCredit(f.payload));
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
          s.onmessage(new TextDecoder().decode(f.payload));
        } else {
          s.onmessage(f.payload.buffer.slice(f.payload.byteOffset, f.payload.byteOffset + f.payload.byteLength));
        }
        break;
      }
      case Op.End:
        if (s.kind === "http") {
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
          s.fail(new Error("CGT: stream aborted by relay"));
          this.streams.delete(f.id);
        } else {
          s.onerror("CGT: stream aborted by relay");
          s.onclose(CLOSE_ABNORMAL, "aborted");
          this.streams.delete(f.id);
        }
        break;
      case Op.Error: {
        const d = decodeJSON<ErrorDesc>(f.payload);
        const err = new Error(d.message);
        err.name = d.name || "Error";
        if (s.kind === "http") {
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

  private grantCredit(s: HTTPStream, n: number): void {
    s.credits += n;
    while (s.creditWaiters.length > 0 && s.credits > 0) {
      s.creditWaiters.shift()!();
    }
  }

  private async takeCredit(s: HTTPStream, want: number): Promise<number> {
    if (s.aborted) throw new Error("CGT: stream aborted");
    while (s.credits <= 0) {
      await new Promise<void>((resolve) => s.creditWaiters.push(resolve));
      if (s.aborted) throw new Error("CGT: stream aborted");
    }
    const n = Math.min(s.credits, want);
    s.credits -= n;
    return n;
  }

  private bindBody(s: HTTPStream, id: number): ReadableStream<Uint8Array> {
    return new ReadableStream<Uint8Array>(
      {
        start: (controller) => {
          s.endController = controller;
        },
        pull: () => {
          this.send(Op.Credit, id, encodeCredit(CREDIT_STEP));
          if (s.queue.length > 0) {
            s.endController!.enqueue(s.queue.shift()!);
          } else if (s.ended) {
            try {
              s.endController!.close();
            } catch {}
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
          this.streams.delete(id);
        },
      },
      { highWaterMark: 1 },
    );
  }

  async request(
    remote: URL,
    method: string,
    body: BodyInit | null,
    headers: RawHeaders,
    signal: AbortSignal | undefined,
  ): Promise<TransferrableResponse> {
    await this.init();
    const id = this.nextID++;
    const desc: HTTPOpenDesc = { method, url: remote.href, headers: normalizeHeaders(headers) };

    return await new Promise<TransferrableResponse>((resolve, reject) => {
      let settled = false;
      const s: HTTPStream = {
        kind: "http",
        id,
        credits: 0,
        creditWaiters: [],
        fail: (err: Error) => {
          s.aborted = true;
          for (const w of s.creditWaiters.splice(0)) w();
          s.queue.length = 0;
          if (s.endController) {
            try {
              s.endController.error(err);
            } catch {}
          }
          if (!settled) {
            settled = true;
            reject(err);
          }
        },
        queue: [],
        onData: null,
        onEnd: null,
        ended: false,
        aborted: false,
        head: (d) => {
          const stream = this.bindBody(s, id);
          s.onEnd = () => {
            s.ended = true;
          };
          if (!settled) {
            settled = true;
            resolve({
              status: d.status,
              statusText: d.statusText,
              headers: formatHeaders(d.headers),
              body: stream,
            });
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

      try {
        this.send(Op.HTTPOpen, id, encodeJSON(desc));
        this.send(Op.Credit, id, encodeCredit(INITIAL_WINDOW));
        void (async () => {
          const bytes = await toBytes(body);
          if (bytes !== null) {
            let off = 0;
            while (off < bytes.byteLength) {
              const n = await this.takeCredit(s, MAX_CHUNK);
              this.send(Op.Data, id, bytes.subarray(off, off + n));
              off += n;
            }
          }
          this.send(Op.End, id);
        })().catch((err) => {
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
        this.send(Op.DataText, id, new TextEncoder().encode(data));
        return;
      }
      if (!(data instanceof Uint8Array) && !(data instanceof ArrayBuffer)) {
        throw new TypeError("CGT: unsupported WebSocket send data");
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
    this.streams.set(id, {
      kind: "ws",
      id,
      onopen,
      onmessage,
      onclose,
      onerror,
      send,
      close,
    });

    this.send(Op.WSOpen, id, encodeJSON({
      url: url.href,
      protocols,
      headers: normalizeHeaders(requestHeaders),
    } satisfies WSOpenDesc));
    return [send, close];
  }
}
