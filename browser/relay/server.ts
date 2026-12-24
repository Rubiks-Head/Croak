
import * as http from "node:http";
import { acceptWS, WSConnection, type WSMessage } from "./ws-server.ts";
import { dialUpstreamWS, fetchUpstream } from "./egress.ts";
import {
  type ErrorDesc,
  type HTTPHeadDesc,
  type HTTPOpenDesc,
  INITIAL_WINDOW,
  MAX_CHUNK,
  Op,
  decodeCredit,
  decodeFrame,
  decodeJSON,
  encodeCredit,
  encodeFrame,
  encodeJSON,
  type WSOpenDesc,
  type WSOpenedDesc,
  type WSCloseDesc,
} from "../frame.ts";

const CLOSE_ABNORMAL = 1006;

type RelayStream =
  | {
      kind: "http";
      id: number;
      credits: number;
      creditWaiters: (() => void)[];
      abort: AbortController;
      bodyQueue: Buffer[];
      bodyWaiter: (() => void) | null;
      bodyDone: boolean;
    }
  | {
      kind: "ws";
      id: number;
      upstream: WSConnection | null;
      pending: WSMessage[];
    };

export class CGTServer {
  private readonly httpServer: http.Server;
  private readonly path: string;
  private readonly conns = new Set<WSConnection>();

  constructor(opts: { path?: string } = {}) {
    this.path = opts.path ?? "/gtp";
    this.httpServer = http.createServer((_req, res) => {
      res.writeHead(426, { "content-type": "text/plain" });
      res.end("CGT/1 requires a WebSocket upgrade");
    });
    this.httpServer.on("upgrade", (req, socket, head) => {
      const url = new URL(req.url ?? "/", "http://localhost");
      if (url.pathname !== this.path) {
        socket.end("HTTP/1.1 404 Not Found\r\n\r\n");
        return;
      }
      const streams = new Map<number, RelayStream>();
      let conn: WSConnection | null = null;
      conn = acceptWS(req, socket, (msg) => {
        if (conn) void this.handleFrame(conn, streams, msg);
      }, () => {
        if (conn) this.conns.delete(conn);
        for (const s of streams.values()) {
          if (s.kind === "http") s.abort.abort();
          else s.upstream?.close();
        }
        streams.clear();
      });
      if (conn) this.conns.add(conn);
      if (conn && head.length > 0) {

        socket.emit("data", head);
      }
    });
  }

  private send(conn: WSConnection, op: Op, id: number, payload: Buffer = Buffer.alloc(0)): void {
    conn.writeFrame(0x2, encodeFrame(op, id, new Uint8Array(payload)));
  }

  private fail(conn: WSConnection, id: number, err: unknown): void {
    const e = err instanceof Error ? err : new Error(String(err));
    const desc: ErrorDesc = { name: e.name || "Error", message: e.message };
    this.send(conn, Op.Error, id, Buffer.from(encodeJSON(desc)));
  }

  private grantCredit(s: RelayStream, n: number): void {
    if (s.kind !== "http") return;
    s.credits += n;
    while (s.creditWaiters.length > 0 && s.credits > 0) {
      s.credits--;
      s.creditWaiters.shift()!();
    }
  }

  private async takeCredit(s: RelayStream, aborted: AbortSignal, want: number): Promise<number> {
    if (s.kind !== "http") return 0;
    while (s.credits <= 0 && !aborted.aborted) {
      await new Promise<void>((resolve) => s.creditWaiters.push(resolve));
    }
    if (aborted.aborted) throw new Error("CGT: stream aborted");
    const n = Math.min(s.credits, want);
    s.credits -= n;
    return n;
  }

  private async handleFrame(
    conn: WSConnection,
    streams: Map<number, RelayStream>,
    msg: WSMessage,
  ): Promise<void> {
    let f;
    try {
      f = decodeFrame(new Uint8Array(msg.payload));
    } catch (err) {
      this.fail(conn, 0, err);
      return;
    }
    const s = streams.get(f.id);
    if (!s && f.op !== Op.HTTPOpen && f.op !== Op.WSOpen) return;
    try {
      switch (f.op) {
        case Op.Credit:
          this.grantCredit(s, decodeCredit(new Uint8Array(f.payload)));
          break;
        case Op.HTTPOpen: {
          if (s) break;
          const desc = decodeJSON<HTTPOpenDesc>(new Uint8Array(f.payload));
          await this.openHTTP(conn, streams, f.id, desc);
          break;
        }
        case Op.Data:
        case Op.DataText:
          if (s?.kind === "http") {
            if (s.bodyDone) break;
            s.bodyQueue.push(Buffer.from(f.payload));
            if (s.bodyWaiter) {
              const w = s.bodyWaiter;
              s.bodyWaiter = null;
              w();
            }
          } else if (s?.kind === "ws" && s.upstream) {
            s.upstream.writeFrame(f.op === Op.DataText ? 0x1 : 0x2, Buffer.from(f.payload));
          }
          break;
        case Op.End:
          if (s?.kind === "http") {
            s.bodyDone = true;
            if (s.bodyWaiter) {
              const w = s.bodyWaiter;
              s.bodyWaiter = null;
              w();
            }
          }
          break;
        case Op.WSOpen:
          if (s) break;
          await this.openWS(conn, streams, f.id, decodeJSON<WSOpenDesc>(new Uint8Array(f.payload)));
          break;
        case Op.WSClose:
          if (s?.kind === "ws") {
            const d = decodeJSON<WSCloseDesc>(new Uint8Array(f.payload));
            s.upstream?.close(d.code, d.reason);
            streams.delete(f.id);
          }
          break;
        case Op.Abort:
          if (s?.kind === "http") {
            s.abort.abort();
            s.bodyDone = true;
            if (s.bodyWaiter) {
              const w = s.bodyWaiter;
              s.bodyWaiter = null;
              w();
            }
            streams.delete(f.id);
          } else if (s?.kind === "ws") {
            s.upstream?.close(CLOSE_ABNORMAL, "aborted");
            streams.delete(f.id);
          }
          break;
      }
    } catch (err) {
      this.fail(conn, f.id, err);
      if (s?.kind === "http") s.abort.abort();
      if (s?.kind === "ws") s.upstream?.close(CLOSE_ABNORMAL, "error");
      streams.delete(f.id);
    }
  }

  private async openHTTP(
    conn: WSConnection,
    streams: Map<number, RelayStream>,
    id: number,
    desc: HTTPOpenDesc,
  ): Promise<void> {
    const s: RelayStream = {
      kind: "http",
      id,
      credits: 0,
      creditWaiters: [],
      abort: new AbortController(),
      bodyQueue: [],
      bodyWaiter: null,
      bodyDone: false,
    };
    streams.set(id, s);
    this.send(conn, Op.Credit, id, Buffer.from(encodeCredit(INITIAL_WINDOW)));

    const body = (async function* (stream: Extract<RelayStream, { kind: "http" }>) {
      for (;;) {
        while (stream.bodyQueue.length === 0 && !stream.bodyDone && !stream.abort.signal.aborted) {
          await new Promise<void>((resolve) => {
            stream.bodyWaiter = resolve;
          });
        }
        const chunk = stream.bodyQueue.shift();
        if (chunk) yield chunk;
        else break;
      }
    })(s);

    const res = await fetchUpstream(
      desc.url,
      desc.method.toUpperCase(),
      desc.headers,
      s.bodyQueue.length > 0 || !s.bodyDone ? body : null,
      s.abort.signal,
    );
    if (conn.closed || s.abort.signal.aborted) return;

    const head: HTTPHeadDesc = {
      status: res.status,
      statusText: res.statusText,
      headers: res.headers,
      finalURL: res.finalURL,
      redirected: res.redirected,
    };
    this.send(conn, Op.HTTPHead, id, Buffer.from(encodeJSON(head)));

    try {
      for await (const chunk of res.body) {
        if (conn.closed || s.abort.signal.aborted) break;
        let pending = Buffer.from(chunk);
        while (pending.length > 0) {
          const n = await this.takeCredit(s, s.abort.signal, Math.min(pending.length, MAX_CHUNK));
          if (conn.closed || s.abort.signal.aborted) return;
          this.send(conn, Op.Data, id, pending.subarray(0, n));
          pending = pending.subarray(n);
        }
      }
      if (!conn.closed && !s.abort.signal.aborted) {
        this.send(conn, Op.End, id);
      }
    } catch (err) {
      if (!s.abort.signal.aborted) this.fail(conn, id, err);
    } finally {
      streams.delete(id);
    }
  }

  private async openWS(
    conn: WSConnection,
    streams: Map<number, RelayStream>,
    id: number,
    desc: WSOpenDesc,
  ): Promise<void> {
    const s: RelayStream = { kind: "ws", id, upstream: null, pending: [] };
    streams.set(id, s);
    const url = new URL(desc.url);
    const up = await dialUpstreamWS(
      url,
      desc.protocols,
      desc.headers,
      (msg) => {
        if (!s.upstream) {
          s.pending.push(msg);
          return;
        }
        if (conn.closed) return;
        this.send(conn, msg.opcode === 0x1 ? Op.DataText : Op.Data, id, msg.payload);
      },
      () => {
        streams.delete(id);
        if (!conn.closed) {
          this.send(conn, Op.WSClose, id, Buffer.from(encodeJSON({ code: CLOSE_ABNORMAL, reason: "upstream closed" })));
        }
      },
    );
    s.upstream = up.conn;
    const opened: WSOpenedDesc = { protocol: up.protocol, extensions: up.extensions };
    this.send(conn, Op.WSOpened, id, Buffer.from(encodeJSON(opened)));
    for (const msg of s.pending.splice(0)) {
      this.send(conn, msg.opcode === 0x1 ? Op.DataText : Op.Data, id, msg.payload);
    }
  }

  listen(port = 0, host = "127.0.0.1"): Promise<string> {
    return new Promise((resolve, reject) => {
      this.httpServer.once("error", reject);
      this.httpServer.listen(port, host, () => {
        const addr = this.httpServer.address();
        const p = typeof addr === "object" && addr ? addr.port : port;
        resolve(`ws://${host}:${p}${this.path}`);
      });
    });
  }

  close(): Promise<void> {
    for (const conn of this.conns) conn.close();
    return new Promise((resolve) => this.httpServer.close(() => resolve()));
  }
}
