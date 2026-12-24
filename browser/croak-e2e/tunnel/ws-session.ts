
import {
  HTTPResponseReader, WSFrameParser, computeWSAccept, serializeHTTPRequest, toBase64,
  type RawHeaders,
  type WebSocketDataType,
} from "../http.ts";
import type { E2ETLSConnection } from "../tls.ts";
import type { Tunnel } from "./common.ts";

const sessionTE = new TextEncoder();
const CLOSE_ABNORMAL = 1006;
const WS_FORBIDDEN_HEADERS = new Set([
  "upgrade", "connection", "keep-alive", "proxy-connection",
  "sec-websocket-key", "sec-websocket-version", "sec-websocket-accept", "host",
]);

export type WSSessionTransport = {
  init(): Promise<void>;
  openTunnel(host: string, port: number): Tunnel;
  createTLS(host: string): E2ETLSConnection;
  addSession(s: { abort: () => void }): void;
  removeSession(s: { abort: () => void }): void;
  handshake(tunnel: Tunnel, conn: E2ETLSConnection): Promise<void>;
  checkPin(conn: E2ETLSConnection): void;
  writePlaintext(tunnel: Tunnel, conn: E2ETLSConnection, bytes: Uint8Array): Promise<void>;
  writeWSMessage(tunnel: Tunnel, conn: E2ETLSConnection, data: Uint8Array, opcode: number): Promise<void>;
  readPlaintext(tunnel: Tunnel, conn: E2ETLSConnection): Promise<Uint8Array | null>;
};

export class E2EWSSession {
  private tunnel: Tunnel | null = null;
  private conn: E2ETLSConnection | null = null;
  private sendChain: Promise<void> = Promise.resolve();
  private pendingFrames: { data: Uint8Array; opcode: number }[] = [];
  private opened = false;
  private closed = false;
  private session: { abort: () => void } | null = null;
  private readonly transport: WSSessionTransport; private readonly url: URL;
  private readonly protocols: string[]; private readonly requestHeaders: RawHeaders;
  private readonly onopen: (protocol: string, extensions: string) => void;
  private readonly onmessage: (data: WebSocketDataType) => void;
  private readonly onclose: (code: number, reason: string) => void;
  private readonly onerror: (error: string) => void;

  constructor(transport: WSSessionTransport, url: URL, protocols: string[], requestHeaders: RawHeaders,
    onopen: (protocol: string, extensions: string) => void, onmessage: (data: WebSocketDataType) => void,
    onclose: (code: number, reason: string) => void, onerror: (error: string) => void) {
    this.transport = transport; this.url = url; this.protocols = protocols; this.requestHeaders = requestHeaders;
    this.onopen = onopen; this.onmessage = onmessage; this.onclose = onclose; this.onerror = onerror;
  }

  start(): void {
    void this.run().catch((err) => {
      const msg = err instanceof Error ? err.message : String(err);
      this.onerror(msg); this.finish(CLOSE_ABNORMAL, msg);
    });
  }

  send(data: WebSocketDataType): void {
    if (this.closed) return;
    let bytes: Uint8Array | null = null;
    let opcode = 0x2;
    if (typeof data === "string") { bytes = sessionTE.encode(data); opcode = 0x1; }
    else if (data instanceof Uint8Array) bytes = data;
    else if (data instanceof ArrayBuffer) bytes = new Uint8Array(data);
    else if (ArrayBuffer.isView(data)) bytes = new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
    else if (typeof Blob !== "undefined" && data instanceof Blob) {
      this.sendChain = this.sendChain.then(async () => {
        if (!this.closed) this.send(new Uint8Array(await data.arrayBuffer()));
      });
      return;
    } else throw new TypeError("CroakE2E: unsupported WebSocket send data");
    const payload = bytes ?? new Uint8Array(0);
    if (!this.opened && !this.closed) { this.pendingFrames.push({ data: payload, opcode }); return; }
    this.enqueue(() => this.flushWS(payload, opcode));
  }

  close(code: number, reason: string): void {
    if (this.closed) return;
    const reasonBytes = sessionTE.encode(reason);
    const payload = new Uint8Array(2 + reasonBytes.byteLength);
    new DataView(payload.buffer).setUint16(0, code, false);
    payload.set(reasonBytes, 2);
    this.enqueue(() => this.flushWS(payload, 0x8));
    this.sendChain.finally(() => this.tunnel?.abort()).catch(() => {});
    this.finish(code, reason);
  }

  private flushWS(data: Uint8Array, opcode: number): Promise<void> {
    if (!this.opened || !this.tunnel || !this.conn) return Promise.resolve();
    return this.transport.writeWSMessage(this.tunnel, this.conn, data, opcode);
  }

  private enqueue(fn: () => Promise<void>): void {
    this.sendChain = this.sendChain.then(fn, fn).catch(() => {});
  }

  private finish(code: number, reason: string): void {
    if (this.closed) return;
    this.closed = true;
    this.opened = false;
    if (this.session) this.transport.removeSession(this.session);
    this.conn?.free();
    this.onclose(code, reason);
  }

  private async run(): Promise<void> {
    if (this.url.protocol !== "wss:") throw new Error("CroakE2E: connect() requires wss: (all traffic is TLS ciphertext)");
    await this.transport.init();
    if (!globalThis.crypto?.getRandomValues || !globalThis.crypto?.subtle) {
      throw new Error("CroakE2E: WebCrypto required for WebSocket handshake");
    }
    const keyBytes = new Uint8Array(16);
    globalThis.crypto.getRandomValues(keyBytes);
    const key = toBase64(keyBytes);
    const headers: RawHeaders = [
      ["Upgrade", "websocket"], ["Connection", "Upgrade"],
      ["Sec-WebSocket-Key", key], ["Sec-WebSocket-Version", "13"],
    ];
    if (this.protocols.length > 0) headers.push(["Sec-WebSocket-Protocol", this.protocols.join(", ")]);
    for (const [k, v] of this.requestHeaders) {
      if (!WS_FORBIDDEN_HEADERS.has(k.toLowerCase())) headers.push([k, v]);
    }
    const host = this.url.hostname.replace(/^\[|\]$/g, "");
    const port = Number(this.url.port) || 443;
    const tunnel = this.transport.openTunnel(host, port);
    const conn = this.transport.createTLS(host);
    this.tunnel = tunnel;
    this.conn = conn;
    this.session = { abort: () => tunnel.abort() };
    this.transport.addSession(this.session);
    try {
      await this.transport.handshake(tunnel, conn);
      this.transport.checkPin(conn);
      await this.transport.writePlaintext(tunnel, conn, serializeHTTPRequest(this.url, "GET", null, headers, "Upgrade"));
      const reader = new HTTPResponseReader(() => this.transport.readPlaintext(tunnel, conn));
      const head = await reader.readHead();
      const get = (name: string) => head.headers.filter(([k]) => k === name).map(([, v]) => v);
      const accept = get("sec-websocket-accept")[0] ?? "";
      if (head.status !== 101 || get("upgrade")[0]?.toLowerCase() !== "websocket" ||
          !get("connection").some((v) => v.toLowerCase().includes("upgrade")) ||
          accept !== await computeWSAccept(key)) {
        throw new Error(`CroakE2E: WebSocket upgrade rejected (${head.status})`);
      }
      this.opened = true;
      for (const { data, opcode } of this.pendingFrames.splice(0)) {
        this.enqueue(() => this.flushWS(data, opcode));
      }
      this.onopen(get("sec-websocket-protocol")[0] ?? "", get("sec-websocket-extensions")[0] ?? "");
      const parser = new WSFrameParser();
      const empty = new Uint8Array(0);
      for (;;) {
        const chunk = await this.transport.readPlaintext(tunnel, conn);
        if (chunk === null) { this.finish(CLOSE_ABNORMAL, "connection closed"); return; }
        for (const msg of parser.feed(chunk)) {
          if (msg.type === "text") this.onmessage(msg.data);
          else if (msg.type === "binary") this.onmessage(msg.data.slice().buffer);
          else if (msg.type === "ping") this.enqueue(() => this.flushWS(empty, 0xa));
          else if (msg.type === "close") {
            this.enqueue(() => this.flushWS(empty, 0x8));
            this.finish(msg.code, msg.reason);
            return;
          }
        }
      }
    } catch (err) {
      if (!this.closed) throw err;
    }
  }
}
