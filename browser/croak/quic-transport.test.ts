import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, it } from "node:test";
import {
  CREDIT_STEP,
  INITIAL_WINDOW,
  MAX_CHUNK,
  Op,
  decodeCredit,
  decodeFrame,
  decodeJSON,
  encodeCredit,
  encodeFrame,
  encodeJSON,
  type Frame,
} from "../frame.ts";
import { CROAK_VERSION } from "./wasm.ts";
import { loadCroakFullCore } from "./full-wasm.ts";
import { LengthPrefixParser, encodeVarint } from "./quic-streams.ts";
import { CroakQuicTransport, type CroakQuicRequestTelemetry } from "./quic-transport.ts";

const root = dirname(fileURLToPath(import.meta.url));
const fullBytes = readFileSync(resolve(root, "../../dist/croak-full.wasm"));
const coreBytes = readFileSync(resolve(root, "../../dist/croak.wasm"));
const te = new TextEncoder();

function parsePrefixFrames(raw: Uint8Array): Frame[] {
  const out: Frame[] = [];
  new LengthPrefixParser((f) => out.push(f)).push(raw);
  return out;
}

class MockWTStream {
  clientFrames: Frame[] = [];
  private ctrl: ReadableStreamDefaultController<Uint8Array>;
  readonly readable: ReadableStream<Uint8Array>;
  readonly writable: WritableStream<Uint8Array>;

  constructor() {
    this.readable = new ReadableStream<Uint8Array>({
      start: (c) => { this.ctrl = c; },
    });
    this.writable = new WritableStream<Uint8Array>({
      write: (chunk) => { this.clientFrames.push(...parsePrefixFrames(chunk)); },
    });
  }

  deliver(op: Op, id: number, payload: Uint8Array = new Uint8Array(0)): void {
    const raw = encodeFrame(op, id, payload);
    const prefix = encodeVarint(raw.byteLength);
    const out = new Uint8Array(prefix.byteLength + raw.byteLength);
    out.set(prefix);
    out.set(raw, prefix.byteLength);
    this.ctrl.enqueue(out);
  }
}

class MockWebTransport {
  static instances: MockWebTransport[] = [];
  ready: Promise<void>;
  closed: Promise<void>;
  datagramFrames: Frame[] = [];
  control: MockWTStream;
  private dgCtrl: ReadableStreamDefaultController<Uint8Array>;
  private closeResolve!: () => void;
  readonly datagrams: { readable: ReadableStream<Uint8Array>; writable: WritableStream<Uint8Array> };
  readonly incomingBidirectionalStreams: ReadableStream<WebTransportBidirectionalStream>;
  readonly url: string;

  constructor(url: string, opts: { failReady?: Error; noDatagrams?: boolean; splitWrites?: boolean } = {}) {
    this.url = url;
    MockWebTransport.instances.push(this);
    this.ready = opts.failReady ? Promise.reject(opts.failReady) : Promise.resolve();
    this.closed = new Promise((r) => { this.closeResolve = r; });
    this.control = new MockWTStream();
    const dgReadable = new ReadableStream<Uint8Array>({ start: (c) => { this.dgCtrl = c; } });
    const dgWritable = new WritableStream<Uint8Array>({
      write: (chunk) => {
        if (opts.splitWrites && chunk.byteLength > 6) {
          const half = Math.floor(chunk.byteLength / 2);
          this.datagramFrames.push(decodeFrame(chunk.slice(0, half)));
          this.datagramFrames.push(decodeFrame(chunk.slice(half)));
        } else this.datagramFrames.push(decodeFrame(chunk));
      },
    });
    this.datagrams = opts.noDatagrams
      ? { readable: dgReadable, writable: new WritableStream<Uint8Array>({ write() { throw new Error("datagrams disabled"); } }) }
      : { readable: dgReadable, writable: dgWritable };
    this.incomingBidirectionalStreams = new ReadableStream<WebTransportBidirectionalStream>({});
  }

  createBidirectionalStream(): Promise<WebTransportBidirectionalStream> {
    return Promise.resolve(this.control as unknown as WebTransportBidirectionalStream);
  }

  deliver(op: Op, id: number, payload?: Uint8Array): void { this.control.deliver(op, id, payload); }
  deliverDatagram(op: Op, id: number, payload?: Uint8Array): void {
    this.dgCtrl.enqueue(encodeFrame(op, id, payload));
  }
  close(): void { this.closeResolve(); }
}

class MockWS {
  static OPEN = 1;
  OPEN = 1;
  readyState = 0;
  onopen: (() => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;
  onmessage: ((ev: { data: ArrayBuffer }) => void) | null = null;
  sent: Uint8Array[] = [];
  url: string;
  constructor(url: string) {
    this.url = url;
    queueMicrotask(() => { this.readyState = 1; this.onopen?.(); });
  }
  send(data: ArrayBuffer | Uint8Array): void { this.sent.push(new Uint8Array(data as ArrayBuffer)); }
  close(): void { this.readyState = 3; this.onclose?.(); }
  deliver(op: Op, id: number, payload = new Uint8Array(0)): void {
    this.onmessage?.({ data: encodeFrame(op, id, payload).buffer });
  }
}

function makeTransport(extra: Partial<ConstructorParameters<typeof CroakQuicTransport>[0]> = {}) {
  MockWebTransport.instances = [];
  return new CroakQuicTransport({
    endpoint: "https://mock:4433/gtp",
    WebTransport: MockWebTransport as unknown as typeof WebTransport,
    WebSocket: MockWS as unknown as typeof WebSocket,
    wasmBytes: fullBytes,
    fallbackWasmBytes: coreBytes,
    ...extra,
  });
}

async function waitFor(cond: () => boolean, limit = 300): Promise<void> {
  for (let i = 0; i < limit && !cond(); i++) await new Promise((r) => setImmediate(r));
  assert.ok(cond(), "condition not met before timeout");
}

function allFrames(wt: MockWebTransport): Frame[] {
  return [...wt.control.clientFrames, ...wt.datagramFrames];
}

describe("croak-full.wasm core", () => {
  it("loads with WASI shims and generates a real BoringSSL TLS 1.3 ClientHello (h3)", async () => {
    const core = await loadCroakFullCore({ wasmBytes: fullBytes });
    assert.equal(core.version, CROAK_VERSION);
    const ch = Buffer.from(core.tlsClientHello("example.com", "h3"));
    assert.ok(ch.byteLength > 50);
    assert.equal(ch[0], 0x16);
    const ascii = ch.toString("latin1");
    assert.ok(ascii.includes("example.com"), "SNI must include authority");
    assert.ok(ascii.includes("\x02h3"), "ALPN must include h3");
    assert.ok(ch.includes(Buffer.from([0x00, 0x2b])), "supported_versions (TLS 1.3)");
    assert.ok(ch.includes(Buffer.from([0x00, 0x33])), "key_share (TLS 1.3)");
    const enc = core.encodeH3Request(
      { method: "GET", scheme: "https", authority: "example.com", path: "/hello" }, INITIAL_WINDOW,
    );
    assert.equal(enc.h3Frame[0], 0x01);
    assert.equal(enc.qpackBlock[0], 0x00);
    assert.deepEqual([...enc.windowVarint], [0x80, 0x04, 0x00, 0x00]);
    assert.equal(core.stats.qpackBlocks, 1);
    assert.equal(core.stats.h3Frames, 1);
    const id = core.openMuxStream();
    assert.equal(core.takeMuxCredit(id, 1000), 1000);
    assert.equal(core.grantMuxCredit(id, 500), true);
    assert.equal(core.takeMuxCredit(id, 1500), 1500);
    assert.equal(core.closeMuxStream(id), true);
  });

  it("parses 1/2/4/8-byte QUIC varint prefixes across split chunks", () => {
    const payload = new Uint8Array(70).fill(0x42);
    const raw = encodeFrame(Op.Data, 7, payload);
    const encoded = encodeVarint(raw.byteLength);
    assert.equal(encoded.byteLength, 2, "75 bytes uses a 2-byte varint");
    const full = new Uint8Array(encoded.byteLength + raw.byteLength);
    full.set(encoded);
    full.set(raw, encoded.byteLength);
    const seen: Frame[] = [];
    const parser = new LengthPrefixParser((f) => seen.push(f));
    parser.push(full.subarray(0, 1));
    assert.equal(seen.length, 0);
    parser.push(full.subarray(1, 6));
    assert.equal(seen.length, 0);
    parser.push(full.subarray(6));
    assert.equal(seen.length, 1);
    assert.equal(seen[0].op, Op.Data);
    assert.equal(seen[0].id, 7);
    assert.equal(seen[0].payload.byteLength, 70);
    assert.equal(encodeVarint(10)[0] & 0xc0, 0x00);
    assert.equal(encodeVarint(100)[0] & 0xc0, 0x40);
    assert.equal(encodeVarint(1 << 25)[0] & 0xc0, 0x80);
    assert.equal(encodeVarint(2 ** 40)[0] & 0xc0, 0xc0);
  });
});

describe("CroakQuicTransport WebTransport path", () => {
  it("opens a WebTransport session and performs HTTP GET with H3/QPACK/TLS telemetry", async () => {
    const telemetry: CroakQuicRequestTelemetry[] = [];
    const t = makeTransport({ onCroakRequest: (info) => telemetry.push(info) });
    assert.deepEqual(t.meta(), {});
    assert.equal(t.ready, false);
    await t.init();
    assert.equal(t.ready, true);
    assert.equal(t.mode, "webtransport");
    assert.equal(t.webTransportObserved, true);
    assert.equal(t.fallbackReason, null);
    const wt = MockWebTransport.instances[0];
    assert.equal(wt.url, "https://mock:4433/gtp");
    assert.equal(wt.control.clientFrames.length, 0);

    const p = t.request(
      new URL("https://example.com/hello?q=1"),
      "GET",
      null,
      { "x-test": "1" } as never,
      undefined,
    );
    await waitFor(() => allFrames(wt).length >= 2);
    const frames = allFrames(wt);
    const open = frames.find((f) => f.op === Op.HTTPOpen)!;
    const credit = frames.find((f) => f.op === Op.Credit)!;
    assert.equal(open.op, Op.HTTPOpen);
    const desc = decodeJSON<{
      method: string; url: string; headers: [string, string][];
      croak: Record<string, string>;
    }>(open.payload);
    assert.equal(desc.method, "GET");
    assert.equal(desc.url, "https://example.com/hello?q=1");
    assert.deepEqual(desc.headers, [["x-test", "1"]]);
    const h3 = Buffer.from(desc.croak.h3, "base64");
    const qpack = Buffer.from(desc.croak.qpack, "base64");
    const ch = Buffer.from(desc.croak.tls ?? "", "base64");
    assert.equal(h3[0], 0x01);
    assert.deepEqual([...h3.slice(2)], [...qpack]);
    assert.equal(ch[0], 0x16);
    assert.ok(ch.toString("latin1").includes("example.com"));
    assert.equal(telemetry.length, 1);
    assert.equal(telemetry[0].muxId, 0n);
    assert.equal(telemetry[0].tlsClientHello?.[0], 0x16);
    assert.equal(credit.op, Op.Credit);
    assert.equal(decodeCredit(credit.payload), INITIAL_WINDOW);
    assert.ok(wt.datagramFrames.length >= 1, "credits should use QUIC datagrams");

    wt.deliver(Op.HTTPHead, 1, encodeJSON({
      status: 200, statusText: "OK", headers: [["content-type", "text/html"], ["set-cookie", "a"], ["set-cookie", "b"]],
      finalURL: "https://example.com/hello?q=1", redirected: false,
    }));
    wt.deliverDatagram(Op.Data, 1, te.encode("hi"));
    wt.deliver(Op.End, 1);
    const res = await p;
    assert.equal(res.status, 200);
    assert.deepEqual([...res.headers as [string, string][]], [
      ["content-type", "text/html"], ["set-cookie", "a"], ["set-cookie", "b"],
    ]);
    const reader = (res.body as ReadableStream<Uint8Array>).getReader();
    assert.equal(new TextDecoder().decode((await reader.read()).value), "hi");
    await reader.read();
    assert.ok(allFrames(wt).some((f) => f.op === Op.Credit && decodeCredit(f.payload) === CREDIT_STEP));
    assert.equal(t.croakStats?.h3Frames, 1);
    assert.equal(t.croakStats?.qpackBlocks, 1);
    assert.equal(t.croakStats?.muxOpened, 1);
    assert.equal(t.croakStats?.muxClosed, 1);
    t.close();
  });

  it("streams a POST body via WASM byte credits and returns 3xx headers verbatim", async () => {
    const t = makeTransport({ datagramCredits: false });
    await t.init();
    const wt = MockWebTransport.instances[0];
    const total = INITIAL_WINDOW + 1000;
    const payload = new Uint8Array(total).fill(0x41);
    let reads = 0;
    const body = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (reads === 0) controller.enqueue(payload.subarray(0, INITIAL_WINDOW));
        else if (reads === 1) controller.enqueue(payload.subarray(INITIAL_WINDOW));
        else controller.close();
        reads++;
      },
    });
    const p = t.request(new URL("https://example.com/upload"), "POST", body, [["x-a", "2"]], undefined);
    await waitFor(() => wt.control.clientFrames.length >= 6, 500);
    const frames = wt.control.clientFrames;
    assert.equal(frames[0].op, Op.HTTPOpen);
    assert.equal(decodeJSON<{ headers: [string, string][] }>(frames[0].payload).headers[0][0], "x-a");
    assert.equal(frames[1].op, Op.Credit);
    for (const f of frames.slice(2, 6)) assert.equal(f.op, Op.Data);
    assert.equal(t.croakStats?.creditsTaken, 4);
    assert.equal(frames.length, 6, "no END before additional credit arrives");

    wt.deliver(Op.Credit, 1, encodeCredit(1000));
    await waitFor(() => wt.control.clientFrames.some((f) => f.op === Op.End), 500);
    assert.equal(t.croakStats?.creditsGranted, 1);
    assert.equal(t.croakStats?.creditsTaken, 5);
    assert.equal(wt.control.clientFrames.filter((f) => f.op === Op.Data)
      .reduce((n, f) => n + f.payload.byteLength, 0), total);

    wt.deliver(Op.HTTPHead, 1, encodeJSON({
      status: 302, statusText: "Found", headers: [["location", "https://example.com/new"]],
      finalURL: "https://example.com/upload", redirected: false,
    }));
    wt.deliver(Op.End, 1);
    assert.equal((await p).status, 302);
    t.close();
  });

  it("aborts with AbortError, sends Op.Abort and closes the WASM mux stream", async () => {
    const t = makeTransport();
    await t.init();
    const wt = MockWebTransport.instances[0];
    const ac = new AbortController();
    const p = t.request(new URL("https://example.com/"), "GET", null, [], ac.signal);
    await waitFor(() => allFrames(wt).length >= 2);
    ac.abort();
    await assert.rejects(p, (err: unknown) => (err as Error).name === "AbortError");
    assert.ok(allFrames(wt).some((f) => f.op === Op.Abort && f.id === 1));
    assert.equal(t.croakStats?.muxOpened, 1);
    assert.equal(t.croakStats?.muxClosed, 1);
    t.close();
  });

  it("supports connect() WebSocket tunnels with normalized headers", async () => {
    const t = makeTransport();
    await t.init();
    const wt = MockWebTransport.instances[0];
    let opened: [string, string] | null = null;
    const messages: string[] = [];
    let closed: [number, string] | null = null;
    const [send, close] = t.connect(
      new URL("wss://example.com/sock"), ["chat"], { "x-ws": "yes" } as never,
      (protocol, extensions) => { opened = [protocol, extensions]; },
      (data) => messages.push(String(data)),
      (code, reason) => { closed = [code, reason]; },
      () => {},
    );
    await waitFor(() => wt.control.clientFrames.length >= 1);
    const open = decodeJSON<{ url: string; protocols: string[]; headers: [string, string][] }>(
      wt.control.clientFrames[0].payload,
    );
    assert.equal(open.url, "wss://example.com/sock");
    assert.deepEqual(open.protocols, ["chat"]);
    assert.deepEqual(open.headers, [["x-ws", "yes"]]);
    wt.deliver(Op.WSOpened, 1, encodeJSON({ protocol: "chat", extensions: "" }));
    await waitFor(() => opened !== null);
    assert.deepEqual(opened, ["chat", ""]);
    wt.deliverDatagram(Op.DataText, 1, te.encode("hello"));
    await waitFor(() => messages.length === 1);
    assert.deepEqual(messages, ["hello"]);
    send("ping");
    await waitFor(() => wt.control.clientFrames.some((f) => f.op === Op.DataText));
    send(new Uint8Array([1, 2, 3]));
    await waitFor(() => wt.control.clientFrames.some((f) => f.op === Op.Data));
    wt.deliver(Op.WSClose, 1, encodeJSON({ code: 1000, reason: "bye" }));
    await waitFor(() => closed !== null);
    assert.deepEqual(closed, [1000, "bye"]);
    close(1001, "local");
    t.close();
  });
});

describe("CroakQuicTransport WebSocket fallback", () => {
  it("falls back honestly when WebTransport.ready rejects", async () => {
    const t = makeTransport({ WebTransport: class {
      ready = Promise.reject(new Error("TLS cert not trusted"));
      closed = new Promise<void>(() => {});
      close() {}
    } as unknown as typeof WebTransport });
    await t.init();
    assert.equal(t.mode, "websocket");
    assert.equal(t.webTransportObserved, false);
    assert.equal(t.fallbackReason, "TLS cert not trusted");
    assert.ok(t.fallback);
    const ws = (t.fallback as unknown as { socket: MockWS }).socket;
    assert.equal(ws.url, "wss://mock:4433/gtp");

    const p = t.request(new URL("https://example.com/"), "GET", null, [["x-a", "1"]], undefined);
    await waitFor(() => ws.sent.length >= 2);
    const open = decodeFrame(ws.sent[0]);
    assert.equal(open.op, Op.HTTPOpen);
    const desc = decodeJSON<{ headers: [string, string][] }>(open.payload);
    assert.deepEqual(desc.headers, [["x-a", "1"]]);
    ws.deliver(Op.HTTPHead, 1, encodeJSON({
      status: 200, statusText: "OK", headers: [["content-type", "text/plain"]],
      finalURL: "https://example.com/", redirected: false,
    }));
    ws.deliver(Op.End, 1);
    assert.equal((await p).status, 200);
    const [, localClose] = t.connect(
      new URL("wss://example.com/s"), [], [], () => {}, () => {}, () => {}, () => {},
    );
    localClose(1000, "bye");
    assert.equal(decodeFrame(ws.sent.at(-1)!).op, Op.WSClose);
    t.close();
  });

  it("does not claim QUIC when requireWebTransport is set and WebTransport is absent", async () => {
    const t = makeTransport({
      WebTransport: undefined,
      requireWebTransport: true,
      wasmBytes: coreBytes,
    });
    await assert.rejects(t.init(), /WebTransport required/);
    assert.equal(t.webTransportObserved, false);
    assert.equal(t.mode, null);
  });
});
