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
} from "./frame.ts";
import { CROAK_VERSION, CroakCore, loadCroakCore } from "./croak/wasm.ts";
import { CroakTransport, formatHeaders, formatRawHeaders, normalizeHeaders } from "./croak-transport.ts";

const root = dirname(fileURLToPath(import.meta.url));
const wasmBytes = readFileSync(resolve(root, "../dist/croak.wasm"));

class MockWS {
  static OPEN = 1;
  OPEN = 1;
  readyState = 0;
  binaryType = "arraybuffer";
  onopen: (() => void) | null = null;
  onclose: (() => void) | null = null;
  onerror: (() => void) | null = null;
  onmessage: ((ev: { data: ArrayBuffer }) => void) | null = null;
  sent: Uint8Array[] = [];
  url: string;

  constructor(url: string) {
    this.url = url;
    queueMicrotask(() => {
      this.readyState = 1;
      this.onopen?.();
    });
  }

  send(data: ArrayBuffer | Uint8Array): void {
    this.sent.push(new Uint8Array(data as ArrayBuffer));
  }

  close(): void {
    this.readyState = 3;
    this.onclose?.();
  }

  deliver(op: Op, id: number, payload: Uint8Array = new Uint8Array(0)): void {
    this.onmessage?.({ data: encodeFrame(op, id, payload).buffer });
  }
}

function makeTransport(extra: Partial<ConstructorParameters<typeof CroakTransport>[0]> = {}) {
  return new CroakTransport({
    endpoint: "ws://mock/gtp",
    WebSocket: MockWS as unknown as typeof WebSocket,
    wasmBytes,
    ...extra,
  });
}

async function waitFor(cond: () => boolean, limit = 200): Promise<void> {
  for (let i = 0; i < limit && !cond(); i++) await new Promise((r) => setImmediate(r));
  assert.ok(cond(), "condition not met before timeout");
}

function sentFrames(ws: MockWS) {
  return ws.sent.map((raw) => decodeFrame(raw));
}

describe("Croak WASM core", () => {
  it("instantiates ../dist/croak.wasm by default and checks croak_version()", async () => {
    const core = await loadCroakCore();
    assert.equal(core.version, CROAK_VERSION);
    assert.equal(core.version, 0x00010000);
    const enc = core.encodeH3Request(
      { method: "GET", scheme: "https", authority: "example.com", path: "/hello" },
      INITIAL_WINDOW,
    );
    assert.equal(enc.qpackBlock[0], 0x00);
    assert.equal(enc.h3Frame[0], 0x01);
    assert.equal(enc.h3Frame[1], enc.qpackBlock.byteLength);
    assert.deepEqual([...enc.h3Frame.slice(2)], [...enc.qpackBlock]);
    assert.deepEqual([...enc.windowVarint], [0x80, 0x04, 0x00, 0x00]);
    assert.equal(core.stats.qpackBlocks, 1);
    assert.equal(core.stats.h3Frames, 1);
    assert.equal(core.stats.varints, 1);
  });

  it("rejects an unexpected croak_version()", () => {
    const exports = {
      croak_version: () => 0x00020000,
    } as unknown as ConstructorParameters<typeof CroakCore>[0];
    assert.throws(() => new CroakCore(exports), /unsupported WASM version/);
  });

  it("drives WASM StreamMux credits and stream lifecycle", async () => {
    const core = await loadCroakCore({ wasmBytes });
    const id = core.openMuxStream();
    assert.equal(id, 0n);
    assert.equal(core.takeMuxCredit(id, 1000), 1000);
    assert.equal(core.grantMuxCredit(id, 500), true);
    assert.equal(core.takeMuxCredit(id, 1500), 1500);
    assert.equal(core.takeMuxCredit(id, 260144), 260144);
    assert.equal(core.takeMuxCredit(id, 10), 0);
    assert.equal(core.closeMuxStream(id), true);
    assert.equal(core.closeMuxStream(id), false);
    assert.equal(core.stats.muxOpened, 1);
    assert.equal(core.stats.muxClosed, 1);
    assert.equal(core.stats.creditsTaken, 3);
    assert.equal(core.stats.creditsGranted, 1);
  });
});

describe("header normalization", () => {
  it("normalizes bare-mux objects, raw pairs and array values", () => {
    assert.deepEqual(normalizeHeaders({ "x-test": "1", "x-multi": ["a", "b"] }), [
      ["x-test", "1"],
      ["x-multi", "a"],
      ["x-multi", "b"],
    ]);
    assert.deepEqual(normalizeHeaders([["x-a", "2"], ["x-a", "3"]]), [
      ["x-a", "2"],
      ["x-a", "3"],
    ]);
    assert.deepEqual(normalizeHeaders(undefined), []);
    assert.deepEqual(formatHeaders([["set-cookie", "a"], ["set-cookie", "b"]]), {
      "set-cookie": ["a", "b"],
    });
    const raw = formatRawHeaders([["Location", "/next"], ["set-cookie", "a"], ["set-cookie", "b"]]);
    assert.deepEqual([...raw], [["location", "/next"], ["set-cookie", "a"], ["set-cookie", "b"]]);
    assert.equal(raw.location, "/next");
  });
});

describe("CroakTransport ProxyTransport contract", () => {
  it("exposes meta/ready/init and emits WASM-encoded H3 + QPACK in HTTPOpen", async () => {
    const telemetry: { url: string; muxId: bigint; qpackLen: number; h3Tag: number }[] = [];
    const t = makeTransport({
      onCroakRequest: (info) => telemetry.push({
        url: info.url,
        muxId: info.muxId,
        qpackLen: info.qpackBlock.byteLength,
        h3Tag: info.h3Frame[0],
      }),
    });
    assert.deepEqual(t.meta(), {});
    assert.equal(t.ready, false);
    await t.init();
    assert.equal(t.ready, true);
    const ws = (t as unknown as { socket: MockWS }).socket;
    assert.equal(ws.url, "ws://mock/gtp");

    const p = t.request(
      new URL("https://example.com/hello?q=1"),
      "GET",
      null,
      { "x-test": "1" } as never,
      undefined,
    );
    await waitFor(() => ws.sent.length >= 2);
    const [open, credit] = sentFrames(ws);
    assert.equal(open.op, Op.HTTPOpen);
    assert.equal(credit.op, Op.Credit);
    assert.equal(decodeCredit(credit.payload), INITIAL_WINDOW);
    const desc = decodeJSON<{ method: string; url: string; headers: [string, string][]; croak: Record<string, string> }>(open.payload);
    assert.equal(desc.method, "GET");
    assert.equal(desc.url, "https://example.com/hello?q=1");
    assert.deepEqual(desc.headers, [["x-test", "1"]]);
    assert.ok(desc.croak?.h3 && desc.croak?.qpack && desc.croak?.window);
    const h3 = Buffer.from(desc.croak.h3, "base64");
    const qpack = Buffer.from(desc.croak.qpack, "base64");
    assert.equal(h3[0], 0x01);
    assert.equal(h3[1], qpack.byteLength);
    assert.deepEqual([...h3.slice(2)], [...qpack]);
    assert.equal(telemetry.length, 1);
    assert.equal(telemetry[0].h3Tag, 0x01);
    assert.ok(telemetry[0].qpackLen > 5);
    assert.equal(telemetry[0].muxId, 0n);

    ws.deliver(Op.HTTPHead, 1, encodeJSON({
      status: 200,
      statusText: "OK",
      headers: [["content-type", "text/html"]],
      finalURL: "https://example.com/hello?q=1",
      redirected: false,
    }));
    ws.deliver(Op.Data, 1, new TextEncoder().encode("hi"));
    ws.deliver(Op.End, 1);
    const res = await p;
    assert.equal(res.status, 200);
    assert.deepEqual([...res.headers as [string, string][]], [["content-type", "text/html"]]);
    const reader = (res.body as ReadableStream<Uint8Array>).getReader();
    assert.equal(new TextDecoder().decode((await reader.read()).value), "hi");
    await reader.read();
    assert.ok(sentFrames(ws).some((f) => f.op === Op.Credit && decodeCredit(f.payload) === CREDIT_STEP));
    assert.equal(t.croakStats?.muxOpened, 1);
    assert.equal(t.croakStats?.muxClosed, 1);
    t.close();
  });

  it("returns RawHeaders pairs with location for Scramjet 2.x and passes 3xx verbatim", async () => {
    const t = makeTransport();
    await t.init();
    const ws = (t as unknown as { socket: MockWS }).socket;
    const p = t.request(
      new URL("https://example.com/old"),
      "GET",
      null,
      [["x-a", "2"]],
      undefined,
    );
    await waitFor(() => ws.sent.length >= 2);
    const desc = decodeJSON<{ headers: [string, string][] }>(sentFrames(ws)[0].payload);
    assert.deepEqual(desc.headers, [["x-a", "2"]]);
    ws.deliver(Op.HTTPHead, 1, encodeJSON({
      status: 302,
      statusText: "Found",
      headers: [["location", "https://example.com/new"], ["set-cookie", "a"], ["set-cookie", "b"]],
      finalURL: "https://example.com/old",
      redirected: false,
    }));
    ws.deliver(Op.End, 1);
    const res = await p;
    assert.equal(res.status, 302);
    assert.deepEqual([...res.headers as [string, string][]], [
      ["location", "https://example.com/new"], ["set-cookie", "a"], ["set-cookie", "b"],
    ]);
    assert.equal((res.headers as { location?: string }).location, "https://example.com/new");
    t.close();
  });

  it("returns object response headers in legacy Scramjet 1.x mode", async () => {
    const t = makeTransport({ rawHeaders: false });
    await t.init();
    const ws = (t as unknown as { socket: MockWS }).socket;
    const p = t.request(new URL("https://example.com/old"), "GET", null, [], undefined);
    await waitFor(() => ws.sent.length >= 2);
    ws.deliver(Op.HTTPHead, 1, encodeJSON({
      status: 302, statusText: "Found",
      headers: [["location", "https://example.com/new"], ["set-cookie", "a"], ["set-cookie", "b"]],
      finalURL: "https://example.com/old", redirected: false,
    }));
    ws.deliver(Op.End, 1);
    const res = await p;
    assert.deepEqual(res.headers, { location: "https://example.com/new", "set-cookie": ["a", "b"] });
    t.close();
  });

  it("streams a ReadableStream body using WASM byte-credit accounting", async () => {
    const t = makeTransport();
    await t.init();
    const ws = (t as unknown as { socket: MockWS }).socket;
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

    const p = t.request(new URL("https://example.com/upload"), "POST", body, [["content-type", "text/plain"]], undefined);

    await waitFor(() => ws.sent.length >= 6, 500);
    const frames = sentFrames(ws);
    assert.equal(frames[0].op, Op.HTTPOpen);
    assert.equal(frames[1].op, Op.Credit);
    for (const f of frames.slice(2, 6)) {
      assert.equal(f.op, Op.Data);
      assert.equal(f.payload.byteLength, MAX_CHUNK);
    }
    assert.equal(t.croakStats?.creditsTaken, 4);
    assert.equal(frames.length, 6);

    ws.deliver(Op.Credit, 1, encodeCredit(1000));
    await waitFor(() => sentFrames(ws).some((f) => f.op === Op.End), 500);
    assert.equal(t.croakStats?.creditsGranted, 1);
    assert.equal(t.croakStats?.creditsTaken, 5);

    ws.deliver(Op.HTTPHead, 1, encodeJSON({
      status: 201, statusText: "Created", headers: [], finalURL: "https://example.com/upload", redirected: false,
    }));
    ws.deliver(Op.End, 1);
    const res = await p;
    assert.equal(res.status, 201);
    const received = sentFrames(ws).filter((f) => f.op === Op.Data && f.id === 1)
      .reduce((n, f) => n + f.payload.byteLength, 0);
    assert.equal(received, total);
    t.close();
  });

  it("aborts with AbortError, sends Op.Abort and closes the WASM mux stream", async () => {
    const t = makeTransport();
    await t.init();
    const ws = (t as unknown as { socket: MockWS }).socket;
    const ac = new AbortController();
    const p = t.request(new URL("https://example.com/"), "GET", null, [], ac.signal);
    await waitFor(() => ws.sent.length >= 2);
    ac.abort();
    await assert.rejects(p, (err: unknown) => (err as Error).name === "AbortError");
    assert.ok(sentFrames(ws).some((f) => f.op === Op.Abort && f.id === 1));
    assert.equal(t.croakStats?.muxOpened, 1);
    assert.equal(t.croakStats?.muxClosed, 1);
    t.close();
  });

  it("supports connect() WebSocket tunnels with normalized headers", async () => {
    const t = makeTransport();
    await t.init();
    const ws = (t as unknown as { socket: MockWS }).socket;
    let opened: [string, string] | null = null;
    const messages: string[] = [];
    let closed: [number, string] | null = null;
    const [send, close] = t.connect(
      new URL("wss://example.com/sock"),
      ["chat"],
      { "x-ws": "yes" } as never,
      (protocol, extensions) => { opened = [protocol, extensions]; },
      (data) => messages.push(String(data)),
      (code, reason) => { closed = [code, reason]; },
      () => {},
    );
    await waitFor(() => ws.sent.length >= 1);
    const open = decodeJSON<{ url: string; protocols: string[]; headers: [string, string][] }>(sentFrames(ws)[0].payload);
    assert.equal(open.url, "wss://example.com/sock");
    assert.deepEqual(open.protocols, ["chat"]);
    assert.deepEqual(open.headers, [["x-ws", "yes"]]);
    ws.deliver(Op.WSOpened, 1, encodeJSON({ protocol: "chat", extensions: "" }));
    assert.deepEqual(opened, ["chat", ""]);
    ws.deliver(Op.DataText, 1, new TextEncoder().encode("hello"));
    assert.deepEqual(messages, ["hello"]);
    send("ping");
    assert.equal(sentFrames(ws).at(-1)?.op, Op.DataText);
    ws.deliver(Op.WSClose, 1, encodeJSON({ code: 1000, reason: "bye" }));
    assert.deepEqual(closed, [1000, "bye"]);
    const [, closeLocal] = t.connect(
      new URL("wss://example.com/sock2"), [], [], () => {}, () => {}, () => {}, () => {},
    );
    closeLocal(1001, "local");
    assert.equal(sentFrames(ws).at(-1)?.op, Op.WSClose);
    t.close();
  });

});
