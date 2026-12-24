import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  INITIAL_WINDOW,
  Op,
  decodeCredit,
  decodeFrame,
  encodeCredit,
  encodeFrame,
  encodeJSON,
} from "./frame.ts";
import { GlobalTransport } from "./client.ts";

describe("CGT/1 frame codec", () => {
  it("encodes and decodes opcode, id and payload", () => {
    const payload = encodeJSON({ method: "GET", url: "https://example.com/" });
    const raw = encodeFrame(Op.HTTPOpen, 0x01020304, payload);
    assert.equal(raw.length, 5 + payload.length);
    const f = decodeFrame(raw);
    assert.equal(f.op, Op.HTTPOpen);
    assert.equal(f.id, 0x01020304);
    assert.equal(new TextDecoder().decode(f.payload), new TextDecoder().decode(payload));
  });

  it("round-trips byte credit values", () => {
    assert.equal(decodeCredit(encodeCredit(INITIAL_WINDOW)), INITIAL_WINDOW);
  });

  it("rejects short frames", () => {
    assert.throws(() => decodeFrame(new Uint8Array([1, 2, 3])), RangeError);
  });
});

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

  deliver(op: Op, id: number, payload: Uint8Array): void {
    this.onmessage?.({ data: encodeFrame(op, id, payload).buffer });
  }
}

describe("CGT/1 client compatibility", () => {
  it("normalizes bare-mux object headers and returns object response headers", async () => {
    const t = new GlobalTransport({
      endpoint: "ws://mock/gtp",
      WebSocket: MockWS as unknown as typeof WebSocket,
    });
    await t.init();
    const ws = (t as unknown as { socket: MockWS }).socket;
    const p = t.request(new URL("https://example.com/"), "GET", null, { "x-test": "1" } as never, undefined);
    while (ws.sent.length < 2) await new Promise((r) => setImmediate(r));
    const open = decodeFrame(ws.sent[0]);
    assert.equal(open.op, Op.HTTPOpen);
    assert.deepEqual(JSON.parse(new TextDecoder().decode(open.payload)).headers, [["x-test", "1"]]);
    assert.equal(decodeCredit(decodeFrame(ws.sent[1]).payload), INITIAL_WINDOW);

    ws.deliver(Op.HTTPHead, 1, encodeJSON({
      status: 200,
      statusText: "OK",
      headers: [["content-type", "text/html"]],
      finalURL: "https://example.com/",
      redirected: false,
    }));
    ws.deliver(Op.Data, 1, new TextEncoder().encode("hi"));
    ws.deliver(Op.End, 1, new Uint8Array(0));

    const res = await p;
    assert.deepEqual(res.headers, { "content-type": "text/html" });
    const reader = (res.body as ReadableStream<Uint8Array>).getReader();
    assert.equal(new TextDecoder().decode((await reader.read()).value), "hi");
    assert.equal((await reader.read()).done, true);
    t.close();
  });

  it("returns object headers compatible with proxy-transports v2 BareResponse", async () => {
    const t = new GlobalTransport({
      endpoint: "ws://mock/gtp",
      WebSocket: MockWS as unknown as typeof WebSocket,
    });
    await t.init();
    const ws = (t as unknown as { socket: MockWS }).socket;
    const p = t.request(new URL("https://example.com/"), "GET", null, [["x-test", "2"]], undefined);
    while (ws.sent.length < 3) await new Promise((r) => setImmediate(r));
    ws.deliver(Op.HTTPHead, 1, encodeJSON({
      status: 201,
      statusText: "Created",
      headers: [["x-a", "1"], ["x-a", "2"]],
      finalURL: "https://example.com/",
      redirected: false,
    }));
    ws.deliver(Op.End, 1, new Uint8Array(0));
    const res = await p;
    assert.deepEqual(res.headers, { "x-a": ["1", "2"] });
    assert.equal(res.status, 201);
    t.close();
  });
});
