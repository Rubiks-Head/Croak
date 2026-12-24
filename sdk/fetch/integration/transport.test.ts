
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, it } from "node:test";
import {
  Op, decodeFrame, encodeFrame, encodeJSON,
} from "../../../browser/frame.ts";
import { CroakTransport } from "../../../browser/croak-transport.ts";
import { croakFetch, type CroakFetchTransport } from "../index.ts";

const wasmBytes = readFileSync(resolve(fileURLToPath(new URL("../../../dist/croak.wasm", import.meta.url))));
const te = new TextEncoder();
const td = new TextDecoder();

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

  constructor() { queueMicrotask(() => { this.readyState = 1; this.onopen?.(); }); }
  send(data: ArrayBuffer | Uint8Array): void { this.sent.push(new Uint8Array(data as ArrayBuffer)); }
  close(): void { this.readyState = 3; this.onclose?.(); }
}

export function describeRealTransport(): void {
  describe("croakFetch over real CroakTransport + croak.wasm", () => {
    it("round-trips POST/response through CGT/1 frames with real WASM H3/QPACK", async () => {
      const t = new CroakTransport({
        endpoint: "ws://mock/gtp",
        WebSocket: MockWS as unknown as typeof WebSocket,
        wasmBytes,
      });
      await t.init();
      const ws = (t as unknown as { socket: MockWS }).socket;
      const p = croakFetch("https://example.com/ping", { method: "POST", body: "hi" }, t as unknown as CroakFetchTransport);
      for (let i = 0; i < 10 && ws.sent.length < 3; i++) await new Promise((r) => setImmediate(r));
      const frames = ws.sent.map(decodeFrame);
      assert.equal(frames[0].op, Op.HTTPOpen);
      assert.equal(td.decode(frames.find((f) => f.op === Op.Data)!.payload), "hi");
      const head = encodeFrame(Op.HTTPHead, 1, encodeJSON({
        status: 201, statusText: "Created", headers: [["x-real", "yes"]],
        finalURL: "https://example.com/ping", redirected: false,
      }));
      ws.onmessage?.({ data: head.buffer });
      ws.onmessage?.({ data: encodeFrame(Op.Data, 1, te.encode("pong")).buffer });
      ws.onmessage?.({ data: encodeFrame(Op.End, 1).buffer });
      const res = await p;
      assert.equal(res.status, 201);
      assert.equal(res.statusText, "Created");
      assert.equal(res.ok, true);
      assert.equal(res.headers.get("X-REAL"), "yes");
      assert.equal(await res.text(), "pong");
      assert.equal(t.croakStats?.qpackBlocks, 1);
      t.close();
    });
  });
}
