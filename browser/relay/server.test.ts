import assert from "node:assert/strict";
import * as http from "node:http";
import { after, before, describe, it } from "node:test";
import { GlobalTransport } from "../client.ts";
import { CGTServer } from "./server.ts";
import { WSConnection, acceptWS } from "./ws-server.ts";

let relay: CGTServer;
let endpoint: string;
let upstream: http.Server;
let upstreamURL: string;
let wsUpstream: http.Server;
let wsUpstreamURL: string;

before(async () => {
  upstream = http.createServer((req, res) => {
    if (req.url === "/redirect") {
      res.writeHead(302, { location: "/final" });
      res.end();
      return;
    }
    if (req.url === "/final") {
      res.writeHead(200, { "content-type": "text/plain", "x-cgt": "ok" });
      res.end("redirected-body");
      return;
    }
    if (req.url === "/big") {
      res.writeHead(200, { "content-type": "application/octet-stream" });
      for (let i = 0; i < 12; i++) res.write(Buffer.alloc(65536, 65 + i));
      res.end();
      return;
    }
    if (req.url === "/slow") {
      res.writeHead(200, { "content-type": "text/plain" });
      res.write("first");
      setTimeout(() => res.end("second"), 5000);
      return;
    }
    const chunks: Buffer[] = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      res.writeHead(200, { "content-type": "application/json", "x-method": req.method ?? "" });
      res.end(JSON.stringify({
        method: req.method,
        url: req.url,
        body: Buffer.concat(chunks).toString("utf8"),
        contentType: req.headers["content-type"] ?? "",
      }));
    });
  });
  await new Promise<void>((r) => upstream.listen(0, "127.0.0.1", r));
  const ua = upstream.address();
  upstreamURL = `http://127.0.0.1:${typeof ua === "object" && ua ? ua.port : 0}`;

  wsUpstream = http.createServer();
  wsUpstream.on("upgrade", (req, socket, head) => {
    const conn = acceptWS(req, socket, (msg) => {
      if (msg.opcode === 0x8) conn.close(1000, "bye");
      else conn.writeFrame(msg.opcode, msg.payload);
    }, () => {});
    if (conn && head.length) socket.emit("data", head);
  });
  await new Promise<void>((r) => wsUpstream.listen(0, "127.0.0.1", r));
  const wa = wsUpstream.address();
  wsUpstreamURL = `ws://127.0.0.1:${typeof wa === "object" && wa ? wa.port : 0}`;

  relay = new CGTServer();
  endpoint = await relay.listen(0, "127.0.0.1");
});

after(async () => {
  await relay.close();
  await new Promise<void>((r) => upstream.close(() => r()));
  await new Promise<void>((r) => wsUpstream.close(() => r()));
});

async function readAll(stream: ReadableStream<Uint8Array>): Promise<Buffer> {
  const reader = stream.getReader();
  const parts: Buffer[] = [];
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    parts.push(Buffer.from(value));
  }
  return Buffer.concat(parts);
}

describe("CGT/1 global transport", () => {
  it("performs GET with ordered headers and returns status + body", async () => {
    const t = new GlobalTransport({ endpoint });
    await t.init();
    const res = await t.request(new URL(`${upstreamURL}/hello`), "GET", null, [["x-test", "cgt"]], undefined);
    assert.equal(res.status, 200);
    assert.equal(res.headers["x-method"], "GET");
    const body = JSON.parse((await readAll(res.body as ReadableStream<Uint8Array>)).toString("utf8"));
    assert.equal(body.url, "/hello");
  });

  it("streams a POST body and preserves content-type", async () => {
    const t = new GlobalTransport({ endpoint });
    const res = await t.request(
      new URL(`${upstreamURL}/post`),
      "POST",
      "hello-cgt",
      [["content-type", "text/plain"]],
      undefined,
    );
    const body = JSON.parse((await readAll(res.body as ReadableStream<Uint8Array>)).toString("utf8"));
    assert.equal(body.method, "POST");
    assert.equal(body.body, "hello-cgt");
    assert.equal(body.contentType, "text/plain");
  });

  it("streams >256 KiB with per-stream credit backpressure", async () => {
    const t = new GlobalTransport({ endpoint });
    const res = await t.request(new URL(`${upstreamURL}/big`), "GET", null, [], undefined);
    const buf = await readAll(res.body as ReadableStream<Uint8Array>);
    assert.equal(buf.length, 12 * 65536);
    assert.equal(buf[0], 65);
    assert.equal(buf[buf.length - 1], 65 + 11);
  });

  it("returns redirects verbatim for Scramjet's Response.redirected parity", async () => {
    const t = new GlobalTransport({ endpoint });
    const res = await t.request(new URL(`${upstreamURL}/redirect`), "GET", null, [], undefined);
    assert.equal(res.status, 302);
    assert.equal(res.headers["location"], "/final");
  });

  it("aborts an upstream stream on AbortSignal", async () => {
    const t = new GlobalTransport({ endpoint });
    const ac = new AbortController();
    const res = await t.request(new URL(`${upstreamURL}/slow`), "GET", null, [], ac.signal);
    const reader = (res.body as ReadableStream<Uint8Array>).getReader();
    const first = await reader.read();
    assert.equal(first.done, false);
    assert.equal(Buffer.from(first.value!).toString("utf8"), "first");
    ac.abort();
    await assert.rejects(() => reader.read());
  });

  it("relays WebSocket text and binary frames", async () => {
    const t = new GlobalTransport({ endpoint });
    await t.init();
    const events: string[] = [];
    const [send, close] = t.connect(
      new URL(`${wsUpstreamURL}/echo`),
      [],
      [],
      () => events.push("open"),
      (data) => events.push(typeof data === "string" ? `text:${data}` : `bin:${(data as ArrayBuffer).byteLength}`),
      (code) => events.push(`close:${code}`),
      (err) => events.push(`error:${err}`),
    );
    await new Promise((r) => setTimeout(r, 150));
    send("ping");
    send(new Uint8Array([1, 2, 3, 4]).buffer);
    await new Promise((r) => setTimeout(r, 150));
    assert.ok(events.includes("open"), events.join(","));
    assert.ok(events.includes("text:ping"), events.join(","));
    assert.ok(events.includes("bin:4"), events.join(","));
    close(1000, "done");
  });
});
