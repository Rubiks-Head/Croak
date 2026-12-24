
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { MAX_CHUNK } from "../frame.ts";
import {
  HTTPResponseReader, WSFrameParser, computeWSAccept, encodeWSFrame,
  serializeHTTPRequest, type WSMessage,
} from "./http.ts";
import { CACERT_SHA256, CACERT_SIZE, sha256Hex, verifyCABundle } from "./tls.ts";
import {
  CA_PEM, REAL_CA, td as TD, te as TE,
  makeFakeTLS, makeWisp, readAll, tlsRecord, waitFor, xorBytes,
  type FakeTLS,
} from "./tunnel/fakes.ts";
import {
  WISP_CLOSE, WISP_CLOSE_VOLUNTARY, WISP_CONNECT, WISP_CONTINUE, WISP_DATA,
  WISP_INFO, WISP_STREAM_TCP, WispTunnel, decodeWispClose, decodeWispConnect, decodeWispContinue,
  decodeWispPacket, encodeWispClose, encodeWispConnect, encodeWispContinue,
  encodeWispInfo, encodeWispPacket,
} from "./tunnel/wisp.ts";
import { Croak, type E2ETLSExports } from "./transport.ts";

const te = TE;
const td = TD;

function makeWispTransport(wisp: { WS: typeof WebSocket }, fake: FakeTLS, extra: Record<string, unknown> = {}) {
  return new Croak({
    endpoint: "ws://wisp/wisp/", WebSocket: wisp.WS,
    caPem: CA_PEM, caSHA256: null, tlsCore: fake.exports, ...extra,
  } as ConstructorParameters<typeof Croak>[0]);
}

describe("Croak request", () => {
  it("loads CA, sends CONNECT only, and crosses Wisp DATA as TLS ciphertext only", async () => {
    const fake = makeFakeTLS();
    const wisp = makeWisp({ responder: (_req, _id, send) => {
      send(tlsRecord(0x17, xorBytes(te.encode(
        "HTTP/1.1 302 Found\r\nLocation: https://example.com/next\r\n" +
        "Set-Cookie: a=1\r\nSet-Cookie: b=2\r\nContent-Length: 5\r\n\r\nhello"))));
    } });
    const t = makeWispTransport(wisp, fake);
    assert.equal(t.ready, false); assert.deepEqual(t.meta(), {});
    await t.init();
    assert.equal(t.ready, true); assert.equal(td.decode(fake.ca!), CA_PEM); assert.equal(fake.verifyMode, null);
    const res = await t.request(new URL("https://example.com/secret?token=xyz"), "GET", null,
      [["cookie", "session=TOPSECRET"], ["x-custom", "HEADERSECRET"]], undefined);
    assert.equal(res.status, 302); assert.equal(res.statusText, "Found");
    assert.deepEqual([...res.headers as [string, string][]], [
      ["location", "https://example.com/next"], ["set-cookie", "a=1"], ["set-cookie", "b=2"], ["content-length", "5"],
    ]);
    assert.equal((res.headers as { location?: string }).location, "https://example.com/next");
    assert.equal(td.decode(await readAll(res.body as ReadableStream<Uint8Array>)), "hello");
    assert.deepEqual(wisp.state.connects, [{ streamType: WISP_STREAM_TCP, port: 443, hostname: "example.com" }]);
    assert.ok(wisp.state.requests[0].includes("GET /secret?token=xyz HTTP/1.1"));
    assert.ok(wisp.state.requests[0].includes("cookie: session=TOPSECRET"));
    assert.ok(wisp.state.data.length >= 2);
    for (const d of wisp.state.data) assert.ok([0x16, 0x17, 0x15].includes(d[0]), "Wisp DATA must carry TLS records");
    const allData = wisp.state.data.map((d) => td.decode(d)).join("");
    for (const secret of ["GET /secret", "cookie:", "TOPSECRET", "HEADERSECRET", "Location:"]) {
      assert.ok(!allData.includes(secret), `plaintext leaked to Wisp server: ${secret}`);
    }
    assert.equal(fake.freeCtx, 0); t.close(); assert.equal(fake.freeCtx, 1);
  });

  it("streams responses larger than MAX_CHUNK across multiple Wisp DATA packets", async () => {
    const fake = makeFakeTLS();
    const total = MAX_CHUNK + 5000;
    const body = new Uint8Array(total).fill(0x41);
    const wisp = makeWisp({ responder: (_req, _id, send) => {
      send(tlsRecord(0x17, xorBytes(te.encode(`HTTP/1.1 200 OK\r\nContent-Length: ${total}\r\n\r\n`))));
      for (let off = 0; off < body.byteLength; off += 16384) {
        send(tlsRecord(0x17, xorBytes(body.subarray(off, off + 16384))));
      }
    } });
    const t = makeWispTransport(wisp, fake);
    const res = await t.request(new URL("https://example.com/big"), "GET", null, [], undefined);
    const got = await readAll(res.body as ReadableStream<Uint8Array>);
    assert.equal(res.status, 200); assert.equal(got.byteLength, total); assert.ok(got.every((b) => b === 0x41));
    assert.ok(wisp.state.data.length >= 2);
    t.close();
  });

  it("streams chunked and close-delimited HTTP/1.1 bodies", async () => {
    const chunks = [
      te.encode("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"),
      te.encode("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nclose-delimited"),
    ];
    let index = 0;
    const reader = new HTTPResponseReader(async () => chunks[index++] ?? null);
    assert.equal((await reader.readHead()).status, 200);
    assert.equal(td.decode(await reader.readBody()), "hello");
    assert.equal(td.decode(await reader.readBody()), " world");
    assert.equal(await reader.readBody(), null);
    const reader2 = new HTTPResponseReader(async () => chunks[index++] ?? null);
    assert.equal((await reader2.readHead()).status, 200);
    assert.equal(td.decode(await reader2.readBody()), "close-delimited");
    assert.equal(await reader2.readBody(), null);
    assert.equal(makeFakeTLS().conns.length, 0);
  });

  it("aborts with AbortError and sends Wisp CLOSE", async () => {
    const wisp = makeWisp({ responder: () => {}, closeOnEnd: false });
    const t = makeWispTransport(wisp, makeFakeTLS());
    const ac = new AbortController();
    const p = t.request(new URL("https://example.com/hang"), "GET", null, [], ac.signal);
    await waitFor(() => wisp.state.data.length > 0);
    ac.abort();
    await assert.rejects(p, (err: unknown) => (err as Error).name === "AbortError");
    assert.ok(wisp.state.closes.includes(WISP_CLOSE_VOLUNTARY));
    t.close();
  });

  it("rejects handshake failure and SPKI pin mismatch", async () => {
    const wisp = makeWisp();
    const bad = makeWispTransport(wisp, makeFakeTLS({ failHandshake: "bad certificate" }));
    await assert.rejects(bad.request(new URL("https://example.com/"), "GET", null, [], undefined), /bad certificate/);
    bad.close();
    const pinned = makeWispTransport(wisp, makeFakeTLS(), { pinSPKI: "AAAAAAAAAA==" });
    await assert.rejects(pinned.request(new URL("https://example.com/"), "GET", null, [], undefined), /SPKI pin mismatch/);
    pinned.close();
  });

  it("reuses one TLS ctx across requests", async () => {
    const fake = makeFakeTLS();
    const wisp = makeWisp({ responder: (_req, _id, send) => {
      send(tlsRecord(0x17, xorBytes(te.encode("HTTP/1.1 200 OK\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\nContent-Length: 4\r\n\r\nbody"))));
    } });
    const t = makeWispTransport(wisp, fake);
    for (let i = 0; i < 2; i++) {
      const res = await t.request(new URL("https://example.com/a"), "GET", null, [], undefined);
      assert.equal(td.decode(await readAll(res.body as ReadableStream<Uint8Array>)), "body");
      assert.deepEqual([...res.headers as [string, string][]].filter(([k]) => k === "set-cookie"), [["set-cookie", "a=1"], ["set-cookie", "b=2"]]);
    }
    assert.equal(fake.freeCtx, 0);
    t.close();
  });

  it("pins the dist/cacert.bin SHA-256 and rejects tampered bundles", async () => {
    assert.equal(REAL_CA.byteLength, CACERT_SIZE);
    assert.equal(await sha256Hex(REAL_CA), CACERT_SHA256);
    await verifyCABundle(REAL_CA);
    const tampered = REAL_CA.slice();
    tampered[100] ^= 1;
    await assert.rejects(verifyCABundle(tampered), /pin mismatch/);
    await assert.rejects(verifyCABundle(REAL_CA.subarray(0, 100)), /size mismatch/);
    const savedCrypto = globalThis.crypto;
    Object.defineProperty(globalThis, "crypto", { value: { getRandomValues: (a: Uint8Array) => savedCrypto.getRandomValues(a) }, configurable: true });
    try { assert.equal(await sha256Hex(REAL_CA), CACERT_SHA256); } finally {
      Object.defineProperty(globalThis, "crypto", { value: savedCrypto, configurable: true });
    }
    const savedFetch = globalThis.fetch;
    globalThis.fetch = (async () => new Response(tampered)) as typeof fetch;
    try {
      const t = makeWispTransport(makeWisp(), makeFakeTLS(), { caPem: undefined, caURL: "/dist/cacert.bin", caSHA256: CACERT_SHA256 });
      await assert.rejects(t.init(), /pin mismatch/);
      t.close();
    } finally { globalThis.fetch = savedFetch; }
  });
});

describe("Croak connect", () => {
  it("runs an RFC 6455 WebSocket handshake over E2E TLS without plaintext in Wisp DATA", async () => {
    const fake = makeFakeTLS();
    let receivedKey = "";
    const wisp = makeWisp({ closeOnEnd: false, responder: (req, _id, send) => {
      if (!req.includes("Upgrade: websocket")) return;
      const key = /Sec-WebSocket-Key: ([^\r\n]+)/i.exec(req)?.[1] ?? "";
      receivedKey = key;
      void computeWSAccept(key).then((accept) => {
        send(tlsRecord(0x17, xorBytes(te.encode(
          "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n" +
          "Connection: Upgrade\r\nSec-WebSocket-Accept: " + accept +
          "\r\nSec-WebSocket-Protocol: chat\r\n\r\n"))));
        send(tlsRecord(0x17, xorBytes(encodeWSFrame(te.encode("hello"), 0x1, false))));
      });
    } });
    const t = makeWispTransport(wisp, fake);
    let opened: [string, string] | null = null; const messages: unknown[] = [];
    let closed: [number, string] | null = null; const errors: string[] = [];
    const [send, close] = t.connect(
      new URL("wss://example.com/sock"), ["chat"], [["x-ws", "yes"]],
      (protocol, extensions) => { opened = [protocol, extensions]; },
      (data) => { messages.push(data); },
      (code, reason) => { closed = [code, reason]; },
      (err) => { errors.push(err); },
    );
    send("early-ping");
    await waitFor(() => opened !== null || errors.length > 0);
    assert.deepEqual(errors, []); assert.deepEqual(opened, ["chat", ""]);
    await waitFor(() => messages.length > 0); assert.equal(messages[0], "hello");
    await waitFor(() => wisp.state.plaintext.some((b) => b.length > 0 && b[0] === 0x81));
    close(1000, "bye"); assert.deepEqual(closed, [1000, "bye"]); assert.ok(receivedKey.length > 0);
    const allData = wisp.state.data.map((d) => td.decode(d)).join("");
    for (const secret of [receivedKey, "Sec-WebSocket-Key", "x-ws: yes"]) {
      assert.ok(!allData.includes(secret), `plaintext leaked to Wisp server: ${secret}`);
    }
    assert.ok(wisp.state.requests[0].includes("GET /sock HTTP/1.1")); t.close();
  });

  it("rejects non-wss connect with a clear error", async () => {
    const t = makeWispTransport(makeWisp(), makeFakeTLS());
    const errors: string[] = [];
    t.connect(new URL("ws://example.com/sock"), [], [], () => {}, () => {}, () => {}, (e) => errors.push(e));
    await waitFor(() => errors.length > 0);
    assert.match(errors[0], /requires wss/);
    t.close();
  });
});

describe("HTTP request/response hardening", () => {
  it("rejects CRLF and control characters in HTTP method and headers", () => {
    const url = new URL("https://example.com/");
    for (const method of ["GET\r\nX: 1", "GET\n", "GET /", "GE T", "GET\0", ""]) {
      assert.throws(() => serializeHTTPRequest(url, method, null, []), /invalid HTTP method/);
    }
    assert.equal(td.decode(serializeHTTPRequest(url, "get", null, [])).startsWith("GET / HTTP/1.1\r\n"), true);
    assert.throws(() => serializeHTTPRequest(url, "GET", null, [["x-a", "a\r\nb"]]), /invalid HTTP header/);
  });

  it("caps HTTP header block/line and rejects duplicate Content-Length", async () => {
    const url = new URL("https://example.com/");
    assert.throws(() => serializeHTTPRequest(url, "GET", null, [["x-big", "a".repeat(9000)]]), /line too large/);
    const many: [string, string][] = [];
    for (let i = 0; i < 700; i++) many.push([`x-h${i}`, "v".repeat(100)]);
    assert.throws(() => serializeHTTPRequest(url, "GET", null, many), /block too large/);
    const bigLine = te.encode("HTTP/1.1 200 OK\r\nX-Big: " + "a".repeat(9000) + "\r\n\r\n");
    await assert.rejects(new HTTPResponseReader(async () => bigLine).readHead(), /line too large/);
    const bigBlock = te.encode("HTTP/1.1 200 OK\r\n" + "X-H: v\r\n".repeat(9000) + "\r\n");
    await assert.rejects(new HTTPResponseReader(async () => bigBlock).readHead(), /block too large/);
    const dup = te.encode("HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nx");
    await assert.rejects(new HTTPResponseReader(async () => dup).readHead(), /duplicate Content-Length/);
  });
});

describe("WSFrameParser", () => {
  it("decodes fragmented and control frames", () => {
    const p = new WSFrameParser();
    const a = encodeWSFrame(te.encode("he"), 0x1, false, false);
    const b = encodeWSFrame(te.encode("llo"), 0x0, false);
    const ping = encodeWSFrame(new Uint8Array(0), 0x9, false);
    const closeFrame = encodeWSFrame(new Uint8Array([0x03, 0xe8, ...te.encode("bye")]), 0x8, false);
    const msgs: WSMessage[] = [];
    for (const frame of [a, b, ping, closeFrame]) msgs.push(...p.feed(frame));
    assert.deepEqual(msgs, [
      { type: "text", data: "hello" }, { type: "ping" }, { type: "close", code: 1000, reason: "bye" },
    ]);
  });

  it("returns a zero-copy subarray for a 64 KiB unmasked binary frame", () => {
    const payload = new Uint8Array(65536).map((_, i) => i & 0xff);
    const frame = new Uint8Array(10 + payload.byteLength);
    frame[0] = 0x82; frame[1] = 127;
    new DataView(frame.buffer).setBigUint64(2, BigInt(payload.byteLength), false);
    frame.set(payload, 10);
    const msgs = new WSFrameParser().feed(frame);
    assert.equal(msgs.length, 1); assert.equal(msgs[0].type, "binary");
    if (msgs[0].type === "binary") {
      assert.equal(msgs[0].data.buffer, frame.buffer);
      assert.equal(msgs[0].data.byteOffset, 10);
      assert.equal(msgs[0].data.byteLength, 65536);
      assert.deepEqual(msgs[0].data, payload);
    }
    assert.deepEqual(new WSFrameParser().feed(encodeWSFrame(te.encode("secret"), 0x1, true)), [{ type: "text", data: "secret" }]);
    const huge = new Uint8Array(10);
    huge[0] = 0x82; huge[1] = 127;
    new DataView(huge.buffer).setBigUint64(2, BigInt(16 * 1024 * 1024 + 1), false);
    assert.throws(() => new WSFrameParser().feed(huge), /frame too large/);
  });
});

describe("Wisp v2 tunnel", () => {
  it("encodes and decodes WispPacket, INFO, CONTINUE, CLOSE and CONNECT payloads", () => {
    const p = encodeWispPacket(WISP_DATA, 0x01020304, new Uint8Array([0x16, 0x03, 0x03]));
    assert.deepEqual([...p.subarray(0, 5)], [WISP_DATA, 0x04, 0x03, 0x02, 0x01]);
    const d = decodeWispPacket(p);
    assert.equal(d.type, WISP_DATA); assert.equal(d.streamId, 0x01020304);
    assert.deepEqual([...d.payload], [0x16, 0x03, 0x03]);
    assert.throws(() => decodeWispPacket(new Uint8Array(4)), /truncated Wisp packet/);
    assert.throws(() => decodeWispPacket(new Uint8Array([0x99, 0, 0, 0, 0])), /invalid Wisp packet type/);
    assert.deepEqual([...encodeWispInfo()], [2, 0]); assert.equal(WISP_INFO, 0x05);
    assert.deepEqual([...encodeWispPacket(WISP_CONTINUE, 0, encodeWispContinue(128))], [WISP_CONTINUE, 0, 0, 0, 0, 128, 0, 0, 0]);
    assert.equal(decodeWispContinue(encodeWispContinue(0x12345678)), 0x12345678);
    assert.equal(decodeWispClose(encodeWispClose(0x02)), 0x02);
    const connect = encodeWispConnect("bücher.example", 8443);
    assert.equal(connect[0], WISP_STREAM_TCP); assert.deepEqual([...connect.subarray(1, 3)], [0xfb, 0x20]);
    assert.deepEqual(decodeWispConnect(connect), { streamType: 1, port: 8443, hostname: "bücher.example" });
  });

  it("performs the INFO/CONTINUE handshake using subprotocol wisp-v2", async () => {
    const wisp = makeWisp();
    const t = makeWispTransport(wisp, makeFakeTLS());
    assert.equal(t.ready, false); await t.init(); assert.equal(t.ready, true);
    assert.deepEqual(wisp.state.protocols, ["wisp-v2"]); assert.deepEqual(wisp.state.urls, ["ws://wisp/wisp/"]);
    assert.deepEqual([...(wisp.state.clientInfo ?? [])], [2, 0]);
    assert.deepEqual(wisp.state.packets.filter((p) => p.streamId === 0).map((p) => p.type), [WISP_INFO]); t.close();
  });

  it("rejects unsupported Wisp version and handshake closed before CONTINUE", async () => {
    const handshakeWS = (major: number, closeEarly = false) => class {
      static OPEN = 1; OPEN = 1; readyState = 0; binaryType = "arraybuffer";
      onopen: (() => void) | null = null; onclose: (() => void) | null = null;
      onerror: (() => void) | null = null; onmessage: ((ev: { data: ArrayBuffer }) => void) | null = null;
      constructor() {
        queueMicrotask(() => {
          this.readyState = 1; this.onopen?.();
          this.onmessage?.({ data: encodeWispPacket(WISP_INFO, 0, new Uint8Array([major, 0])).buffer });
          if (closeEarly) this.close();
        });
      }
      send(): void {}
      close(): void { this.readyState = 3; this.onclose?.(); }
    } as unknown as typeof WebSocket;
    const bad = (ws: typeof WebSocket) => new Croak({
      endpoint: "ws://wisp/wisp/", WebSocket: ws,
      caPem: CA_PEM, caSHA256: null, tlsCore: makeFakeTLS().exports,
    });
    const t = bad(handshakeWS(3)); await assert.rejects(t.init(), /unsupported Wisp version/); t.close();
    const t2 = bad(handshakeWS(2, true)); await assert.rejects(t2.init(), /closed before open/); t2.close();
  });

  it("sends CONNECT with TCP type, LE port, UTF-8 host and incrementing stream ids", async () => {
    const wisp = makeWisp();
    const t = makeWispTransport(wisp, makeFakeTLS());
    for (const path of ["/a", "/b"]) {
      const res = await t.request(new URL(`https://example.com${path}`), "GET", null, [], undefined);
      assert.equal(td.decode(await readAll(res.body as ReadableStream<Uint8Array>)), "ok");
    }
    const target = { streamType: WISP_STREAM_TCP, port: 443, hostname: "example.com" };
    assert.deepEqual(wisp.state.connects, [target, target]);
    assert.deepEqual(wisp.state.packets.filter((p) => p.type === WISP_CONNECT).map((p) => p.streamId), [1, 2]);
    t.close();
  });

  it("blocks outgoing DATA when credits are exhausted and resumes on stream CONTINUE", async () => {
    const sent: Uint8Array[] = [];
    const tunnel = new WispTunnel({
      sendPacket: (type, id, payload) => { assert.equal(type, WISP_DATA); assert.equal(id, 1); sent.push(payload!); },
      trySendPacket: () => {},
    }, 1);
    tunnel.credits = 1;
    let done = false;
    const flush = tunnel.sendBuffered(new Uint8Array(30000), 30000);
    assert.ok(flush); void flush!.then(() => { done = true; });
    await new Promise((r) => setImmediate(r));
    assert.equal(sent.length, 1); assert.equal(done, false);
    tunnel.onPacket(decodeWispPacket(encodeWispPacket(WISP_CONTINUE, 1, encodeWispContinue(2))));
    await flush;
    assert.equal(done, true); assert.equal(sent.length, 2); assert.equal(tunnel.credits, 1);
    tunnel.onPacket(decodeWispPacket(encodeWispPacket(WISP_CONTINUE, 1, encodeWispContinue(1))));
    assert.equal(tunnel.credits, 1);
  });

  it("waits for stream CONTINUE before sending the HTTP request over Wisp", async () => {
    let resumed = false;
    const wisp = makeWisp({ window: 1, onData: (p, ws) => {
      if (p.payload[0] === 0x16 && !resumed) {
        resumed = true; queueMicrotask(() => ws.deliver(WISP_CONTINUE, p.streamId, encodeWispContinue(1)));
      }
    } });
    const t = makeWispTransport(wisp, makeFakeTLS());
    const res = await t.request(new URL("https://example.com/credit"), "GET", null, [], undefined);
    assert.equal(td.decode(await readAll(res.body as ReadableStream<Uint8Array>)), "ok");
    assert.equal(wisp.state.packets.filter((p) => p.type === WISP_DATA).length, 2); t.close();
  });

  it("crosses only TLS ciphertext in Wisp DATA and keeps HTTP E2E", async () => {
    const wisp = makeWisp({ responder: (_req, _id, send) => {
      send(tlsRecord(0x17, xorBytes(te.encode(
        "HTTP/1.1 302 Found\r\nLocation: https://example.com/next\r\n" +
        "Set-Cookie: a=1\r\nContent-Length: 5\r\n\r\nhello"))));
    } });
    const t = makeWispTransport(wisp, makeFakeTLS());
    const res = await t.request(new URL("https://example.com/secret?token=xyz"), "GET", null,
      [["cookie", "session=TOPSECRET"]], undefined);
    assert.equal(res.status, 302); assert.equal(td.decode(await readAll(res.body as ReadableStream<Uint8Array>)), "hello");
    assert.ok(wisp.state.requests[0].includes("GET /secret?token=xyz HTTP/1.1"));
    assert.ok(wisp.state.requests[0].includes("cookie: session=TOPSECRET"));
    assert.ok(wisp.state.data.length >= 2);
    for (const d of wisp.state.data) assert.ok([0x16, 0x17, 0x15].includes(d[0]), "Wisp DATA must carry TLS records");
    const allData = wisp.state.data.map((d) => td.decode(d)).join("");
    for (const secret of ["GET /secret", "cookie:", "TOPSECRET", "Location:"]) assert.ok(!allData.includes(secret));
    t.close();
  });

  it("sends CLOSE voluntary on abort and handles server CLOSE reasons", async () => {
    const wisp = makeWisp({ responder: () => {}, closeOnEnd: false });
    const t = makeWispTransport(wisp, makeFakeTLS());
    const ac = new AbortController();
    const p = t.request(new URL("https://example.com/hang"), "GET", null, [], ac.signal);
    await waitFor(() => wisp.state.data.length > 0); ac.abort();
    await assert.rejects(p, (err: unknown) => (err as Error).name === "AbortError");
    assert.ok(wisp.state.closes.includes(WISP_CLOSE_VOLUNTARY)); t.close();
    const blocked = makeWisp({ onData: (p, ws) => {
      if (p.payload[0] === 0x16) ws.deliver(WISP_CLOSE, p.streamId, new Uint8Array([0x42]));
    } });
    const t2 = makeWispTransport(blocked, makeFakeTLS());
    await assert.rejects(t2.request(new URL("https://example.com/blocked"), "GET", null, [], undefined), /Wisp stream closed \(66\)/);
    t2.close();
  });

  it("derives the Wisp endpoint from page location", async () => {
    const wisp = makeWisp();
    const savedLocation = (globalThis as { location?: unknown }).location;
    const setLoc = (protocol: string, host: string) => Object.defineProperty(globalThis, "location", {
      value: { protocol, host }, configurable: true,
    });
    const derived = () => new Croak({
      WebSocket: wisp.WS, caPem: CA_PEM, caSHA256: null, tlsCore: makeFakeTLS().exports,
    });
    try {
      setLoc("https:", "example.org:8443");
      const t = derived(); await t.init();
      assert.deepEqual(wisp.state.urls, ["wss://example.org:8443/wisp/"]);
      assert.deepEqual(wisp.state.protocols, ["wisp-v2"]); t.close();
      setLoc("http:", "localhost:8090");
      const t2 = derived(); await t2.init();
      assert.equal(wisp.state.urls[1], "ws://localhost:8090/wisp/"); t2.close();
    } finally {
      if (savedLocation === undefined) delete (globalThis as { location?: unknown }).location;
      else Object.defineProperty(globalThis, "location", { value: savedLocation, configurable: true });
    }
  });

  it("uses embedded WASM/CA assets by default and lets explicit options override them", async () => {
    const realWasm = new Uint8Array(readFileSync(new URL("../../dist/croak-full.wasm", import.meta.url)));
    const savedFetch = globalThis.fetch;
    let fetches = 0;
    const embedded = (extra: Record<string, unknown> = {}) => new Croak({
      endpoint: "ws://wisp/wisp/", WebSocket: makeWisp().WS, caSHA256: CACERT_SHA256, ...extra,
    } as ConstructorParameters<typeof Croak>[0]);
    globalThis.fetch = (async () => { fetches++; throw new Error("unexpected fetch"); }) as typeof fetch;
    try {
      Croak.setEmbeddedAssets(realWasm, REAL_CA);
      const t = embedded(); await t.init();
      assert.equal(fetches, 0); assert.ok(t.createTLS("example.com").handle > 0); t.close();
      const pinned = embedded({ caSHA256: "0".repeat(64) });
      await assert.rejects(pinned.init(), /pin mismatch/); pinned.close();
      Croak.setEmbeddedAssets(new Uint8Array([1, 2, 3]), REAL_CA);
      const explicitWasm = embedded({ wasmBytes: realWasm });
      await explicitWasm.init(); assert.equal(fetches, 0); explicitWasm.close();
      const fake = makeFakeTLS();
      const explicitCA = embedded({ tlsCore: fake.exports, caPem: CA_PEM, caSHA256: null });
      await explicitCA.init();
      assert.equal(td.decode(fake.ca!), CA_PEM); assert.equal(fetches, 0); explicitCA.close();
      const explicitURL = embedded({ tlsCore: makeFakeTLS().exports, caURL: "/custom/ca.bin", caSHA256: null });
      globalThis.fetch = (async (url: string) => {
        assert.equal(url, "/custom/ca.bin"); fetches++; return new Response(CA_PEM);
      }) as typeof fetch;
      await explicitURL.init(); assert.equal(fetches, 1); explicitURL.close();
    } finally {
      globalThis.fetch = savedFetch;
      Croak.setEmbeddedAssets(new Uint8Array(0), new Uint8Array(0));
    }
  });
});
