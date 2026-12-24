
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, it } from "node:test";
import { INITIAL_WINDOW, toBytes, type RawHeaders, type TransferrableResponse } from "../../browser/frame.ts";
import { formatHeaders } from "../../browser/croak-transport.ts";
import { loadCroakCore, type CroakCore } from "../../browser/croak/wasm.ts";
import {
  abortErrorFrom,
  croakFetch,
  CroakHeaders,
  CroakRequest,
  CroakResponse,
  CROAK_FETCH_VERSION,
  type CroakFetchInit,
  type CroakFetchTransport,
} from "./index.ts";
import { describeRealTransport } from "./integration/transport.test.ts";

const wasmBytes = readFileSync(resolve(fileURLToPath(new URL("../../dist/croak.wasm", import.meta.url))));
const te = new TextEncoder();

type MockRoute = {
  status?: number;
  statusText?: string;
  headers?: RawHeaders | Record<string, string | string[]>;
  body?: string | Uint8Array | null;
  chunks?: (string | Uint8Array)[];
  chunkDelayMs?: number;
  delayMs?: number;
  finalURL?: string;
  redirected?: boolean;
  rawHeaders?: boolean;
};

type MockRequest = {
  url: string;
  method: string;
  headers: RawHeaders;
  body: Uint8Array | null;
  h3Frame: Uint8Array;
  qpackBlock: Uint8Array;
  windowVarint: Uint8Array;
  muxId: bigint;
};

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) { reject(abortErrorFrom(signal)); return; }
    const onAbort = () => { clearTimeout(timer); reject(abortErrorFrom(signal)); };
    const timer = setTimeout(() => { signal?.removeEventListener("abort", onAbort); resolve(); }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

class MockTransport implements CroakFetchTransport {
  readonly core: CroakCore;
  readonly routes = new Map<string, MockRoute | ((req: MockRequest) => MockRoute | Promise<MockRoute>)>();
  readonly requests: MockRequest[] = [];
  initCalls = 0;

  constructor(core: CroakCore) { this.core = core; }

  async init(): Promise<void> { this.initCalls++; }

  route(
    url: string,
    route: MockRoute | ((req: MockRequest) => MockRoute | Promise<MockRoute>),
  ): this {
    this.routes.set(url, route);
    return this;
  }

  async request(
    remote: URL,
    method: string,
    body: BodyInit | null,
    headers: RawHeaders,
    signal: AbortSignal | undefined,
  ): Promise<TransferrableResponse> {

    const encoding = this.core.encodeH3Request({
      method,
      scheme: remote.protocol.slice(0, -1),
      authority: remote.host,
      path: remote.pathname + remote.search,
    }, INITIAL_WINDOW);
    const muxId = this.core.openMuxStream();
    const bytes = await toBytes(body);
    const req: MockRequest = {
      url: remote.href, method, headers: headers as RawHeaders, body: bytes,
      ...encoding, muxId,
    };
    this.requests.push(req);
    if (signal?.aborted) {
      this.core.closeMuxStream(muxId);
      throw abortErrorFrom(signal);
    }

    const handler = this.routes.get(remote.href) ?? this.routes.get(remote.pathname) ?? this.routes.get("*");
    const route = typeof handler === "function" ? await handler(req) : handler ?? { status: 404, body: "not found" };
    if (route.delayMs) await sleep(route.delayMs, signal);
    if (signal?.aborted) {
      this.core.closeMuxStream(muxId);
      throw abortErrorFrom(signal);
    }

    const pairs: RawHeaders = Array.isArray(route.headers)
      ? route.headers
      : Object.entries(route.headers ?? {}).flatMap(([k, v]) =>
          Array.isArray(v) ? v.map((item): [string, string] => [k, item]) : [[k, String(v)] as [string, string]],
        );
    this.core.grantMuxCredit(muxId, INITIAL_WINDOW);
    const stream = this.makeBody(route, muxId, signal);
    this.core.closeMuxStream(muxId);
    return {
      status: route.status ?? 200,
      statusText: route.statusText ?? "",
      headers: route.rawHeaders ? pairs : formatHeaders(pairs),
      body: stream,
      ...(route.finalURL ? { finalURL: route.finalURL } : {}),
      ...(route.redirected !== undefined ? { redirected: route.redirected } : {}),
    } as TransferrableResponse;
  }

  private makeBody(route: MockRoute, muxId: bigint, signal?: AbortSignal): ReadableStream<Uint8Array> {
    const chunks = route.chunks ?? (route.body != null ? [route.body] : []);
    const core = this.core;
    return new ReadableStream<Uint8Array>({
      async start(controller) {
        try {
          for (const c of chunks) {
            if (route.chunkDelayMs) await sleep(route.chunkDelayMs, signal);
            if (signal?.aborted) { controller.error(abortErrorFrom(signal)); return; }
            const chunk = typeof c === "string" ? te.encode(c) : c;
            const credit = core.takeMuxCredit(muxId, chunk.byteLength);
            if (credit < chunk.byteLength) core.grantMuxCredit(muxId, chunk.byteLength - credit);
            controller.enqueue(chunk);
          }
          controller.close();
        } catch (err) {
          controller.error(err);
        }
      },
      cancel() { core.closeMuxStream(muxId); },
    });
  }
}

async function newMock(): Promise<MockTransport> {
  return new MockTransport(await loadCroakCore({ wasmBytes }));
}

describe("CroakHeaders — MDN Web Fetch API Headers", () => {
  it("is case-insensitive, trims values, appends, sets, deletes and iterates sorted", () => {
    const h = new CroakHeaders([["X-Test", "  one  "], ["x-alpha", "a"]]);
    assert.equal(h.get("x-test"), "one");
    assert.equal(h.get("X-TEST"), "one");
    assert.equal(h.has("X-Alpha"), true);
    h.append("X-Test", "two");
    assert.equal(h.get("x-test"), "one, two");
    h.set("X-TEST", "three");
    assert.equal(h.get("x-test"), "three");
    h.delete("x-test");
    assert.equal(h.get("x-test"), null);
    assert.equal(h.has("x-test"), false);
    assert.deepEqual([...h], [["x-alpha", "a"]]);
    assert.deepEqual([...h.keys()], ["x-alpha"]);
    assert.deepEqual([...h.values()], ["a"]);
    const seen: [string, string][] = [];
    h.forEach((v, k) => seen.push([k, v]));
    assert.deepEqual(seen, [["x-alpha", "a"]]);
  });

  it("supports object init, duplicate values, getSetCookie and rejects invalid names/values", () => {
    const h = new CroakHeaders({ "Set-Cookie": ["a=1", "b=2"], "Accept": "application/json" });
    assert.deepEqual(h.getSetCookie(), ["a=1", "b=2"]);
    assert.equal(h.get("accept"), "application/json");
    assert.deepEqual([...h].map(([k]) => k), ["accept", "set-cookie"]);
    assert.throws(() => h.set("Bad Name", "x"), TypeError);
    assert.throws(() => h.append("x-a", "bad\r\nvalue"), TypeError);
    assert.equal(new CroakHeaders(new CroakHeaders([["X-A", "1"]])).get("x-a"), "1");
  });
});

describe("croakFetch — GET/POST bodies and real croak.wasm telemetry", () => {
  it("performs GET with text(), json(), arrayBuffer(), blob(), status/ok/url/body stream", async () => {
    const t = await newMock();
    t.route("https://example.com/text", { status: 200, statusText: "OK", headers: { "x-kind": "text" }, body: "hello croak" });
    t.route("https://example.com/json", { body: JSON.stringify({ ok: true, n: 42 }), headers: { "content-type": "application/json" } });
    t.route("https://example.com/bin", { body: new Uint8Array([1, 2, 3, 4]), rawHeaders: true, headers: [["content-type", "application/octet-stream"]] });
    t.route("https://example.com/missing", { status: 404, statusText: "Not Found", body: "nope" });

    const r1 = await croakFetch("https://example.com/text", {}, t);
    assert.equal(r1.status, 200);
    assert.equal(r1.statusText, "OK");
    assert.equal(r1.ok, true);
    assert.equal(r1.redirected, false);
    assert.equal(r1.url, "https://example.com/text");
    assert.equal(r1.headers.get("X-KIND"), "text");
    assert.ok(r1.body instanceof ReadableStream);
    assert.equal(await r1.text(), "hello croak");
    assert.equal(r1.bodyUsed, true);
    await assert.rejects(() => r1.text(), TypeError);

    const r2 = await croakFetch(new URL("https://example.com/json"), undefined, t);
    assert.deepEqual(await r2.json(), { ok: true, n: 42 });
    const r3 = await croakFetch("https://example.com/bin", undefined, { transport: t });
    assert.deepEqual([...new Uint8Array(await r3.arrayBuffer())], [1, 2, 3, 4]);
    const r4 = await croakFetch("https://example.com/text", undefined, t);
    assert.equal((await r4.blob()).size, "hello croak".length);
    const r5 = await croakFetch("https://example.com/missing", undefined, t);
    assert.equal(r5.status, 404);
    assert.equal(r5.ok, false);
    assert.equal(await r5.text(), "nope");

    assert.equal(t.initCalls, 5);
    assert.equal(t.requests.length, 5);
    const first = t.requests[0];
    assert.equal(first.h3Frame[0], 0x01);
    assert.equal(first.qpackBlock[0], 0x00);
    assert.equal(first.muxId, 0n);
    assert.deepEqual([...first.windowVarint], [0x80, 0x04, 0x00, 0x00]);
    assert.equal(t.core.stats.qpackBlocks, 5);
  });

  it("sends string/Blob/Uint8Array/URLSearchParams/FormData bodies with inferred Content-Type", async () => {
    const t = await newMock();
    t.route("https://example.com/upload", { status: 201, statusText: "Created", body: "saved" });

    const cases: { body: BodyInit; ct: string; check: (b: Uint8Array | null) => void }[] = [
      { body: "hello", ct: "text/plain;charset=UTF-8", check: (b) => assert.equal(new TextDecoder().decode(b!), "hello") },
      { body: new Blob(["blob!"], { type: "application/pdf" }), ct: "application/pdf", check: (b) => assert.equal(new TextDecoder().decode(b!), "blob!") },
      { body: new Uint8Array([9, 8, 7]), ct: "", check: (b) => assert.deepEqual([...b!], [9, 8, 7]) },
      { body: new URLSearchParams({ a: "1", b: "2" }), ct: "application/x-www-form-urlencoded;charset=UTF-8", check: (b) => assert.equal(new TextDecoder().decode(b!), "a=1&b=2") },
    ];
    for (const c of cases) {
      const res = await croakFetch("https://example.com/upload", { method: "POST", body: c.body }, t);
      assert.equal(res.status, 201);
      const req = t.requests.at(-1)!;
      assert.equal(req.method, "POST");
      if (c.ct) assert.equal(new CroakHeaders(req.headers).get("content-type"), c.ct);
      else assert.equal(new CroakHeaders(req.headers).get("content-type"), null);
      c.check(req.body);
    }

    const fd = new FormData();
    fd.append("field", "value");
    fd.append("file", new Blob(["abc"], { type: "text/plain" }), "a.txt");
    await croakFetch("https://example.com/upload", { method: "POST", body: fd }, t);
    const multipart = t.requests.at(-1)!;
    const ct = new CroakHeaders(multipart.headers).get("content-type")!;
    assert.match(ct, /^multipart\/form-data; boundary=/);
    const text = new TextDecoder().decode(multipart.body!);
    assert.match(text, /name="field"/);
    assert.match(text, /filename="a\.txt"/);
    assert.match(text, /abc/);

    const parsed = await new CroakResponse(multipart.body, { headers: { "content-type": ct } }).formData();
    assert.equal(parsed.get("field"), "value");
  });
});

describe("redirect modes — MDN Fetch redirect handling", () => {
  it("follows 302 POST->GET with relative Location, redirected=true and final url", async () => {
    const t = await newMock();
    t.route("https://example.com/start", {
      status: 302, headers: { location: "/final?x=1", "content-type": "text/plain" }, body: "moving",
    });
    t.route("https://example.com/final?x=1", { body: "arrived" });
    const res = await croakFetch("https://example.com/start", {
      method: "POST", body: "payload", headers: { "x-trace": "1" },
    }, t);
    assert.equal(res.status, 200);
    assert.equal(res.redirected, true);
    assert.equal(res.url, "https://example.com/final?x=1");
    assert.equal(await res.text(), "arrived");
    assert.equal(t.requests.length, 2);
    assert.equal(t.requests[0].method, "POST");
    assert.equal(t.requests[1].method, "GET");
    assert.equal(t.requests[1].body, null);
    assert.equal(new CroakHeaders(t.requests[1].headers).get("content-type"), null);
    assert.equal(new CroakHeaders(t.requests[1].headers).get("x-trace"), "1");
  });

  it("preserves method/body on 307/308, converts 303 to GET, and strips cross-origin Authorization", async () => {
    const t = await newMock();
    t.route("https://example.com/r307", { status: 307, headers: { location: "/dst" } });
    t.route("https://example.com/r308", { status: 308, headers: { location: "/dst" } });
    t.route("https://example.com/r303", { status: 303, headers: { location: "/dst" } });
    t.route("https://example.com/cross", { status: 302, headers: { location: "https://other.test/dst" } });
    t.route("https://example.com/dst", { body: "ok" });
    t.route("https://other.test/dst", { body: "other" });

    await croakFetch("https://example.com/r307", { method: "PUT", body: "keep" }, t);
    assert.equal(t.requests.at(-1)!.method, "PUT");
    assert.equal(new TextDecoder().decode(t.requests.at(-1)!.body!), "keep");
    await croakFetch("https://example.com/r308", { method: "PATCH", body: "keep2" }, t);
    assert.equal(t.requests.at(-1)!.method, "PATCH");
    await croakFetch("https://example.com/r303", { method: "DELETE" }, t);
    assert.equal(t.requests.at(-1)!.method, "GET");
    await croakFetch("https://example.com/cross", { headers: { authorization: "Bearer secret" } }, t);
    assert.equal(new CroakHeaders(t.requests.at(-1)!.headers).get("authorization"), null);
  });

  it("honors manual and error modes and rejects after 20 redirects (TypeError)", async () => {
    const t = await newMock();
    t.route("https://example.com/m", { status: 301, headers: { location: "/dest" }, body: "" });
    t.route("https://example.com/dest", { body: "dest" });
    const manual = await croakFetch("https://example.com/m", { redirect: "manual" }, t);
    assert.equal(manual.status, 301);
    assert.equal(manual.type, "opaqueredirect");
    assert.equal(manual.redirected, false);
    assert.equal(manual.headers.get("location"), "/dest");
    assert.equal(t.requests.length, 1);
    await assert.rejects(
      () => croakFetch("https://example.com/m", { redirect: "error" }, t),
      (err: unknown) => err instanceof TypeError && /redirect/.test((err as Error).message),
    );
    assert.equal(t.requests.length, 2);

    t.route("https://example.com/loop", () => ({ status: 302, headers: { location: "/loop" } }));
    await assert.rejects(
      () => croakFetch("https://example.com/loop", undefined, t),
      (err: unknown) => err instanceof TypeError && /too many redirects/.test((err as Error).message),
    );
    assert.equal(t.requests.length, 2 + 21);
  });
});

describe("AbortSignal, timeout and streaming bodies", () => {
  it("rejects with AbortError on AbortController.abort() and TimeoutError on timeout", async () => {
    const t = await newMock();
    t.route("https://example.com/slow", { delayMs: 300, body: "late" });
    const ac = new AbortController();
    const p = croakFetch("https://example.com/slow", { signal: ac.signal }, t);
    setTimeout(() => ac.abort(), 10);
    await assert.rejects(p, (err: unknown) => err instanceof DOMException && err.name === "AbortError");
    assert.equal(abortErrorFrom(ac.signal).name, "AbortError");

    await assert.rejects(
      () => croakFetch("https://example.com/slow", { timeoutMs: 15 }, t),
      (err: unknown) => err instanceof DOMException && err.name === "TimeoutError",
    );
    await assert.rejects(
      () => croakFetch("https://example.com/slow", { signal: AbortSignal.timeout(15) }, t),
      (err: unknown) => err instanceof DOMException && err.name === "TimeoutError",
    );
    const pre = new AbortController();
    pre.abort(new Error("custom reason"));
    await assert.rejects(
      () => croakFetch("https://example.com/slow", { signal: pre.signal }, t),
      (err: unknown) => err instanceof DOMException && err.name === "AbortError",
    );
  });

  it("streams a ReadableStream request body (duplex half) and a chunked response body", async () => {
    const t = await newMock();
    t.route("https://example.com/stream", {
      status: 200,
      chunks: ["part-1|", "part-2|", "part-3"],
      chunkDelayMs: 5,
    });
    const input = new ReadableStream<Uint8Array>({
      start(c) { c.enqueue(te.encode("chunkA")); c.enqueue(te.encode("chunkB")); c.close(); },
    });
    const res = await croakFetch("https://example.com/stream", {
      method: "POST", body: input, duplex: "half",
    }, t);
    assert.equal(new TextDecoder().decode(t.requests[0].body!), "chunkAchunkB");
    const reader = res.body!.getReader();
    const got: string[] = [];
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      got.push(new TextDecoder().decode(value));
    }
    assert.deepEqual(got, ["part-1|", "part-2|", "part-3"]);
    assert.equal(res.bodyUsed, true);
  });

  it("aborts an in-flight response body stream via AbortSignal", async () => {
    const t = await newMock();
    t.route("https://example.com/infinite", {
      chunks: ["a", "b", "c", "d"], chunkDelayMs: 40,
    });
    const ac = new AbortController();
    const res = await croakFetch("https://example.com/infinite", { signal: ac.signal }, t);
    const reader = res.body!.getReader();
    assert.equal(new TextDecoder().decode((await reader.read()).value), "a");
    setTimeout(() => ac.abort(), 5);
    await assert.rejects(() => reader.read(), (err: unknown) => err instanceof DOMException && err.name === "AbortError");
  });
});

describe("Request / Response construction, clone and error classes", () => {
  it("validates Request method, GET body, duplex and keepalive limits (TypeError)", () => {
    assert.throws(() => new CroakRequest("/relative"), TypeError);
    assert.throws(() => new CroakRequest("https://example.com", { method: "TRACE" }), TypeError);
    assert.throws(() => new CroakRequest("https://example.com", { method: "GET", body: "x" }), TypeError);
    assert.throws(() => new CroakRequest("https://example.com", {
      method: "POST", body: new ReadableStream(),
    }), TypeError);
    assert.throws(() => new CroakRequest("https://example.com", {
      method: "POST", body: "x".repeat(65537), keepalive: true,
    }), TypeError);
    assert.equal(new CroakRequest("https://example.com", { method: "patch" }).method, "patch");
    assert.equal(new CroakRequest("https://example.com", { method: "post" }).method, "POST");
    const req = new CroakRequest("https://example.com", {
      method: "POST", body: "ok", keepalive: true, headers: { "x-a": "1" },
    });
    assert.equal(req.keepalive, true);
    assert.equal(req.headers.get("x-a"), "1");
    assert.equal(req.headers.get("content-type"), "text/plain;charset=UTF-8");
  });

  it("clones Request and Response with independent teed bodies and rejects used-body clones", async () => {
    const req = new CroakRequest("https://example.com/c", {
      method: "POST", body: "shared", headers: { "x-id": "7" },
    });
    const reqClone = req.clone();
    assert.equal(await req.text(), "shared");
    assert.equal(await reqClone.text(), "shared");
    assert.throws(() => req.clone(), TypeError);

    const res = new CroakResponse("payload", { status: 202, statusText: "Accepted", headers: { "x-r": "9" } });
    const clone = res.clone();
    assert.equal(clone.status, 202);
    assert.equal(clone.ok, true);
    assert.equal(clone.headers.get("x-r"), "9");
    assert.equal(await res.text(), "payload");
    assert.equal(await clone.text(), "payload");
    assert.throws(() => res.clone(), TypeError);
  });

  it("enforces Response status rules and provides static error()/redirect()", () => {
    assert.throws(() => new CroakResponse(null, { status: 199 }), RangeError);
    assert.throws(() => new CroakResponse(null, { status: 600 }), RangeError);
    assert.throws(() => new CroakResponse("x", { status: 204 }), TypeError);
    assert.equal(new CroakResponse(null, { status: 204 }).body, null);
    assert.throws(() => CroakResponse.redirect("/x", 200), RangeError);
    const redirect = CroakResponse.redirect("https://example.com/new", 308);
    assert.equal(redirect.status, 308);
    assert.equal(redirect.headers.get("location"), "https://example.com/new");
    assert.equal(redirect.body, null);
    const error = CroakResponse.error();
    assert.equal(error.type, "error");
    assert.equal(error.status, 0);
    assert.equal(error.ok, false);
    assert.equal(error.body, null);
  });

  it("throws TypeError for missing transport and returns CroakResponse.error() on status 0", async () => {
    assert.equal(CROAK_FETCH_VERSION, "0.50.0-alpha");
    await assert.rejects(() => croakFetch("https://example.com"), TypeError);
    const t = await newMock();
    t.route("https://example.com/reset", { status: 0 as number, body: null });
    const errRes = await croakFetch("https://example.com/reset", undefined, t);
    assert.equal(errRes.type, "error");
  });
});

describeRealTransport();
