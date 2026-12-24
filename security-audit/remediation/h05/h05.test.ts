
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { loadCroakFullCore } from "../../../browser/croak/full-wasm.ts";

const here = dirname(fileURLToPath(import.meta.url));
const wasmBytes = readFileSync(resolve(here, "../../../dist/croak-full.wasm"));
const enc = new TextEncoder();

async function withCryptoOverride<T>(value: unknown, fn: () => T | Promise<T>): Promise<T> {
  const desc = Object.getOwnPropertyDescriptor(globalThis, "crypto");
  Object.defineProperty(globalThis, "crypto", {
    configurable: true,
    writable: true,
    value,
  });
  try {
    return await fn();
  } finally {
    if (desc) Object.defineProperty(globalThis, "crypto", desc);
    else delete (globalThis as { crypto?: unknown }).crypto;
  }
}

async function captureWasi(): Promise<{
  core: Awaited<ReturnType<typeof loadCroakFullCore>>;
  wasi: { random_get: (ptr: number, len: number) => number;
          clock_time_get: (id: number, precision: number, outPtr: number) => number };
}> {
  const orig = WebAssembly.instantiate;
  let captured: any;
  (WebAssembly as any).instantiate = async function (...args: any[]) {
    captured = args[1];
    return orig.apply(this, args as any);
  };
  try {
    const core = await loadCroakFullCore({ wasmBytes });
    return { core, wasi: captured.wasi_snapshot_preview1 };
  } finally {
    (WebAssembly as any).instantiate = orig;
  }
}

describe("H-05 CSPRNG requirement", () => {
  it("requires globalThis.crypto.getRandomValues at instantiation (fails closed)", async () => {
    await assert.rejects(
      withCryptoOverride({}, () => loadCroakFullCore({ wasmBytes })),
      /secure entropy unavailable[\s\S]*getRandomValues[\s\S]*no Math\.random fallback/i,
    );
  });

  it("never calls Math.random for entropy or ClientHello generation", async () => {
    const origRandom = Math.random;
    Math.random = () => { throw new Error("Math.random must not be used for CSPRNG"); };
    try {
      const core = await loadCroakFullCore({ wasmBytes });
      const ch = core.tlsClientHello("example.com", "h3");
      assert.ok(ch.length > 50);
      assert.ok(Buffer.from(ch).includes(Buffer.from("example.com")));
    } finally {
      Math.random = origRandom;
    }
  });

  it("random_get validates bounds and fails closed if WebCrypto disappears", async () => {
    const { core, wasi } = await captureWasi();
    const memBytes = core.full.memory.buffer.byteLength;
    const ptr = 8 * 1024 * 1024;
    const out = new Uint8Array(core.full.memory.buffer, ptr, 64);

    assert.equal(wasi.random_get(ptr, 64), 0);
    assert.ok(out.some((b) => b !== 0), "WebCrypto must fill entropy buffer");
    assert.equal(wasi.random_get(-1, 16), 21, "negative ptr rejected");
    assert.equal(wasi.random_get(memBytes - 4, 16), 21, "ptr+len past linear memory rejected");
    assert.equal(wasi.random_get(memBytes + 1, 0), 21, "ptr past end rejected");
    assert.equal(wasi.clock_time_get(0, 0, memBytes - 4), 21, "clock out ptr bounds checked");

    await assert.rejects(
      withCryptoOverride({}, () => Promise.resolve(wasi.random_get(ptr, 16))),
      /secure entropy unavailable/i,
    );
  });
});

describe("WASM C ABI bad buffers and handles", () => {
  it("rejects arbitrary u32 handles used as pointers", async () => {
    const core = await loadCroakFullCore({ wasmBytes });
    const e = core.full;
    const mem = new Uint8Array(e.memory.buffer);
    let off = 8 * 1024 * 1024;
    const put = (b: Uint8Array) => {
      mem.set(b, off);
      const p = off;
      off += b.length + 16;
      return p;
    };
    const host = put(enc.encode("example.com"));
    const alpn = put(enc.encode("h3"));
    const out = off;
    off += 8192 + 16;

    const fake = 0x00400100;
    assert.equal(e.croak_tls_client_hello(fake, host, alpn, out, 8192), 0);
    assert.equal(e.croak_tls_client_hello_with_sni(fake, host, alpn, out, 8192, out + 4096, 16), 0);
    assert.equal(e.croak_tls_last_error(fake, out, 256), 0);
    e.croak_tls_ctx_free(fake);
    assert.equal(e.croak_qpack_encoder_stream(fake, put(new Uint8Array([0])), 1), 0);
    assert.equal(e.croak_qpack_decode(fake, put(new Uint8Array([0, 0, 0xd1])), 3, out, 256), 0);
    e.croak_qpack_decoder_free(fake);

    const ctx = e.croak_tls_ctx_new();
    assert.ok(ctx !== 0);
    assert.ok(ctx < 65536, "handle must be a small integer, not a pointer");
    assert.ok(e.croak_tls_client_hello(ctx, host, alpn, out, 8192) > 50);
    e.croak_tls_ctx_free(ctx);
    assert.equal(e.croak_tls_client_hello(ctx, host, alpn, out, 8192), 0, "stale handle rejected");
    e.croak_tls_ctx_free(ctx);
    assert.equal(e.croak_tls_last_error(ctx, out, 256), 0);
  });

  it("rejects out-of-range and oversized buffers/caps without trapping", async () => {
    const core = await loadCroakFullCore({ wasmBytes });
    const e = core.full;
    const end = e.memory.buffer.byteLength;
    const ctx = e.croak_tls_ctx_new();
    assert.ok(ctx !== 0);
    const host = 8 * 1024 * 1024;
    new Uint8Array(e.memory.buffer, host, 12).set(enc.encode("example.com"));
    new Uint8Array(e.memory.buffer, host + 12, 1)[0] = 0;
    const out = 8 * 1024 * 1024 + 256;

    new Uint8Array(e.memory.buffer, end - 4096, 4096).fill(0x41);
    assert.equal(e.croak_tls_client_hello(ctx, end - 32, host, out, 8192), 0,
      "unterminated host string rejected");
    assert.equal(e.croak_tls_client_hello(ctx, host, host, end - 4, 8192), 0,
      "out pointer + cap beyond memory rejected");
    assert.equal(e.croak_tls_client_hello(ctx, host, host, out, 0xffffffff), 0,
      "u32 cap overflow rejected");
    assert.equal(e.croak_tls_client_hello(ctx, host, host, out, 65537), 0,
      "out cap ceiling enforced");
    assert.equal(e.croak_tls_client_hello_with_sni(
      ctx, host, host, out, 8192, end - 2, 16), 0, "info out param bounds checked");
    assert.equal(e.croak_tls_last_error(ctx, end - 2, 256), 0);
    assert.equal(e.croak_quic_varint(42n, end - 2, 8), 0);
    assert.equal(e.croak_h3_frame(0x01n, host, 0xffffffff, out, 64), 0);
    assert.equal(e.croak_qpack_request(host, host, host, host, end - 2, 256), 0);
    assert.equal(e.croak_qpack_decode(0, host, 0xffffffff, end - 2, 256), 0);
    e.croak_tls_ctx_free(ctx);
  });
});
