
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { randomFillSync } from "node:crypto";

const here = dirname(fileURLToPath(import.meta.url));
const fullBytes = readFileSync(resolve(here, "../../../dist/croak-full.wasm"));
const coreBytes = readFileSync(resolve(here, "../../../dist/croak.wasm"));
const enc = new TextEncoder();

function instantiate(bytes) {
  let instance;
  const wasi = {
    random_get(ptr, len) {
      randomFillSync(new Uint8Array(instance.exports.memory.buffer, ptr, len));
      return 0;
    },
    clock_time_get(_id, _precision, outPtr) {
      new DataView(instance.exports.memory.buffer)
        .setBigUint64(outPtr, BigInt(Date.now()) * 1000000n, true);
      return 0;
    },
  };
  instance = new WebAssembly.Instance(new WebAssembly.Module(bytes), {
    wasi_snapshot_preview1: wasi,
  });
  return instance.exports;
}

test("handle registry: bounded capacity, generation invalidation, no pointer confusion", () => {
  const e = instantiate(fullBytes);
  const handles = [];
  for (let i = 0; i < 64; ++i) {
    const h = e.croak_tls_ctx_new();
    assert.notEqual(h, 0, `slot ${i} allocation`);
    assert.ok(h < 65536, `handle ${h} must be small, not a linear-memory pointer`);
    handles.push(h);
  }
  assert.equal(e.croak_tls_ctx_new(), 0, "registry capacity enforced");
  assert.equal(new Set(handles).size, 64, "handles unique");

  const first = handles[0];
  e.croak_tls_ctx_free(first);
  e.croak_tls_ctx_free(first);
  const reused = e.croak_tls_ctx_new();
  assert.notEqual(reused, 0);
  assert.notEqual(reused, first, "stale handle must not be resurrected");

  const host = 8 * 1024 * 1024;
  new Uint8Array(e.memory.buffer, host, 12).set(enc.encode("example.com"));
  new Uint8Array(e.memory.buffer, host + 12, 1)[0] = 0;
  const out = host + 256;
  assert.equal(e.croak_tls_client_hello(first, host, host, out, 8192), 0, "stale TLS handle rejected");
  assert.ok(e.croak_tls_client_hello(reused, host, host, out, 8192) > 50);
  for (const h of handles.slice(1)) e.croak_tls_ctx_free(h);
  e.croak_tls_ctx_free(reused);

  const q = [];
  for (let i = 0; i < 64; ++i) {
    const h = e.croak_qpack_decoder_new(4096);
    assert.notEqual(h, 0);
    assert.ok(h < 65536);
    q.push(h);
  }
  assert.equal(e.croak_qpack_decoder_new(4096), 0, "QPACK registry capacity enforced");
  e.croak_qpack_decoder_free(q[0]);
  e.croak_qpack_decoder_free(q[0]);
  const qReused = e.croak_qpack_decoder_new(4096);
  assert.notEqual(qReused, 0);
  assert.notEqual(qReused, q[0]);
  assert.equal(e.croak_qpack_encoder_stream(q[0], 0, 0), 0, "stale QPACK handle rejected");
  for (const h of q.slice(1)) e.croak_qpack_decoder_free(h);
  e.croak_qpack_decoder_free(qReused);
});

test("allocator stats reject bad out pointers; double-free does not leak", () => {
  const e = instantiate(fullBytes);
  const stats = () => {
    const p = 8 * 1024 * 1024;
    e.croak_alloc_stats(p, 4);
    const d = new DataView(e.memory.buffer);
    return { used: d.getUint32(p, true), free: d.getUint32(p + 4, true),
             brk: d.getUint32(p + 8, true), capacity: d.getUint32(p + 12, true) };
  };
  const end = e.memory.buffer.byteLength;
  assert.equal(e.croak_alloc_stats(end - 4, 4), stats().used, "bad stats out ptr ignored");

  const warm = e.croak_tls_ctx_new();
  e.croak_tls_ctx_free(warm);
  const before = stats();
  const ctx = e.croak_tls_ctx_new();
  assert.notEqual(ctx, 0);
  e.croak_tls_ctx_free(ctx);
  e.croak_tls_ctx_free(ctx);
  e.croak_tls_ctx_free(0x00400100);
  const after = stats();
  assert.equal(after.used, before.used, "free-list accounting stable after double/invalid free");
  assert.equal(after.used + after.free, after.brk);
});

test("core croak.wasm rejects overflowing caps and out-of-range out buffers", () => {
  const e = instantiate(coreBytes);
  const end = e.memory.buffer.byteLength;
  assert.equal(e.croak_quic_varint(16384n, end - 2, 8), 0);
  assert.equal(e.croak_quic_varint(16384n, 65536, 0xffffffff), 0);
  assert.equal(e.croak_h3_frame(0x01n, 65536, 0xffffffff, 65536 + 64, 64), 0);
  assert.equal(e.croak_qpack_request(65536, 65536, 65536, 65536, end - 2, 256), 0);
  assert.equal(e.croak_quic_varint(16384n, 65536, 8), 4, "valid call still works");
});
