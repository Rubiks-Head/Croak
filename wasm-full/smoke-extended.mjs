
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { randomFillSync } from "node:crypto";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const wasmPath = resolve(root, "dist/croak-full.wasm");
const bytes = readFileSync(wasmPath);
const expectedExports = [
  "croak_version",
  "croak_tls_ctx_new", "croak_tls_ctx_set_ca", "croak_tls_ctx_set_verify",
  "croak_tls_ctx_free",
  "croak_tls_conn_new", "croak_tls_conn_free", "croak_tls_conn_in",
  "croak_tls_conn_out", "croak_tls_conn_step", "croak_tls_conn_write",
  "croak_tls_conn_read", "croak_tls_conn_error", "croak_tls_conn_peer_spki", "croak_scratch_alloc", "croak_scratch_free",
  "croak_tls_client_hello", "croak_tls_client_hello_with_sni", "croak_tls_last_error",
  "croak_quic_initial_keys", "croak_quic_build_header",
  "croak_quic_seal", "croak_quic_open",
  "croak_qpack_decoder_new", "croak_qpack_decoder_free",
  "croak_qpack_encoder_stream", "croak_qpack_decode", "croak_alloc_stats",
  "croak_quic_varint", "croak_h3_frame", "croak_qpack_request",
  "croak_mux_open", "croak_mux_close", "croak_mux_take_credit", "croak_mux_grant_credit",
];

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
({ instance } = await WebAssembly.instantiate(bytes, { wasi_snapshot_preview1: wasi }));
const e = instance.exports;
const enc = new TextEncoder();
const mem = () => new DataView(e.memory.buffer);
const heap = (ptr, len) => Buffer.from(e.memory.buffer, ptr, len);
const hex = (s) => Buffer.from(s.replace(/\s+/g, ""), "hex");

let off = 65536;
function put(buf) {
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  if (off + b.length > e.memory.buffer.byteLength) throw new Error("wasm memory exhausted");
  new Uint8Array(e.memory.buffer, off, b.length).set(b);
  const p = off;
  off += b.length + 16;
  return p;
}
function stats() {
  const p = put(new Uint8Array(16));
  e.croak_alloc_stats(p, 4);
  const d = mem();
  return { used: d.getUint32(p, true), free: d.getUint32(p + 4, true),
           brk: d.getUint32(p + 8, true), capacity: d.getUint32(p + 12, true) };
}

for (const name of expectedExports) assert.equal(typeof e[name], "function", `missing export ${name}`);
assert.equal(Object.keys(e).length, expectedExports.length + 1, "memory plus exact ABI exports");
const imports = WebAssembly.Module.imports(await WebAssembly.compile(bytes));
assert.equal(imports.length, 2, "only two WASI imports");
assert.deepEqual(imports.map((i) => i.name).sort(), ["clock_time_get", "random_get"]);

const hostPtr = put(enc.encode("example.com"));
const alpnPtr = put(enc.encode("h2,http/1.1"));
const chPtr = put(new Uint8Array(8192));
const initial = stats();
assert.equal(initial.capacity, 20 * 1024 * 1024);
const trace = [];
let lastHelloLen = 0;
for (let i = 0; i < 200; ++i) {
  const ctx = e.croak_tls_ctx_new();
  assert.ok(ctx !== 0, `iteration ${i}: ctx allocation failed`);
  const n = e.croak_tls_client_hello(ctx, hostPtr, alpnPtr, chPtr, 8192);
  assert.ok(n > 50, `iteration ${i}: short ClientHello ${n}`);
  lastHelloLen = n;
  e.croak_tls_ctx_free(ctx);
  if (i === 0 || i === 1 || i === 9 || i === 49 || i === 99 || i === 199) {
    const s = stats();
    assert.equal(s.used + s.free, s.brk, "allocator accounting must be consistent");
    assert.ok(s.brk < 1024 * 1024, `brk unbounded at iteration ${i}: ${s.brk}`);
    assert.ok(s.free > 0, "free list must reclaim freed TLS contexts");
    assert.ok(s.used < 256 * 1024, `live heap unbounded at iteration ${i}: ${s.used}`);
    trace.push(`${i}:${s.used}/${s.brk}`);
  }
}
const after = stats();
console.log(`  alloc stress: 200 cycles, used/brk [${trace.join(" ")}], ` +
            `free ${after.free}, ClientHello ${lastHelloLen} B`);

assert.ok(after.brk < 256 * 1024, `high-water mark unbounded: ${after.brk}`);
assert.ok(after.used < 128 * 1024, `free-list failed to reclaim: used=${after.used}`);

const ctx = e.croak_tls_ctx_new();
assert.ok(ctx !== 0);
const infoPtr = put(new Uint8Array(64));
const n = e.croak_tls_client_hello_with_sni(
    ctx, hostPtr, alpnPtr, chPtr, 8192, infoPtr, 16);
assert.equal(n, lastHelloLen);
const d = mem();
const info = Array.from({ length: 16 }, (_, i) => d.getUint32(infoPtr + i * 4, true));
assert.equal(info[0], n);
assert.equal(heap(chPtr + info[1], info[2]).toString(), "example.com", "SNI offset/len");
assert.equal(info[3], 2, "two ALPN protocols");
assert.equal(heap(chPtr + info[4], info[5]).toString(), "h2");
assert.equal(heap(chPtr + info[6], info[7]).toString(), "http/1.1");
assert.equal(e.croak_tls_last_error(ctx, infoPtr, 64), 0);
e.croak_tls_ctx_free(ctx);

const dcid = hex("8394c8f03e515708");
const dcidPtr = put(dcid);
const keysPtr = put(new Uint8Array(128));
assert.equal(e.croak_quic_initial_keys(dcidPtr, dcid.length, keysPtr, 128), 88);
assert.equal(e.croak_quic_initial_keys(dcidPtr, dcid.length, keysPtr, 87), 0);
const expectedKeys = hex(
  "1f369613dd76d5467730efcbe3b1a22d" + "fa044b2f42a3fd3b46fb255c" +
  "9f50449e04a0e810283a1e9933adedd2" + "cf3a5331653c364c88f0f379b6067e37" +
  "0ac1493ca1905853b0bba03e" + "c206b8d9b9f0f37644430b490eeaa314");
assert.equal(heap(keysPtr, 88).toString("hex"), expectedKeys.toString("hex"),
             "RFC 9001 A.1 initial keys");

const plain = enc.encode("QUIC-OK");
const plainPtr = put(plain);
const hdrPtr = put(new Uint8Array(256));
const pnOffPtr = put(new Uint8Array(8));

const hdrLen = e.croak_quic_build_header(0, dcidPtr, dcid.length, dcidPtr, 0,
    0, 0, 2n, 1, plain.length, pnOffPtr, hdrPtr, 256);
assert.ok(hdrLen > 0);
const pnOff = d.getUint32(pnOffPtr, true);
assert.equal(pnOff, hdrLen - 1);
const sealedPtr = put(new Uint8Array(256));
const sealedLen = e.croak_quic_seal(0, keysPtr, keysPtr + 16, keysPtr + 28,
    hdrPtr, hdrLen, pnOff, 1, 2n, plainPtr, plain.length, sealedPtr, 256);
assert.equal(sealedLen, hdrLen + plain.length + 16);
const hdrInfoPtr = put(new Uint8Array(64));
const openedPtr = put(new Uint8Array(256));
const openedLen = e.croak_quic_open(0, keysPtr, keysPtr + 16, keysPtr + 28,
    sealedPtr, sealedLen, 0n, 0, hdrInfoPtr, 56, openedPtr, 256);
assert.equal(openedLen, plain.length);
assert.equal(heap(openedPtr, openedLen).toString(), "QUIC-OK");
assert.equal(d.getBigUint64(hdrInfoPtr, true), 2n, "decoded packet number");
assert.equal(d.getUint32(hdrInfoPtr + 9, true), hdrLen, "decoded header length");
assert.equal(heap(hdrInfoPtr + 16, 8).toString("hex"), dcid.toString("hex"));

const badPtr = put(heap(sealedPtr, sealedLen));
new Uint8Array(e.memory.buffer, badPtr + sealedLen - 1, 1)[0] ^= 1;
assert.equal(e.croak_quic_open(0, keysPtr, keysPtr + 16, keysPtr + 28,
    badPtr, sealedLen, 0n, 0, hdrInfoPtr, 56, openedPtr, 256), 0, "AEAD must reject tampering");

const staticBlock = hex("0000d1");
const outPtr = put(new Uint8Array(512));
assert.equal(e.croak_qpack_decode(0, put(staticBlock), 3, outPtr, 512), 12);
assert.deepEqual([...heap(outPtr, 12)], [...enc.encode(":method\0GET\0")]);

const qdec = e.croak_qpack_decoder_new(4096);
assert.ok(qdec !== 0);

const authority = enc.encode("example.com");
const encoderStream = Buffer.concat([
  Buffer.from([0x3f, 0x61, 0xc0, authority.length]), authority,
]);
assert.equal(e.croak_qpack_encoder_stream(qdec, put(encoderStream), encoderStream.length), 1);

const dynBlock = hex("020080");
const dynLen = e.croak_qpack_decode(qdec, put(dynBlock), 3, outPtr, 512);
assert.equal(dynLen, 23);
assert.equal(heap(outPtr, dynLen).toString(), ":authority\0example.com\0");
e.croak_qpack_decoder_free(qdec);

assert.ok(bytes.byteLength < 1000000, `wasm grew: ${bytes.byteLength} bytes`);
console.log(`croak_full_wasm_extended: OK (${bytes.byteLength} bytes, ` +
            `${expectedExports.length} exports, 2 WASI imports)`);
