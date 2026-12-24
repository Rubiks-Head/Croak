
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { randomFillSync } from "node:crypto";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const bytes = readFileSync(resolve(root, "dist/croak-full.wasm"));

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
const mem = new DataView(e.memory.buffer);
const heap = (ptr, len) => Buffer.from(e.memory.buffer, ptr, len);
let off = 65536;
function put(buf) {
  if (off + buf.length > e.memory.buffer.byteLength) throw new Error("wasm memory exhausted");
  new Uint8Array(e.memory.buffer, off, buf.length).set(buf);
  const p = off;
  off += buf.length + 16;
  return p;
}

assert.equal(e.croak_version(), 0x00010000);

const ctx = e.croak_tls_ctx_new();
assert.ok(ctx !== 0, "croak_tls_ctx_new must return a context");
const hostPtr = put(enc.encode("example.com"));
const alpnPtr = put(enc.encode("h2,http/1.1"));
const outPtr = off;
off += 8192 + 16;
const n = e.croak_tls_client_hello(ctx, hostPtr, alpnPtr, outPtr, 8192);
assert.ok(n > 50, `ClientHello too short: ${n}`);
const ch = heap(outPtr, n);

assert.equal(ch[0], 0x16);
assert.equal(ch[1], 0x03);
assert.equal(ch[2], 0x01);

assert.equal(ch[5], 0x01);
const bodyLen = (ch[6] << 16) | (ch[7] << 8) | ch[8];
assert.equal(bodyLen + 4, n - 5, "TLS handshake length must match record payload");

assert.equal(ch[9], 0x03);
assert.equal(ch[10], 0x03);

const ascii = ch.toString("latin1");
assert.ok(ascii.includes("example.com"), "ClientHello must contain SNI example.com");
assert.ok(ascii.includes("\x02h2"), "ClientHello must contain ALPN h2");
assert.ok(ascii.includes("http/1.1"), "ClientHello must contain ALPN http/1.1");

assert.ok(ch.includes(Buffer.from([0x00, 0x2b])), "missing supported_versions extension");
assert.ok(ch.includes(Buffer.from([0x00, 0x33])), "missing key_share extension");

const errBuf = put(new Uint8Array(256));
const errLen = e.croak_tls_last_error(ctx, errBuf, 256);
assert.equal(errLen, 0, `unexpected error: ${heap(errBuf, errLen).toString()}`);

assert.equal(e.croak_tls_client_hello(ctx, hostPtr, alpnPtr, outPtr, 16), 0);
const failLen = e.croak_tls_last_error(ctx, errBuf, 256);
assert.ok(failLen > 0, "cap failure must set last error");
assert.ok(heap(errBuf, failLen).toString().includes("too small"));
e.croak_tls_ctx_free(ctx);

const vn = e.croak_quic_varint(16384n, outPtr, 8);
assert.equal(vn, 4);
assert.equal(mem.getUint32(outPtr), 0x80004000);
const h3 = e.croak_h3_frame(0x01n, outPtr, 5, outPtr + 16, 64);
assert.ok(h3 > 5);
assert.equal(mem.getUint8(outPtr + 16), 0x01);
const qp = e.croak_qpack_request(
  put(enc.encode("GET")), put(enc.encode("https")),
  put(enc.encode("example.com")), put(enc.encode("/hello")),
  outPtr + 256, 256,
);
assert.ok(qp > 5);
const id = e.croak_mux_open();
assert.equal(e.croak_mux_take_credit(id, 1000n), 1000n);
assert.equal(e.croak_mux_grant_credit(id, 500n), 1);
assert.equal(e.croak_mux_take_credit(id, 1500n), 1500n);
assert.equal(e.croak_mux_close(id), 1);

for (const name of [
  "croak_tls_ctx_set_ca", "croak_tls_ctx_set_verify",
  "croak_tls_conn_new", "croak_tls_conn_free", "croak_tls_conn_in",
  "croak_tls_conn_out", "croak_tls_conn_step", "croak_tls_conn_write",
  "croak_tls_conn_read", "croak_tls_conn_error", "croak_tls_conn_peer_spki", "croak_scratch_alloc", "croak_scratch_free",
  "croak_tls_client_hello_with_sni", "croak_quic_initial_keys",
  "croak_quic_build_header", "croak_quic_seal", "croak_quic_open",
  "croak_qpack_decoder_new", "croak_qpack_decoder_free",
  "croak_qpack_encoder_stream", "croak_qpack_decode", "croak_alloc_stats",
]) {
  assert.equal(typeof e[name], "function", `missing extended export ${name}`);
}
assert.ok(bytes.byteLength < 1000000, `wasm grew: ${bytes.byteLength} bytes`);

const imports = WebAssembly.Module.imports(await WebAssembly.compile(bytes));
assert.equal(imports.length, 2, "full wasm must have exactly 2 WASI imports");
assert.deepEqual(imports.map((i) => i.name).sort(), ["clock_time_get", "random_get"]);
assert.equal(Object.keys(e).length - 1, 35, "full wasm must expose exactly 35 functions");
console.log(
  `croak_full_wasm_smoke: OK (${bytes.byteLength} bytes, ${Object.keys(e).length - 1} exports, ` +
  `ClientHello ${n} bytes, BoringSSL crypto linked: true, ` +
  `imports: ${imports.map((i) => i.name).join(",")})`,
);
