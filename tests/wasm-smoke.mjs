import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const bytes = readFileSync(resolve(root, "dist/croak.wasm"));
const imports = WebAssembly.Module.imports(await WebAssembly.compile(bytes));
assert.equal(imports.length, 0, "core wasm must have no imports");
const exports = WebAssembly.Module.exports(await WebAssembly.compile(bytes));
assert.equal(exports.filter((x) => x.kind === "function").length, 8,
  "core wasm must expose exactly 8 functions");
const { instance } = await WebAssembly.instantiate(bytes, {});
const e = instance.exports;
const mem = new DataView(e.memory.buffer);
const heap = (ptr, len) => Buffer.from(e.memory.buffer, ptr, len);
let off = 4096;
function put(buf) {
  new Uint8Array(e.memory.buffer, off, buf.length).set(buf);
  return off;
}

assert.equal(e.croak_version(), 0x00010000);

const enc = new TextEncoder();
const n = e.croak_quic_varint(16384n, off, 8);
assert.equal(n, 4);
assert.equal(mem.getUint32(off), 0x80004000);

const h3 = e.croak_h3_frame(0x01n, off, 5, off + 16, 64);
assert.ok(h3 > 5);
assert.equal(mem.getUint8(off + 16), 0x01);

const qp = e.croak_qpack_request(
  put(enc.encode("GET")), put(enc.encode("https")),
  put(enc.encode("example.com")), put(enc.encode("/hello")),
  off + 256, 256,
);
assert.ok(qp > 5);
assert.equal(mem.getUint8(off + 256), 0x00);

const id = e.croak_mux_open();
assert.equal(id, 0n);
assert.equal(e.croak_mux_take_credit(id, 1000n), 1000n);
assert.equal(e.croak_mux_grant_credit(id, 500n), 1);
assert.equal(e.croak_mux_take_credit(id, 1500n), 1500n);
assert.equal(e.croak_mux_close(id), 1);

const kb = bytes.byteLength;
console.log(`croak_wasm_smoke: OK (${kb} bytes, exports: ${Object.keys(e).filter(k => k.startsWith("croak_")).length})`);
