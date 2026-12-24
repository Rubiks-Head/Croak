
import { readFileSync, statSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const dir = dirname(fileURLToPath(import.meta.url));
const path = resolve(dir, "dist/croak-simd.wasm");
const bytes = readFileSync(path);
const mod = new WebAssembly.Module(bytes);
const listed = WebAssembly.Module.exports(mod);
const imports = WebAssembly.Module.imports(mod);
const map = Object.fromEntries(listed.map((e) => [e.name, e.kind]));

const required = {
  memory: "memory", memcpy_fast: "function", memcmp_fast: "function",
  xorBuf: "function", crc32c: "function", crc32c_update: "function",
  croak_simd_available: "function", croak_simd_backend: "function",
  croak_simd_backend_name: "function", croak_simd_set_override: "function",
  croak_simd_selftest: "function",
};
for (const [name, kind] of Object.entries(required)) {
  if (map[name] !== kind) throw new Error(`missing export ${name} (${kind}), got ${map[name]}`);
}
if (imports.length) throw new Error(`unexpected imports: ${JSON.stringify(imports)}`);

const instance = await WebAssembly.instantiate(mod, {});
const ex = instance.exports;
const mem = new Uint8Array(ex.memory.buffer);
const utf8 = new TextDecoder();
const readStr = (ptr) => {
  let end = ptr;
  while (mem[end]) ++end;
  return utf8.decode(mem.subarray(ptr, end));
};

const SRC = 1024, DST = 8192, EXP = 16384, MASK = 24576;
const assert = (cond, msg) => { if (!cond) throw new Error(msg); };
let checks = 0;
let seed = 0x12345678;
function rnd() { seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0; return seed; }
function pattern(n) {
  const a = new Uint8Array(n);
  for (let i = 0; i < n; ++i) a[i] = (rnd() >>> 17) & 255;
  return a;
}

const avail = ex.croak_simd_available();
const backend = ex.croak_simd_backend();
const backendName = readStr(ex.croak_simd_backend_name());
assert(avail === 1, `SIMD unavailable (${avail})`);
assert(backend === 1, `expected wasm-simd128 backend, got ${backend}`);
assert(backendName === "wasm-simd128", `unexpected backend name ${backendName}`);

const t0 = performance.now();
ex.croak_simd_set_override(0);
const selfResult = ex.croak_simd_selftest();
const selfMs = performance.now() - t0;
assert(selfResult === 0, `croak_simd_selftest failed with code ${selfResult}`);
++checks;

const crcTab = new Uint32Array(256);
for (let i = 0; i < 256; ++i) {
  let c = i;
  for (let k = 0; k < 8; ++k) c = (c >>> 1) ^ (0x82f63b78 & -(c & 1));
  crcTab[i] = c >>> 0;
}
function refUpdate(state, data) {
  let c = state >>> 0;
  for (let i = 0; i < data.length; ++i) c = (crcTab[(c ^ data[i]) & 255] ^ (c >>> 8)) >>> 0;
  return c;
}

const lengths = [0, 1, 2, 3, 4, 5, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 255, 256, 1023, 1024, 4095, 4096];
for (const n of lengths) {

  const src = pattern(n);
  mem.fill(0xa5, SRC, SRC + n + 32);
  mem.set(src, SRC);
  mem.fill(0x5a, DST, DST + n + 32);
  const ret = ex.memcpy_fast(DST, SRC, n);
  assert(ret === DST, "memcpy_fast return value");
  for (let i = 0; i < n; ++i) assert(mem[DST + i] === src[i], `memcpy mismatch at ${i}/${n}`);
  for (let i = n; i < n + 32; ++i) assert(mem[DST + i] === 0x5a, `memcpy guard overwritten at ${i}/${n}`);
  ++checks;

  assert(ex.memcmp_fast(SRC, DST, n) === 0, `memcmp equal failed at ${n}`);
  if (n) {
    for (const idx of [0, n >> 1, n - 1]) {
      const val = src[idx] ^ 0x80;
      mem[DST + idx] = val;
      const want = Math.sign(src[idx] - val);
      assert(Math.sign(ex.memcmp_fast(SRC, DST, n)) === want, `memcmp diff failed at ${idx}/${n}`);
      assert(Math.sign(ex.memcmp_fast(DST, SRC, n)) === -want, `memcmp reversed failed at ${idx}/${n}`);
      mem[DST + idx] = src[idx];
    }
  }
  ++checks;

  for (const ml of [1, 3, 5, 7, 16, 17]) {
    const mask = pattern(ml);
    mem.set(src, EXP);
    mem.set(mask, MASK);
    ex.xorBuf(EXP, MASK, ml, n);
    for (let i = 0; i < n; ++i)
      assert(mem[EXP + i] === (src[i] ^ mask[i % ml]), `xorBuf mismatch ${i}/${n} ml=${ml}`);
    ++checks;
  }

  const want = (refUpdate(0xffffffff, src) ^ 0xffffffff) >>> 0;
  assert((ex.crc32c(SRC, n) >>> 0) === want, `crc32c mismatch at ${n}: got ${ex.crc32c(SRC, n) >>> 0} want ${want}`);
  const split = n >> 1;
  const partial = ex.crc32c_update(0xffffffff, SRC, split) >>> 0;
  assert((ex.crc32c_update(partial, SRC + split, n - split) >>> 0) === ((want ^ 0xffffffff) >>> 0), `crc32c chain mismatch at ${n}`);
  ++checks;
}

const checkStr = Uint8Array.from("123456789", (c) => c.charCodeAt(0));
mem.set(checkStr, SRC);
assert((ex.crc32c(SRC, 9) >>> 0) === 0xe3069283, "CRC-32C check value");
assert(ex.crc32c(SRC, 0) === 0, "CRC-32C empty");
++checks;

console.log(`croak-simd.wasm: ${statSync(path).size} bytes, ${listed.length} exports, ${imports.length} imports`);
console.log(`backend=${backendName} (available=${avail}, id=${backend})`);
console.log(`selftest(0..4096)=${selfResult} in ${selfMs.toFixed(1)} ms`);
console.log(`smoke checks: ${checks} passed`);
