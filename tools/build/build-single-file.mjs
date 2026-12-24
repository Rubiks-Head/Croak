import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { brotliCompressSync, constants as zlibConst } from "node:zlib";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const bundlePath = resolve(root, "dist/croak-e2e.mjs");
const wasmPath = resolve(root, "dist/croak-full.wasm");
const caPath = resolve(root, "dist/cacert.bin");
const outPath = resolve(root, "dist/croak.wasm.js");

for (const p of [bundlePath, wasmPath, caPath]) {
  if (!existsSync(p)) throw new Error("missing source artifact: " + p);
}
const bundle = readFileSync(bundlePath, "utf8").trim();
const wasmB64 = readFileSync(wasmPath).toString("base64");
const caB64 = readFileSync(caPath).toString("base64");
const wasmBytes = Buffer.from(wasmB64, "base64");
const caBytes = Buffer.from(caB64, "base64");

const header = `// Croak single file bundle. Built by tools/build/build-single-file.mjs.
// Contains browser BoringSSL WASM (${wasmBytes.length} B) and WebPKI DER roots (${caBytes.length} B).
const CROAK_WASM_B64 = "${wasmB64}";
const CROAK_CA_B64 = "${caB64}";
function croakDecodeB64(s) {
  if (typeof atob === "function") {
    const bin = atob(s);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  return new Uint8Array(Buffer.from(s, "base64"));
}
`;

const single = header + bundle + "\nCroak.setEmbeddedAssets(croakDecodeB64(CROAK_WASM_B64), croakDecodeB64(CROAK_CA_B64));\n";
writeFileSync(outPath, single);
const chk = spawnSync(process.execPath, ["--check", outPath], { encoding: "utf8" });
if (chk.status !== 0) throw new Error("syntax error: " + chk.stderr);
const br = brotliCompressSync(Buffer.from(single), {
  params: { [zlibConst.BROTLI_PARAM_QUALITY]: 11, [zlibConst.BROTLI_PARAM_SIZE_HINT]: single.length },
}).length;
console.log(`croak.wasm.js: ${Buffer.byteLength(single)} B raw, ${br} B brotli (wasm ${wasmBytes.length} B, ca ${caBytes.length} B)`);
