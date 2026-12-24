
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { randomFillSync } from "node:crypto";

const here = dirname(fileURLToPath(import.meta.url));
const sdkDir = resolve(here, "..");
const croakDir = resolve(sdkDir, "../..");
const wasmDtsPath = resolve(sdkDir, "croak-wasm.d.ts");
const indexDtsPath = resolve(sdkDir, "index.d.ts");
const pkgPath = resolve(sdkDir, "package.json");
const coreWasmPath = resolve(croakDir, "dist/croak.wasm");
const fullWasmPath = resolve(croakDir, "dist/croak-full.wasm");
const derBundlePath = resolve(croakDir, "dist/cacert.bin");

function stripComments(src) {
  return src.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");
}

function interfaceBody(src, name) {
  const start = src.indexOf(`export interface ${name} {`);
  assert.notEqual(start, -1, `missing interface ${name}`);
  const open = src.indexOf("{", start);
  const end = src.indexOf("\n}", open);
  assert.notEqual(end, -1, `unterminated interface ${name}`);
  return src.slice(open + 1, end);
}

function declaredKeys(src, name) {
  const body = stripComments(interfaceBody(src, name));
  const keys = [];
  for (const line of body.split(/\r?\n/)) {
    const m = /^\s{2}(?:readonly\s+)?([A-Za-z_$][\w$]*)\s*[(:]/.exec(line);
    if (m) keys.push(m[1]);
  }
  return keys;
}

function moduleShape(path) {
  const bytes = readFileSync(path);
  const mod = new WebAssembly.Module(bytes);
  const exports = WebAssembly.Module.exports(mod);
  const imports = WebAssembly.Module.imports(mod);
  return {
    bytes: bytes.byteLength,
    functions: exports.filter((e) => e.kind === "function").map((e) => e.name).sort(),
    memories: exports.filter((e) => e.kind === "memory").map((e) => e.name).sort(),
    imports: imports.map((i) => `${i.module}.${i.name}`).sort(),
  };
}

function diff(a, b) {
  const missing = b.filter((x) => !a.includes(x));
  const extra = a.filter((x) => !b.includes(x));
  return { missing, extra };
}

export function verifyParity() {
  const lines = [];
  const wasmDts = readFileSync(wasmDtsPath, "utf8");
  const indexDts = readFileSync(indexDtsPath, "utf8");
  const pkg = JSON.parse(readFileSync(pkgPath, "utf8"));
  const fullDecl = declaredKeys(wasmDts, "CroakFullExports");
  const coreDecl = declaredKeys(wasmDts, "CroakCoreExports");
  const wasiDecl = declaredKeys(wasmDts, "CroakWasiSnapshotPreview1");

  const full = moduleShape(fullWasmPath);
  const core = moduleShape(coreWasmPath);
  const problems = [];

  lines.push(`Croak SDK export parity check (${pkg.version}, ABI 0x00010000)`);
  for (const [label, path, shape, decl] of [
    ["croak-full.wasm", fullWasmPath, full, fullDecl],
    ["croak.wasm", coreWasmPath, core, coreDecl],
  ]) {
    const declaredFunctions = decl.filter((n) => n !== "memory").sort();
    const declaredMemories = decl.filter((n) => n === "memory").sort();
    const fnDiff = diff(shape.functions, declaredFunctions);
    const memDiff = diff(shape.memories, declaredMemories);
    const ok = fnDiff.missing.length === 0 && fnDiff.extra.length === 0 &&
      memDiff.missing.length === 0 && memDiff.extra.length === 0;
    if (!ok) {
      problems.push(`${label}: missing in d.ts [${fnDiff.extra.join(", ")}], missing in wasm [${fnDiff.missing.join(", ")}], memory diff [${memDiff.missing.join(",")}/${memDiff.extra.join(",")}]`);
    }
    lines.push(`  ${label}: ${shape.functions.length} functions + ${shape.memories.length} memory | ` +
      `declared ${declaredFunctions.length} + ${declaredMemories.length} | ${shape.bytes} B | ${ok ? "OK" : "MISMATCH"}`);
  }

  const coreSubset = core.functions.every((n) => full.functions.includes(n));
  if (!coreSubset) problems.push("core exports are not a subset of full exports");
  lines.push(`  core ⊂ full: ${coreSubset ? "OK" : "FAIL"} (${core.functions.length} shared exports)`);

  const expectedCounts = { full: 35, core: 8 };
  if (full.functions.length !== expectedCounts.full || core.functions.length !== expectedCounts.core) {
    problems.push(`export count mismatch: full=${full.functions.length} (expected ${expectedCounts.full}), core=${core.functions.length} (expected ${expectedCounts.core})`);
  }


  let fullInstance;
  const wasi = {
    random_get(ptr, len) {
      randomFillSync(new Uint8Array(fullInstance.exports.memory.buffer, ptr, len));
      return 0;
    },
    clock_time_get(_clockId, _precision, outPtr) {
      new DataView(fullInstance.exports.memory.buffer)
        .setBigUint64(outPtr, BigInt(Date.now()) * 1000000n, true);
      return 0;
    },
  };
  fullInstance = new WebAssembly.Instance(new WebAssembly.Module(readFileSync(fullWasmPath)), {
    wasi_snapshot_preview1: wasi,
  });
  const exp = fullInstance.exports;
  const statsPtr = 65536;
  exp.croak_alloc_stats(statsPtr, 16);
  const cap = new DataView(exp.memory.buffer).getUint32(statsPtr + 12, true);
  const heapOk = cap === 20 * 1024 * 1024 && exp.memory.buffer.byteLength >= cap;
  if (!heapOk) problems.push(`heap capacity mismatch: alloc=${cap} B, memory=${exp.memory.buffer.byteLength} B (expected 20 MiB)`);
  lines.push(`  heap: ${cap} B (${(cap / (1024 * 1024)).toFixed(0)} MiB), memory=${exp.memory.buffer.byteLength} B | ${heapOk ? "OK" : "MISMATCH"}`);

  const derOk = existsSync(derBundlePath) && (() => {
    const der = readFileSync(derBundlePath);
    const derPtr = 131072;
    new Uint8Array(exp.memory.buffer, derPtr, der.length).set(der);
    const ctx = exp.croak_tls_ctx_new();
    const ok = ctx !== 0 && der.length > 20 && der.subarray(0, 4).toString("ascii") === "CRKD" &&
      exp.croak_tls_ctx_set_ca(ctx, derPtr, der.length) === 1;
    exp.croak_tls_ctx_free(ctx);
    return ok;
  })();
  if (!derOk) problems.push(`DER CA bundle missing or rejected: ${derBundlePath}`);
  lines.push(`  DER CA bundle: ${existsSync(derBundlePath) ? readFileSync(derBundlePath).byteLength : 0} B | ${derOk ? "OK" : "MISMATCH"}`);

  const expectedWasi = ["clock_time_get", "random_get"];
  const actualWasi = full.imports.map((s) => s.split(".").pop()).sort();
  const wasiOk = JSON.stringify(actualWasi) === JSON.stringify(expectedWasi) &&
    JSON.stringify([...wasiDecl].sort()) === JSON.stringify(expectedWasi) &&
    full.imports.every((s) => s.startsWith("wasi_snapshot_preview1.")) &&
    core.imports.length === 0;
  if (!wasiOk) problems.push(`WASI imports mismatch: wasm=[${full.imports}], d.ts=[${wasiDecl}], core=[${core.imports}]`);
  lines.push(`  WASI imports: full=[${full.imports.join(", ")}] core=[] declared=[${[...wasiDecl].sort().join(", ")}] | ${wasiOk ? "OK" : "MISMATCH"}`);

  const versionOk = pkg.version === "0.50.0-alpha" &&
    pkg.types === "./index.d.ts" &&
    pkg.croak?.abiVersion === "0x00010000" &&
    indexDts.includes("0.50.0-alpha") &&
    wasmDts.includes("0x00010000");
  if (!versionOk) problems.push("package/index.d.ts version or metadata mismatch");
  lines.push(`  package version: ${pkg.version} | types: ${pkg.types} | ABI: ${pkg.croak?.abiVersion} | ${versionOk ? "OK" : "MISMATCH"}`);

  const ok = problems.length === 0;
  lines.push(ok ? "PASS: all declared exports, WASI imports and metadata match the wasm binaries" :
    `FAIL:\n  ${problems.join("\n  ")}`);
  return { ok, output: lines.join("\n"), full, core };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const result = verifyParity();
  console.log(result.output);
  process.exitCode = result.ok ? 0 : 1;
}
