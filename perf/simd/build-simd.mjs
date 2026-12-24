
import { spawnSync } from "node:child_process";
import { mkdirSync, renameSync, statSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const dir = dirname(fileURLToPath(import.meta.url));
const zigEnv = spawnSync("zig", ["env"], { encoding: "utf8" });
if (zigEnv.status !== 0) throw new Error("zig env failed");
const z = (zigEnv.stdout.match(/lib_dir\s*=\s*"([^"]+)"/)?.[1] ?? "").replace(/\\/g, "/");
if (!z) throw new Error("could not read Zig lib_dir");

const exportsList = [
  "memory", "memcpy_fast", "memcmp_fast", "xorBuf", "crc32c", "crc32c_update",
  "croak_simd_available", "croak_simd_backend", "croak_simd_backend_name",
  "croak_simd_set_override", "croak_simd_selftest",
];

function run(cmd, args, shell = false) {
  const r = shell
    ? spawnSync(`${cmd} ${args}`, { cwd: dir, stdio: "inherit", shell: true })
    : spawnSync(cmd, args, { cwd: dir, stdio: "inherit" });
  if (r.status !== 0) throw new Error(`${cmd} failed (${r.status})`);
}

function compile(out, simd) {
  const args = [
    "c++", "-target", "wasm32-wasi-musl", "-Oz", "-nostdlib",
    "-std=c++17", "-fno-exceptions", "-fno-rtti",
    "-ffunction-sections", "-fdata-sections", "-DCROAK_SIMD_FREESTANDING=1",
    ...(simd ? ["-msimd128"] : []),
    `-isystem${z}/include`, `-isystem${z}/libcxx/include`, `-isystem${z}/libcxxabi/include`,
    `-isystem${z}/libc/include/wasm-wasi-musl`,
    `-isystem${z}/libc/include/generic-musl`, `-isystem${z}/libc/include/any-wasi-any`,
    "-Wl,--no-entry", "-Wl,--gc-sections", "-Wl,--export-memory", "-Wl,--strip-debug",
    ...exportsList.filter((e) => e !== "memory").map((e) => `-Wl,--export=${e}`),
    resolve(dir, "simd.cpp"), "-o", out,
  ];
  run("zig", args);
  return statSync(out).size;
}

function optimize(path) {
  const tmp = path.replace(/\.wasm$/, ".opt.wasm");
  const flags = ["-Oz", "--strip-debug", "--strip-producers",
                 "--enable-simd", "--enable-bulk-memory", "--enable-sign-ext",
                 "--enable-mutable-globals", "--enable-nontrapping-float-to-int"];
  let size = statSync(path).size;
  for (let pass = 0; pass < 4; ++pass) {
    run("wasm-opt", [...flags, path, "-o", tmp].join(" "), true);
    const next = statSync(tmp).size;
    renameSync(tmp, path);
    if (next >= size) break;
    size = next;
  }
  return statSync(path).size;
}

mkdirSync(resolve(dir, "build/scalar"), { recursive: true });
mkdirSync(resolve(dir, "dist"), { recursive: true });
const scalarRaw = resolve(dir, "build/scalar/croak-simd-scalar.wasm");
const simdRaw = resolve(dir, "dist/croak-simd.wasm");

const scalarLinked = compile(scalarRaw, false);
const simdLinked = compile(simdRaw, true);
const scalarSize = optimize(scalarRaw);
const simdSize = optimize(simdRaw);

console.log(`scalar build: ${scalarLinked} -> ${scalarSize} bytes`);
console.log(`SIMD128 build: ${simdLinked} -> ${simdSize} bytes (delta ${simdSize - scalarSize >= 0 ? "+" : ""}${simdSize - scalarSize} bytes)`);

run(process.execPath, [resolve(dir, "smoke.mjs")]);
