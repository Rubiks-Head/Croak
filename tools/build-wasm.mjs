
import { spawnSync } from "node:child_process";
import { mkdirSync, statSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const envOut = spawnSync("zig", ["env"], { encoding: "utf8" }).stdout;
const z = (envOut.match(/lib_dir\s*=\s*"([^"]+)"/)?.[1] ?? "").replace(/\\/g, "/");
if (!z) throw new Error("could not read Zig lib_dir");

const exports = [
  "croak_version", "croak_quic_varint", "croak_h3_frame", "croak_qpack_request",
  "croak_mux_open", "croak_mux_close", "croak_mux_take_credit", "croak_mux_grant_credit",
];
const args = [
  "c++", "-target", "wasm32-wasi-musl", "-O2", "-nostdlib",
  "-fno-exceptions", "-fno-rtti", "-ffunction-sections", "-fdata-sections",
  "-D_LIBCPP_ABI_VERSION=1", "-D_LIBCPP_HAS_THREADS=0", "-D_LIBCPP_HAS_MUSL_LIBC=1",
  "-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_NONE",
  "-D_LIBCPP_ASSERTION_SEMANTIC_DEFAULT=_LIBCPP_ASSERTION_SEMANTIC_IGNORE",
  "-D_LIBCPP_HAS_FILESYSTEM=0", "-D_LIBCPP_STDDEF_H=1", "-DCROAK_WASM_FREESTANDING=1",
  `-isystem${z}/include`, `-isystem${z}/libcxx/include`, `-isystem${z}/libcxxabi/include`,
  `-isystem${z}/libc/include/wasm-wasi-musl`,
  `-isystem${z}/libc/include/generic-musl`, `-isystem${z}/libc/include/any-wasi-any`,
  `-I${root}/include`, "-Wl,--no-entry", "-Wl,--gc-sections", "-Wl,--export-memory",
  ...exports.map((e) => `-Wl,--export=${e}`),
  `${root}/src/wasm.cpp`, `${root}/src/quic.cpp`,
  "-o", `${root}/dist/croak.wasm`,
];
mkdirSync(`${root}/dist`, { recursive: true });
const r = spawnSync("zig", args, { stdio: "inherit" });
if (r.status !== 0) process.exit(r.status ?? 1);
console.log(`croak.wasm: ${statSync(`${root}/dist/croak.wasm`).size} bytes`);
