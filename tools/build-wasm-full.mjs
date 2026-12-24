
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const rootFile = resolve(root, "build/vendor/boringssl-root.txt");
const vendor = existsSync(rootFile) ? readFileSync(rootFile, "utf8").trim()
                                   : resolve(root, "build/vendor/boringssl-main");
const sslBuild = resolve(root, "build/wasm-full-boringssl");
const wrappers = resolve(root, "build/wasm-full-wrappers");
const outWasm = resolve(root, "dist/croak-full.wasm");
const caPem = resolve(root, "dist/cacert.pem");
const caBin = resolve(root, "dist/cacert.bin");
if (existsSync(caPem)) {
  const { buildCaBundle } = await import("./build/build-ca-bundle.mjs");
  const bundle = buildCaBundle(readFileSync(caPem, "utf8"), caBin);
  console.log(`dist/cacert.bin: ${bundle.length} B (${bundle.readUInt32LE(8)} DER certs)`);
}
const zigEnv = spawnSync("zig", ["env"], { encoding: "utf8" }).stdout;
const z = (zigEnv.match(/lib_dir\s*=\s*"([^"]+)"/)?.[1] ?? "").replace(/\\/g, "/");
if (!z) throw new Error("could not read Zig lib_dir");

function run(cmd, args, shell = false) {
  const r = spawnSync(cmd, args, { stdio: "inherit", shell });
  if (r.status !== 0) throw new Error(`${cmd} failed (${r.status})`);
}

function zigExe() {
  const r = spawnSync("where.exe", ["zig"], { encoding: "utf8" });
  const p = r.stdout?.split(/\r?\n/).find((l) => l.toLowerCase().endsWith("zig.exe"));
  return p ? `"${p.trim()}"` : "zig";
}

const exe = zigExe();
mkdirSync(wrappers, { recursive: true });
mkdirSync(dirname(outWasm), { recursive: true });
for (const [name, args] of [
  ["cc", "cc -target wasm32-wasi-musl"],
  ["cxx", "c++ -target wasm32-wasi-musl"],
  ["ar", "ar"],
  ["ranlib", "ranlib"],
]) {
  writeFileSync(resolve(wrappers, `${name}.cmd`), `@echo off\r\n${exe} ${args} %*\r\n`);
}

const commonFlags = [
  "-DOPENSSL_NO_THREADS_CORRUPT_MEMORY_AND_LEAK_SECRETS_IF_THREADED=1",
  "-DOPENSSL_NO_SOCK=1", "-DOPENSSL_NO_POSIX_IO=1", "-DOPENSSL_NO_FILESYSTEM=1",
  "-DOPENSSL_NO_DSA=1", "-DOPENSSL_SMALL=1", "-Oz", "-mbulk-memory",
  "-mllvm", "-inline-threshold=0",
  "-fmerge-all-constants",
  "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
  "-fno-math-errno", "-ffinite-math-only", "-fno-ident", "-fomit-frame-pointer",
].join(" ");
const cxxFlags = commonFlags +
  " -fno-exceptions -fno-rtti -fno-threadsafe-statics -fvisibility-inlines-hidden";
const compactFlags = [
  "-mllvm", "-inline-threshold=0", "-fmerge-all-constants",
  "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
  "-fno-math-errno", "-ffinite-math-only", "-fno-ident", "-fomit-frame-pointer",
  "-fno-threadsafe-statics", "-fvisibility-inlines-hidden",
];
const cacheFile = resolve(sslBuild, "CMakeCache.txt");
if (existsSync(cacheFile)) {
  const cached = readFileSync(cacheFile, "utf8").match(/^CMAKE_HOME_DIRECTORY:INTERNAL=(.+)$/m)?.[1];
  const norm = (s) => s.replace(/\\/g, "/").replace(/\/+$/, "").toLowerCase();
  if (!cached || norm(cached) !== norm(vendor)) {
    console.log("WASM BoringSSL source changed; clearing stale CMake cache");
    rmSync(sslBuild, { recursive: true, force: true });
  }
}
run("cmake", [
  "-S", vendor, "-B", sslBuild, "-G", "Ninja",
  "-DCMAKE_TOOLCHAIN_FILE=" + resolve(root, "wasm-full/zig-wasi.cmake"),
  "-DCROAK_ZIG_WRAPPERS=" + wrappers,
  "-DCMAKE_BUILD_TYPE=MinSizeRel",
  "-DOPENSSL_NO_ASM=ON", "-DBUILD_SHARED_LIBS=OFF", "-DBUILD_TESTING=OFF",
  "-DCMAKE_C_FLAGS=" + commonFlags,
  "-DCMAKE_CXX_FLAGS=" + cxxFlags,

  "-DCMAKE_C_FLAGS_MINSIZEREL=-Oz -DNDEBUG",
  "-DCMAKE_CXX_FLAGS_MINSIZEREL=-Oz -DNDEBUG",
]);
run("ninja", ["-C", sslBuild, "ssl", "crypto"]);

const exports = [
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
  "croak_qpack_encoder_stream", "croak_qpack_decode",
  "croak_alloc_stats",
  "croak_quic_varint", "croak_h3_frame", "croak_qpack_request",
  "croak_mux_open", "croak_mux_close", "croak_mux_take_credit", "croak_mux_grant_credit",
];
const args = [
  "c++", "-target", "wasm32-wasi-musl", "-Oz", "-mbulk-memory", "-nostdlib",
  "-fno-exceptions", "-fno-rtti", "-ffunction-sections", "-fdata-sections",
  "-flto=thin", ...compactFlags,
  "-D_LIBCPP_ABI_NAMESPACE=__1", "-D_LIBCPP_HAS_THREADS=0", "-D_LIBCPP_HAS_MUSL_LIBC=1",
  "-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_NONE",
  "-D_LIBCPP_ASSERTION_SEMANTIC_DEFAULT=_LIBCPP_ASSERTION_SEMANTIC_IGNORE",
  "-D_LIBCPP_HAS_FILESYSTEM=0", "-D_LIBCPP_STDDEF_H=1",
  `-isystem${z}/include`, `-isystem${z}/libcxx/include`, `-isystem${z}/libcxxabi/include`,
  `-isystem${z}/libc/include/wasm-wasi-musl`,
  `-isystem${z}/libc/include/generic-musl`, `-isystem${z}/libc/include/any-wasi-any`,
  `-I${root}/include`, `-I${root}`, `-I${root}/wasm-full`, `-I${root}/modules/h3`, `-I${vendor}/include`,
  "-Wl,--no-entry", "-Wl,--gc-sections", "-Wl,--export-memory", "-Wl,--strip-debug",
  ...exports.map((e) => `-Wl,--export=${e}`),
  resolve(root, "wasm-full/wasi_shims.c"),
  resolve(root, "wasm-full/wasm_full.cpp"),
  resolve(root, "src/http.cpp"),
  resolve(root, "src/quic.cpp"),
  resolve(root, "src/tls_boringssl.cpp"),
  resolve(root, "src/engine.cpp"),
  resolve(root, "modules/quic/quic_packet_crypto.cpp"),
  resolve(root, "modules/h3/qpack/qpack_codec.cpp"),
  resolve(root, "modules/h3/qpack/qpack_table.cpp"),
  resolve(root, "modules/h3/qpack/huffman.cpp"),
  resolve(sslBuild, "libssl.a"),
  resolve(sslBuild, "libcrypto.a"),
  "-o", outWasm,
];
run("zig", args);
const linkedSize = statSync(outWasm).size;

const directWasmOpt = process.env.APPDATA
  ? resolve(process.env.APPDATA, "npm/node_modules/wasm-opt/bin/wasm-opt.exe")
  : "";
const useDirectWasmOpt = existsSync(directWasmOpt);
const optCmd = useDirectWasmOpt ? directWasmOpt : "wasm-opt";
const optCheck = spawnSync(optCmd, ["--version"], { encoding: "utf8", shell: !useDirectWasmOpt });
if (optCheck.status === 0) {
  const tmp = outWasm.replace(/\.wasm$/, ".opt.wasm");
  const optFlags = [
    "-Oz", "--strip-debug", "--strip-producers", "--strip-target-features",
    "--enable-bulk-memory", "--enable-simd", "--enable-sign-ext",
    "--enable-mutable-globals", "--enable-nontrapping-float-to-int",
    "-Oz", "--low-memory-unused", "--optimize-instructions", "-Oz",
  ];
  let size = linkedSize;
  for (let pass = 0; pass < 4; ++pass) {
    run(optCmd, [...optFlags, outWasm, "-o", tmp], !useDirectWasmOpt);
    const next = statSync(tmp).size;
    renameSync(tmp, outWasm);
    if (next >= size) break;
    size = next;
  }
  console.log(`croak-full.wasm: ${linkedSize} -> ${statSync(outWasm).size} bytes ` +
              `(wasm-opt -Oz --low-memory-unused, ${exports.length} exports)`);
} else {
  console.log(`croak-full.wasm: ${linkedSize} bytes (${exports.length} exports, wasm-opt unavailable)`);
}
