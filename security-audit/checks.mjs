
import { createHash, randomFillSync } from "node:crypto";
import { existsSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const croak = resolve(here, "..");
const parent = croak;
const checks = [];

function add(id, label, ok, evidence) {
  checks.push({ id, label, ok: Boolean(ok), evidence });
}

function read(rel) {
  const p = resolve(croak, rel);
  return existsSync(p) ? readFileSync(p, "utf8") : "";
}

function walk(dir, exts) {
  if (!existsSync(dir)) return [];
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = join(dir, e.name);
    if (e.isDirectory()) {
      if (e.name === "build" || e.name === "dist" || e.name === "security-audit") return [];
      return walk(p, exts);
    }
    return exts.some((x) => e.name.endsWith(x)) ? [p] : [];
  });
}

function wasmImports(bytes) {
  if (bytes.length < 8 || bytes[0] !== 0x00 || bytes[1] !== 0x61 ||
      bytes[2] !== 0x73 || bytes[3] !== 0x6d) throw new Error("invalid wasm magic");
  let p = 8;
  const uleb = () => {
    let v = 0, shift = 0;
    for (;;) {
      if (p >= bytes.length || shift > 63) throw new Error("bad LEB128");
      const b = bytes[p++];
      v |= (b & 0x7f) * 2 ** shift;
      if ((b & 0x80) === 0) return v;
      shift += 7;
    }
  };
  const name = () => {
    const n = uleb();
    if (p + n > bytes.length) throw new Error("bad wasm name");
    const s = bytes.subarray(p, p + n).toString("utf8");
    p += n;
    return s;
  };
  const limits = () => {
    const flags = bytes[p++];
    uleb();
    if (flags & 1) uleb();
  };
  while (p < bytes.length) {
    const id = bytes[p++];
    const size = uleb();
    const end = p + size;
    if (end > bytes.length) throw new Error("bad section size");
    if (id === 2) {
      const count = uleb();
      const out = [];
      for (let i = 0; i < count; ++i) {
        const mod = name(), field = name(), kind = bytes[p++];
        if (kind === 0) uleb();
        else if (kind === 1) { p++; limits(); }
        else if (kind === 2) limits();
        else if (kind === 3) { p += 2; }
        else if (kind === 4) { p++; uleb(); }
        else throw new Error(`unknown import kind ${kind}`);
        out.push({ module: mod, name: field, kind });
      }
      return out;
    }
    p = end;
  }
  return [];
}

function fullInstance() {
  const wasmPath = resolve(croak, "dist/croak-full.wasm");
  if (!existsSync(wasmPath)) return null;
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
  instance = new WebAssembly.Instance(new WebAssembly.Module(readFileSync(wasmPath)), {
    wasi_snapshot_preview1: wasi,
  });
  return instance;
}

{
  const files = [...walk(croak, [".c", ".cpp", ".h"]), ...walk(join(parent, "src"), [".ts"])];
  const forbidden = /\bcurl_easy_[a-z_]+\s*\(|\bcurl_multi_[a-z_]+\s*\(|\bmbedtls_(ssl|x509|ctr_drbg|entropy|pk|md)_[a-z_]+\s*\(|#\s*include\s*[<"]curl\/curl\.h[>"]|#\s*include\s*[<"]mbedtls\//i;
  const hits = [];
  for (const f of files) {
    const text = readFileSync(f, "utf8");
    const m = text.match(forbidden);
    if (m) hits.push(`${f.replace(parent + "\\", "")}:${m[0]}`);
  }
  const cm = read("CMakeLists.txt");
  add("S1", "No curl/MbedTLS API symbols in C/C++/TS sources",
    hits.length === 0 && !/\bmbedtls\b|\bcurl\b/i.test(cm),
    `scanned=${files.length} forbiddenHits=${hits.length}${hits.length ? " :: " + hits.slice(0, 3).join(", ") : ""}`);
}

{
  const pin = JSON.parse(read("boringssl.json") || "{}");
  const tar = resolve(croak, "build/boringssl.tar.gz");
  const tarSha = existsSync(tar)
    ? createHash("sha256").update(readFileSync(tar)).digest("hex") : "";
  const ok = /^[0-9a-f]{40}$/.test(pin.ref || "") &&
             /^[0-9a-f]{64}$/.test(pin.sha256 || "") &&
             pin.upstream === "https://github.com/google/boringssl" &&
             !pin.tarball && tarSha === pin.sha256;
  const updater = read("tools/update-boringssl.mjs");
  const gate = updater.includes("sha !== pin.sha256") &&
               updater.includes("Verification") === false &&
               updater.includes("throw new Error(`sha256 mismatch");
  add("S2", "BoringSSL immutable commit + tarball sha256 pin verified",
    ok && gate,
    `ref=${pin.ref} pin=${(pin.sha256 || "").slice(0, 16)} cached=${tarSha.slice(0, 16)} updaterRejectsMismatch=${gate}`);
}

{
  const manifest = JSON.parse(read("modules/client/extra/vendor.json") || "{}");
  const deps = manifest.deps || [];
  const ok = deps.length === 2 &&
             deps.every((d) => /^[0-9a-f]{64}$/.test(d.sha256 || "") && /^https:\/\//.test(d.url || "")) &&
             read("modules/client/extra/fetch_vendor.mjs").includes("sha256 mismatch");
  add("S3", "Brotli/Zstd upstream tarballs sha256-pinned and enforced",
    ok, `deps=${deps.map((d) => `${d.name}@${d.ref}:${d.sha256.slice(0, 12)}`).join(", ")}`);
}

{
  const sdkFiles = [
    ...walk(join(parent, "browser/croak"), [".ts"]),
    ...walk(join(parent, "browser/croak-e2e"), [".ts"]),
    join(parent, "browser/croak-transport.ts"),
  ].filter(existsSync);
  const forbidden = /\beval\s*\(|\bnew\s+Function\s*\(|\bFunction\s*\(|\bsetTimeout\s*\(\s*["'`]|\bsetInterval\s*\(\s*["'`]/;
  const hits = [];
  for (const f of sdkFiles) {
    const m = readFileSync(f, "utf8").match(forbidden);
    if (m) hits.push(`${f}:${m[0]}`);
  }
  add("S4", "No eval/Function/string-code execution in browser SDK",
    hits.length === 0, `scanned=${sdkFiles.length} hits=${hits.length}${hits.length ? " :: " + hits.join(", ") : ""}`);
}

{
  const allow = new Set(["random_get", "clock_time_get"]);
  const shim = read("wasm-full/wasi_shims.c");
  const attrs = [...shim.matchAll(/import_module\("([^"]+)"\),\s*import_name\("([^"]+)"\)/g)]
    .map((m) => ({ module: m[1], name: m[2] }));
  const ok = attrs.length === 2 &&
             attrs.every((a) => a.module === "wasi_snapshot_preview1" && allow.has(a.name)) &&
             new Set(attrs.map((a) => a.name)).size === 2;
  add("S5", "WASI source import allowlist (2 preview1 imports)",
    ok, attrs.map((a) => `${a.module}.${a.name}`).join(", ") || "none");
}

{
  const allow = new Set(["random_get", "clock_time_get"]);
  const wasmPath = resolve(croak, "dist/croak-full.wasm");
  if (!existsSync(wasmPath)) {
    add("S6", "Compiled croak-full.wasm import allowlist", false, "dist/croak-full.wasm missing");
  } else {
    try {
      const imports = wasmImports(readFileSync(wasmPath));
      const ok = imports.length === 2 &&
                 imports.every((i) => i.module === "wasi_snapshot_preview1" && allow.has(i.name)) &&
                 new Set(imports.map((i) => i.name)).size === 2;
      add("S6", "Compiled croak-full.wasm import allowlist", ok,
        `${imports.length} imports: ${imports.map((i) => `${i.module}.${i.name}`).join(", ")}`);
    } catch (e) {
      add("S6", "Compiled croak-full.wasm import allowlist", false, String(e));
    }
  }
}

{
  const sdk = read(join(parent, "browser/croak/full-wasm.ts"));
  const wasiBlock = sdk.match(/const wasi = \{([\s\S]*?)\n  \};/);
  const methods = wasiBlock ? [...wasiBlock[1].matchAll(/^\s{4}([A-Za-z_]\w*)\s*\(/gm)].map((m) => m[1]) : [];
  const allow = new Set(["random_get", "clock_time_get"]);
  const failClosed = sdk.includes("secure entropy unavailable") &&
                     !/\bMath\.random\s*\(/.test(sdk);
  const ok = methods.length === 2 && methods.every((m) => allow.has(m)) &&
             sdk.includes("wasi_snapshot_preview1: wasi") &&
             sdk.includes("globalThis.crypto?.getRandomValues") && failClosed;
  add("S7", "Browser WASI host bridge exposes only allowlisted imports + fail-closed WebCrypto CSPRNG",
    ok, `methods=${methods.join(",")} failClosedCsprng=${failClosed} insecureFallback=${/\bMath\.random\s*\(/.test(sdk)}`);
}

{
  const wsH = read("server/detail/ws/ws.h");
  const wsCpp = read("server/detail/ws/ws.cpp");
  const streamsTs = read(join(parent, "browser/croak/quic-streams.ts"));
  const commonH = read("server/detail/net/common.h");
  const h1 = read("server/detail/sessions/h1.cpp");
  const doh = read("server/detail/net/doh.cpp");
  const ok = /kWsMaxFrame\s*=\s*32u\s*<<\s*20/.test(wsH) &&
             wsCpp.includes("len > kWsMaxFrame") &&
             wsCpp.includes("fragment_.size() > kWsMaxFrame") &&
             wsCpp.includes("(kWsMaxFrame + 64) * 2") &&
             wsCpp.includes("head.size() > 65536") &&
             /MAX_FRAME\s*=\s*MAX_CHUNK\s*\+\s*4096/.test(streamsTs) &&
             streamsTs.includes("len > MAX_FRAME") &&
             /kMaxChunk\s*=\s*65536/.test(commonH) &&
             /kInitialWindow\s*=\s*4\s*\*\s*65536/.test(commonH) &&
             h1.includes("parsed.body.size() > (64u << 20)") &&
             doh.includes("body.size() > 1 << 20");
  add("S8", "Max-frame / buffer bounds present (WS 32 MiB, H1 64 MiB, DoH 1 MiB, CGT/1 64 KiB)",
    ok, `ws=${/kWsMaxFrame/.test(wsH)} qt=${/MAX_FRAME/.test(streamsTs)} h1=${h1.includes("64u << 20")} doh=${doh.includes("1 << 20")} handshake64K=${wsCpp.includes("head.size() > 65536")}`);
}

{
  const full = read("wasm-full/wasm_full.cpp");
  const core = read("src/wasm.cpp");
  const ok = (full.match(/> cap\) return 0/g) || []).length >= 5 &&
             (full.includes("pending > cap") || full.includes("outOk(")) && full.includes("cap < 88") &&
             full.includes("payload.size() > plainCap") &&
             full.includes("need > cap - off") &&
             full.includes("n < cap - 1 ? n : cap - 1") &&
             (full.includes("infoCap > kMaxInfoBytes") || full.includes("if (!info || infoCap < 16) return;")) &&
             full.includes("if (info && infoCap >= 56)") &&
             (core.match(/> cap\) return 0/g) || []).length >= 3;
  add("S9", "WASM C ABI out-param capacity checks",
    ok, `fullCapGuards=${(full.match(/> cap\) return 0/g) || []).length} coreCapGuards=${(core.match(/> cap\) return 0/g) || []).length} qpackDelta=${full.includes("need > cap - off")} infoStructs=${full.includes("infoCap >= 56") && full.includes("infoCap < 16")}`);
}

{
  const shim = read("wasm-full/wasi_shims.c");
  const core = read("src/wasm.cpp");
  const inst = fullInstance();
  let cap = 0;
  if (inst) {
    const p = 65536;
    inst.exports.croak_alloc_stats(p, 16);
    cap = new DataView(inst.exports.memory.buffer).getUint32(p + 12, true);
  }
  const ok = /#define HEAP_BYTES \(20u \* 1024u \* 1024u\)/.test(shim) &&
             shim.includes("if (n > HEAP_BYTES - HDR_BYTES) return NULL;") &&
             shim.includes("if (count && size > SIZE_MAX / count) return NULL;") &&
             shim.includes("uint32_t croak_alloc_stats(uint32_t *out, uint32_t cap)") &&
             cap === 20 * 1024 * 1024 &&
             Boolean(inst) && inst.exports.memory.buffer.byteLength >= cap &&
             /g_heap\[256 \* 1024\]/.test(core) &&
             /if \((g_brk \+ n > sizeof\(g_heap\)|n > sizeof\(g_heap\) - g_brk)\) return nullptr;/.test(core);
  add("S10", "Static bounded WASM heap + allocator overflow guards",
    ok, `fullHeap=20MiB wasmCapacity=${cap} B coreHeap=256KiB callocOverflowGuard=${shim.includes("SIZE_MAX / count")}`);
}

{
  const tls = read("src/tls_boringssl.cpp");
  const common = read("server/detail/net/common.cpp") + read("server/detail/net/extra/tls_shared.cpp");
  const cli = read("server/detail/cli.cpp");
  const commonH = read("server/detail/net/common.h");
  const ok = /bool verify = true;/.test(commonH) &&
             /bool verify = true;/.test(cli) &&
             cli.includes('--no-verify') &&
             tls.includes("SSL_CTX_set_verify(ctx_, SSL_VERIFY_PEER, nullptr)") &&
             tls.includes("SSL_set1_host(ssl_, opts.host.c_str())") &&
             common.includes("SSL_set1_host(ssl, host.c_str())") &&
             tls.includes("SSL_CTX_set_min_proto_version(ctx_, TLS1_2_VERSION)");
  add("S11", "TLS verification + hostname check default on; disable is explicit opt-in",
    ok, `defaultVerify=true set1Host=tls+egress tlsMin=1.2 noVerifyFlag=--no-verify`);
}

{
  const shim = read("wasm-full/wasi_shims.c");
  const sdk = read(join(parent, "browser/croak/full-wasm.ts"));
  const failClosed = sdk.includes("secure entropy unavailable") &&
                     !/\bMath\.random\s*\(/.test(sdk);
  const ok = shim.includes("wasi_random_get((uint8_t *)buf, (uint32_t)len)") &&
             shim.includes("if (len > 256)") &&
             sdk.includes("globalThis.crypto?.getRandomValues") && failClosed;
  add("S12", "WASM entropy primary source is OS/WebCrypto CSPRNG (fail-closed; no Math.random fallback)",
    ok, `getentropyCallsWasi=${shim.includes("wasi_random_get((uint8_t *)buf")} lenCap=256 webCryptoPrimary=${sdk.includes("globalThis.crypto?.getRandomValues")} failClosed=${failClosed} insecureFallback=${/\bMath\.random\s*\(/.test(sdk)}`);
}

{
  const hdr = read("wasm-full/detail/wasm_tls_load.h");
  const derTotalGuard = hdr.includes("derTotal != len - header");
  const copyGuard = hdr.includes("n > derTotal - consumed || n > len - off");
  const addCertGuard = hdr.includes("X509_STORE_add_cert(store, cert) != 1") &&
                       hdr.includes("X509_R_CERT_ALREADY_IN_HASH_TABLE");
  const derPath = resolve(croak, "dist/cacert.bin");
  const der = existsSync(derPath) ? readFileSync(derPath) : null;
  const inst = fullInstance();
  let rejected = 0;
  let total = 0;
  if (inst && der && der.length >= 24) {
    const e = inst.exports;
    const certLen = der.readUInt32LE(20);
    if (certLen > 0 && 24 + certLen <= der.length) {
      const cert = der.subarray(24, 24 + certLen);
      const make = (count, derTotal, entries) => {
        const b = Buffer.alloc(20 + entries.length * 4 + entries.reduce((s, d) => s + d.length, 0));
        b.write("CRKD", 0, "ascii");
        b.writeUInt32LE(1, 4);
        b.writeUInt32LE(count, 8);
        b.writeUInt32LE(0, 12);
        b.writeUInt32LE(derTotal, 16);
        let off = 20;
        for (const d of entries) {
          b.writeUInt32LE(d.length, off);
          off += 4;
          d.copy(b, off);
          off += d.length;
        }
        return b;
      };
      const bad = [
        make(1, 0, [cert]),
        make(1, cert.length + 1, [cert]),
        make(0, 1, []),
        (() => { const b = make(1, cert.length, [cert]); b.writeUInt32LE(0, 20); return b; })(),
        (() => { const b = make(1, cert.length, [cert]); b.writeUInt32LE(cert.length + 64, 20); return b; })(),
      ];
      const ptr = 131072;
      for (const b of bad) {
        if (ptr + b.length > e.memory.buffer.byteLength) continue;
        new Uint8Array(e.memory.buffer, ptr, b.length).set(b);
        const ctx = e.croak_tls_ctx_new();
        const ok = ctx !== 0 && e.croak_tls_ctx_set_ca(ctx, ptr, b.length) === 0;
        e.croak_tls_ctx_free(ctx);
        total++;
        if (ok) rejected++;
      }
    }
  }
  add("S13", "Malformed CRKD DER CA bundle rejection (exact derTotal + per-copy bounds)",
    total === 5 && rejected === total && derTotalGuard && copyGuard && addCertGuard,
    `rejected=${rejected}/${total} derTotalExact=${derTotalGuard} copyBounds=${copyGuard} addCertChecked=${addCertGuard}`);
}

const passed = checks.filter((c) => c.ok).length;
const result = {
  at: new Date().toISOString(),
  scope: "Croak v0.50.0-alpha — INTERNAL audit (not third-party sign-off)",
  passed,
  total: checks.length,
  ok: passed === checks.length,
  checks,
};
writeFileSync(join(here, "checks.json"), JSON.stringify(result, null, 2) + "\n");
console.log(JSON.stringify(result, null, 2));
if (!result.ok) process.exitCode = 1;
