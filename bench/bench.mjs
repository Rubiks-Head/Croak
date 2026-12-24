
import { spawnSync } from "node:child_process";
import {
  createHash, randomFillSync,
} from "node:crypto";
import {
  existsSync, mkdirSync, readFileSync, statSync, writeFileSync,
} from "node:fs";
import { cpus, homedir, release, tmpdir } from "node:os";
import { basename, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { brotliCompressSync, gzipSync } from "node:zlib";

const BENCH = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(BENCH, "..");
const VENDOR = resolve(BENCH, "vendor");
const TARBALL = resolve(VENDOR, "libcurl.js-0.7.5.tgz");
const LIBCURL_VERSION = "0.7.5";
const TARBALL_URL = "https://registry.npmjs.org/libcurl.js/-/libcurl.js-0.7.5.tgz";
const TARBALL_SHA256 = "6c3b43241ef36571cee908d31992d5eca4e44663628d4e8437680725399e23bc";
const DEMO_DIR = resolve(process.env.TEMP ?? tmpdir(), "opencode", "sj-demo");
const RELAY_EXE = resolve(ROOT, "server/build/croak_relay_test.exe");
const ITERATIONS = 100;
const ALLOC_CYCLES = 200;
const RELAY_RUNS = 3;

const sha256 = (buf) => createHash("sha256").update(buf).digest("hex");
const gitignored = (p) => p.replace(/\\/g, "/");

async function ensureVendor() {
  const target = resolve(VENDOR, "package/libcurl_full.js");
  if (existsSync(target)) return { downloaded: false, tarballSha256: sha256(readFileSync(TARBALL)) };
  mkdirSync(VENDOR, { recursive: true });
  const res = await fetch(TARBALL_URL);
  if (!res.ok) throw new Error(`libcurl.js tarball fetch failed: HTTP ${res.status}`);
  const buf = Buffer.from(await res.arrayBuffer());
  const digest = sha256(buf);
  if (digest !== TARBALL_SHA256) throw new Error(`tarball SHA-256 mismatch: ${digest}`);
  writeFileSync(TARBALL, buf);
  const tar = spawnSync("tar", ["-xzf", TARBALL, "-C", VENDOR,
    "package/libcurl_full.js", "package/libcurl.js", "package/libcurl.wasm", "package/package.json"],
  { encoding: "utf8" });
  if (tar.status !== 0) throw new Error(`tar extraction failed: ${tar.stderr}`);
  return { downloaded: true, tarballSha256: digest };
}

function artifact(path, label, role) {
  if (!existsSync(path)) return { label, role, path: gitignored(path), present: false };
  const buf = readFileSync(path);
  return {
    label, role, path: gitignored(path), present: true,
    bytes: buf.length,
    gzipBytes: gzipSync(buf).length,
    brotliBytes: brotliCompressSync(buf).length,
    sha256: sha256(buf),
  };
}

function percentile(sorted, p) {
  const k = (sorted.length - 1) * p;
  const f = Math.floor(k), c = Math.ceil(k);
  return f === c ? sorted[f] : sorted[f] + (sorted[c] - sorted[f]) * (k - f);
}

function summarize(samples) {
  const s = [...samples].sort((a, b) => a - b);
  const mean = s.reduce((a, b) => a + b, 0) / s.length;
  const variance = s.reduce((a, b) => a + (b - mean) ** 2, 0) / (s.length - 1);
  const round = (v) => Math.round(v * 1000) / 1000;
  return {
    iterations: s.length,
    meanMs: round(mean), p50Ms: round(percentile(s, 0.5)),
    p95Ms: round(percentile(s, 0.95)),
    minMs: round(s[0]), maxMs: round(s[s.length - 1]),
    stddevMs: round(Math.sqrt(variance)),
  };
}

const wasiFor = (instanceRef) => ({
  random_get(ptr, len) {
    randomFillSync(new Uint8Array(instanceRef.value.exports.memory.buffer, ptr, len));
    return 0;
  },
  clock_time_get(_id, _precision, outPtr) {
    new DataView(instanceRef.value.exports.memory.buffer)
      .setBigUint64(outPtr, BigInt(Date.now()) * 1000000n, true);
    return 0;
  },
});

async function measureWasm(bytes) {

  const compiled = new WebAssembly.Module(bytes);
  const ref = { value: null };
  const imports = { wasi_snapshot_preview1: wasiFor(ref) };
  const instantiateCompiledMs = [];
  for (let i = 0; i < ITERATIONS; i++) {
    const t = performance.now();
    ref.value = new WebAssembly.Instance(compiled, imports);
    instantiateCompiledMs.push(performance.now() - t);
  }
  const instantiateFromBytesMs = [];
  for (let i = 0; i < ITERATIONS; i++) {
    const t = performance.now();
    const { instance } = await WebAssembly.instantiate(bytes, imports);
    ref.value = instance;
    instantiateFromBytesMs.push(performance.now() - t);
  }
  ({ instance: ref.value } = await WebAssembly.instantiate(bytes, imports));
  const e = ref.value.exports;
  const enc = new TextEncoder();
  const hostPtr = 65536;
  const alpnPtr = hostPtr + 64;
  const outPtr = hostPtr + 128;
  new Uint8Array(e.memory.buffer, hostPtr, 11).set(enc.encode("example.com"));
  new Uint8Array(e.memory.buffer, alpnPtr, 11).set(enc.encode("h2,http/1.1"));
  const hello = (ctx) => e.croak_tls_client_hello(ctx, hostPtr, alpnPtr, outPtr, 8192);
  for (let i = 0; i < 10; i++) {
    const ctx = e.croak_tls_ctx_new();
    if (hello(ctx) <= 50) throw new Error("ClientHello smoke check failed");
    e.croak_tls_ctx_free(ctx);
  }
  const clientHelloMs = [];
  let helloLen = 0;
  for (let i = 0; i < ITERATIONS; i++) {
    const t = performance.now();
    const ctx = e.croak_tls_ctx_new();
    helloLen = hello(ctx);
    e.croak_tls_ctx_free(ctx);
    clientHelloMs.push(performance.now() - t);
  }
  return {
    wasiImports: WebAssembly.Module.imports(compiled).map((i) => i.name),
    exports: Object.keys(e).length - 1,
    clientHelloBytes: helloLen,
    instantiateFromBytes: summarize(instantiateFromBytesMs),
    instantiateCompiled: summarize(instantiateCompiledMs),
    tlsClientHello: summarize(clientHelloMs),
  };
}

async function measureAllocator(bytes) {
  const ref = { value: null };
  ({ instance: ref.value } = await WebAssembly.instantiate(bytes, { wasi_snapshot_preview1: wasiFor(ref) }));
  const e = ref.value.exports;
  const enc = new TextEncoder();
  const hostPtr = 65536;
  const alpnPtr = hostPtr + 64;
  const chPtr = hostPtr + 128;
  const statsPtr = chPtr + 8192;
  new Uint8Array(e.memory.buffer, hostPtr, 11).set(enc.encode("example.com"));
  new Uint8Array(e.memory.buffer, alpnPtr, 11).set(enc.encode("h2,http/1.1"));
  const stats = () => {
    e.croak_alloc_stats(statsPtr, 4);
    const d = new DataView(e.memory.buffer);
    return {
      used: d.getUint32(statsPtr, true), free: d.getUint32(statsPtr + 4, true),
      brk: d.getUint32(statsPtr + 8, true), capacity: d.getUint32(statsPtr + 12, true),
    };
  };
  const trace = [];
  const checks = { accountingConsistent: true, brkBoundedDuring: true, freeListNonEmpty: true, usedBoundedDuring: true };
  const sampleAt = new Set([0, 1, 9, 49, 99, ALLOC_CYCLES - 1]);
  for (let i = 0; i < ALLOC_CYCLES; i++) {
    const ctx = e.croak_tls_ctx_new();
    if (ctx === 0 || e.croak_tls_client_hello(ctx, hostPtr, alpnPtr, chPtr, 8192) <= 50) {
      throw new Error(`allocator cycle ${i}: ClientHello failed`);
    }
    e.croak_tls_ctx_free(ctx);
    if (sampleAt.has(i)) {
      const s = stats();
      trace.push({ cycle: i, ...s });
      if (s.used + s.free !== s.brk) checks.accountingConsistent = false;
      if (s.brk >= 1024 * 1024) checks.brkBoundedDuring = false;
      if (s.free <= 0) checks.freeListNonEmpty = false;
      if (s.used >= 256 * 1024) checks.usedBoundedDuring = false;
    }
  }
  const final = stats();
  checks.capacity20MiB = final.capacity === 20 * 1024 * 1024;
  checks.finalBrkUnder256KiB = final.brk < 256 * 1024;
  checks.finalUsedUnder128KiB = final.used < 128 * 1024;
  return {
    cycles: ALLOC_CYCLES,
    capacityBytes: final.capacity,
    initial: trace[0], final, trace, checks,
    passed: Object.values(checks).every(Boolean),
  };
}

function measureRelay() {
  if (!existsSync(RELAY_EXE)) return { present: false, runs: [] };
  const runs = [];
  for (let i = 0; i < RELAY_RUNS * 2 && runs.filter((r) => r.reqPerSec !== null).length < RELAY_RUNS; i++) {
    const r = spawnSync(RELAY_EXE, [], { encoding: "utf8", timeout: 30000 });
    const out = (r.stdout ?? "") + (r.stderr ?? "");
    const m = out.match(/native C\+\+ throughput:\s*(\d+)\s+H2 GETs in\s*([\d.]+)s\s*\(([\d.]+) req\/s\)/);
    const res = out.match(/RESULT\s+(\d+)\/(\d+) checks passed/);
    const fail = out.match(/FAIL \[(\d+)\] ([^\r\n]*)/);
    runs.push({
      attempt: i + 1, timedOut: Boolean(r.error),
      exitCode: r.status,
      checksPassed: res ? Number(res[1]) : null,
      checksTotal: res ? Number(res[2]) : null,
      failingCheck: fail ? fail[0] : null,
      getCount: m ? Number(m[1]) : null,
      elapsedS: m ? Number(m[2]) : null,
      reqPerSec: m ? Number(m[3]) : null,
    });
  }
  const rps = runs.map((r) => r.reqPerSec).filter((x) => typeof x === "number");
  const mean = rps.length ? rps.reduce((a, b) => a + b, 0) / rps.length : null;
  const sorted = [...rps].sort((a, b) => a - b);
  return {
    present: true, exe: gitignored(RELAY_EXE),
    workload: "croak_relay_test.exe internal check #11: 40 sequential HTTPS/ALPN h2 GETs over one CGT/1 WebSocket + local BoringSSL TLS 1.3 loopback upstream",
    note: "Up to 6 attempts to obtain 3 completed throughput samples; timed-out/incomplete attempts are recorded.",
    runs,
    meanReqPerSec: mean === null ? null : Math.round(mean * 1000) / 1000,
    medianReqPerSec: sorted.length ? Math.round(percentile(sorted, 0.5) * 1000) / 1000 : null,
  };
}

const t0 = performance.now();
const vendorInfo = await ensureVendor();
const artifacts = [
  artifact(resolve(ROOT, "dist/croak.wasm"), "croak.wasm", "Croak core WASM (8 exports, no libc)"),
  artifact(resolve(ROOT, "dist/croak-full.wasm"), "croak-full.wasm", "Croak full WASM with upstream BoringSSL + E2E TLS (35 exports)"),
  artifact(resolve(VENDOR, "package/libcurl_full.js"), "libcurl_full.js", "libcurl.js 0.7.5 bundled JS + embedded MbedTLS WASM"),
  artifact(resolve(VENDOR, "package/libcurl.wasm"), "libcurl.wasm", "libcurl.js 0.7.5 standalone WASM"),
  artifact(resolve(VENDOR, "package/libcurl.js"), "libcurl.js", "libcurl.js 0.7.5 unbundled ESM loader"),
  artifact(resolve(DEMO_DIR, "public/global/croak-transport.mjs"), "croak-transport.mjs", "Scramjet CroakTransport browser bundle (built by harness/croak-accept.mjs)"),
  artifact(resolve(DEMO_DIR, "public/global/croak-quic.mjs"), "croak-quic.mjs", "Scramjet CroakQuicTransport browser bundle"),
  artifact(resolve(DEMO_DIR, "node_modules/@mercuryworkshop/libcurl-transport/dist/index.mjs"),
    "libcurl-transport index.mjs", "Scramjet @mercuryworkshop/libcurl-transport ESM bundle"),
];
const byLabel = (label) => artifacts.find((a) => a.label === label);
const pair = (croakLabels, libcurlLabels) => {
  const xs = croakLabels.map(byLabel), ys = libcurlLabels.map(byLabel);
  if ([...xs, ...ys].some((a) => !a?.present)) return null;
  const sum = (k) => {
    const x = xs.reduce((n, a) => n + a[k], 0), y = ys.reduce((n, a) => n + a[k], 0);
    return { croakBytes: x, libcurlBytes: y, savedBytes: y - x,
      croakPercentOfLibcurl: Math.round((x / y) * 10000) / 100 };
  };
  return {
    croakComponents: croakLabels, libcurlComponents: libcurlLabels,
    raw: sum("bytes"), gzip: sum("gzipBytes"), brotli: sum("brotliBytes"),
  };
};

const fullBytes = readFileSync(resolve(ROOT, "dist/croak-full.wasm"));
const wasm = await measureWasm(fullBytes);
const allocator = await measureAllocator(fullBytes);
const relay = measureRelay();
const cpu = spawnSync("powershell", ["-NoProfile", "-Command",
  "(Get-CimInstance Win32_Processor | Select-Object -First 1).Name"], { encoding: "utf8" });
const ram = spawnSync("powershell", ["-NoProfile", "-Command",
  "[math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory/1GB,2)"], { encoding: "utf8" });

const report = {
  title: "Croak v0.50.0-alpha vs libcurl.js 0.7.5 comparative benchmark",
  at: new Date().toISOString(),
  environment: {
    node: process.version, platform: process.platform, arch: process.arch,
    osRelease: release(),
    cpu: cpu.status === 0 ? cpu.stdout.trim() : null,
    logicalCores: cpus().length,
    totalRamGiB: ram.status === 0 ? Number(ram.stdout.trim()) : null,
    tempDir: tmpdir(), homeDir: homedir(),
    croakRoot: gitignored(ROOT),
    measurementDurationMs: Math.round(performance.now() - t0),
  },
  vendor: { url: TARBALL_URL, version: LIBCURL_VERSION, downloadedByThisRun: vendorInfo.downloaded,
    tarballSha256: vendorInfo.tarballSha256,
    storage: "croak/bench/vendor/ (gitignored by Archive/.gitignore 'vendor/')" },
  methodology: {
    compression: "node:zlib gzipSync() default level 6 and brotliCompressSync() default quality 11",
    latencyPercentiles: "linear interpolation on sorted per-iteration performance.now() samples in ms; 10 warm-up ClientHello iterations",
    wasmInstantiate: `100 iterations of WebAssembly.instantiate(bytes, wasi) [compile+instantiate] and 100 iterations of new WebAssembly.Instance(compiled, wasi) [instantiate only]; WASI imports random_get + clock_time_get`,
    tlsClientHello: `100 iterations of croak_tls_ctx_new + croak_tls_client_hello(SNI=example.com, ALPN=h2,http/1.1, 8192-byte buffer) + croak_tls_ctx_free on one croak-full.wasm instance`,
    allocator: `200 iterations of the same TLS ctx/ClientHello/free cycle in one instance, sampling croak_alloc_stats at cycles 0,1,9,49,99,199 and final`,
    relay: `3 runs of ${basename(RELAY_EXE)}, parsing the binary's internal throughput check (#11)`,
  },
  sizes: artifacts,
  transferComparisons: {
    note: "libcurl-transport/dist/index.mjs already embeds libcurl.js 0.7.4 WASM, so libcurl_full.js 0.7.5 is NOT added to that stack (would double-count). croak-transport.mjs loads croak.wasm as a separate fetch.",
    browserTransportStack:
      pair(["croak-transport.mjs", "croak.wasm"], ["libcurl-transport index.mjs"]),
    wasmTlsEngine: pair(["croak-full.wasm"], ["libcurl_full.js"]),
  },
  wasmLatency: wasm,
  nativeRelayThroughput: relay,
  allocatorStability: allocator,
  notMeasured: [
    "libcurl.js was NOT executed in a browser or in Node: no libcurl.js TLS handshake, HTTP request, or throughput latency numbers are reported.",
    "No browser TLS throughput parity claim between Croak and libcurl.js; only artifact byte sizes are compared side by side.",
    "No libcurl.js allocator memory-stability measurement (its allocator/WASM internals were not instrumented).",
    "No live network or end-to-end browser acceptance run in this benchmark (see harness/croak-accept.mjs for that evidence).",
    "No native C++ throughput equivalent for libcurl.js; the relay benchmark measures only Croak's own C++ server-side loopback path.",
    "Transfer-size comparisons use locally built Scramjet transport bundles from %TEMP%/opencode/sj-demo and assume each pair is loaded once; they do not model network caching, HTTP compression headers, or runtime memory.",
  ],
};
writeFileSync(resolve(BENCH, "report.json"), JSON.stringify(report, null, 2) + "\n");

const pct = (v) => v === null ? "n/a" : `${v.croakPercentOfLibcurl}%`;
const pair1 = report.transferComparisons.browserTransportStack;
const pair2 = report.transferComparisons.wasmTlsEngine;
console.log(`croak-bench: wrote ${gitignored(resolve(BENCH, "report.json"))} in ${report.environment.measurementDurationMs} ms`);
for (const a of artifacts) {
  if (a.present) console.log(`  ${a.label.padEnd(28)} raw=${String(a.bytes).padStart(9)} gzip=${String(a.gzipBytes).padStart(8)} br=${String(a.brotliBytes).padStart(8)}`);
}
if (pair1) console.log(`  browser transport stack: croak ${pair1.raw.croakBytes} B vs libcurl ${pair1.raw.libcurlBytes} B (${pct(pair1.raw)} raw, ${pct(pair1.brotli)} brotli)`);
if (pair2) console.log(`  full WASM vs libcurl_full.js: ${pct(pair2.raw)} raw, ${pct(pair2.brotli)} brotli`);
console.log(`  instantiate(bytes) mean=${wasm.instantiateFromBytes.meanMs} ms p50=${wasm.instantiateFromBytes.p50Ms} ms p95=${wasm.instantiateFromBytes.p95Ms} ms`);
console.log(`  instantiate(compiled) mean=${wasm.instantiateCompiled.meanMs} ms p50=${wasm.instantiateCompiled.p50Ms} ms p95=${wasm.instantiateCompiled.p95Ms} ms`);
console.log(`  ClientHello (${wasm.clientHelloBytes} B) mean=${wasm.tlsClientHello.meanMs} ms p50=${wasm.tlsClientHello.p50Ms} ms p95=${wasm.tlsClientHello.p95Ms} ms`);
console.log(`  relay mean=${relay.meanReqPerSec} req/s (${relay.runs.map((r) => r.reqPerSec).join(", ")})`);
console.log(`  allocator 200 cycles passed=${allocator.passed} used=${allocator.final.used} brk=${allocator.final.brk} capacity=${allocator.final.capacity}`);
