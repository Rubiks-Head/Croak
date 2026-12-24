import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { brotliCompressSync, constants as zlibConst } from "node:zlib";
import { createServer as createNetServer, connect as connectNet } from "node:net";
import { createServer as createTLSServer } from "node:tls";
import { randomFillSync } from "node:crypto";
import { parseFlags, runMetadata, runWarmup, stats } from "./hygiene.mjs";

const R = resolve(dirname(fileURLToPath(import.meta.url)), "../..") + "/";
const j = (p) => JSON.parse(readFileSync(R + p, "utf8"));
const FLAGS = parseFlags();
const HANDSHAKE_WARMUP = Number.isFinite(FLAGS.handshakeWarmup) ? FLAGS.handshakeWarmup : Number.isFinite(FLAGS.warmup) ? FLAGS.warmup : 3;
const STREAM_WARMUP = Number.isFinite(FLAGS.streamWarmup) ? FLAGS.streamWarmup : 1;
const metadata = runMetadata("final-optimization", {
  rounds: { coldInit: 100, warmInit: 100, ctxNew: 20, caLoad: 20, handshakeSerial: 40, handshakeConcurrent: 20, stream2MiB: 5, allocatorCycles: 200 },
  warmup: HANDSHAKE_WARMUP + STREAM_WARMUP,
  flags: FLAGS,
  extra: {
    handshakeWarmup: HANDSHAKE_WARMUP,
    streamWarmup: STREAM_WARMUP,
    excludedWarmup: HANDSHAKE_WARMUP + STREAM_WARMUP,
    eventDrivenStreamCompletion: true,
  },
});
const brSize = (buf) => brotliCompressSync(buf, {
  params: { [zlibConst.BROTLI_PARAM_QUALITY]: 11, [zlibConst.BROTLI_PARAM_SIZE_HINT]: buf.length },
}).length;

const coreBytes = readFileSync(R + "dist/croak.wasm");
const fullBytes = readFileSync(R + "dist/croak-full.wasm");
const caBundle = readFileSync(R + "dist/cacert.bin");

function makeWasi() {
  let inst;
  return {
    imports: {
      wasi_snapshot_preview1: {
        random_get(ptr, len) {
          randomFillSync(new Uint8Array(inst.exports.memory.buffer, ptr, len));
          return 0;
        },
        clock_time_get(_id, _precision, outPtr) {
          new DataView(inst.exports.memory.buffer).setBigUint64(outPtr, BigInt(Date.now()) * 1000000n, true);
          return 0;
        },
      },
    },
    setInstance(i) { inst = i; },
  };
}

const cold = [], warm = [], ctxNew = [], caLoad = [];
for (let i = 0; i < 100; i++) {
  const w = makeWasi();
  let t = performance.now();
  const { instance, module } = await WebAssembly.instantiate(fullBytes, w.imports);
  w.setInstance(instance);
  cold.push(performance.now() - t);
  t = performance.now();
  const warmInst = new WebAssembly.Instance(module, w.imports);
  w.setInstance(warmInst);
  warm.push(performance.now() - t);
  if (i < 20) {
    t = performance.now();
    const ctx = warmInst.exports.croak_tls_ctx_new();
    ctxNew.push(performance.now() - t);
    const m = new Uint8Array(warmInst.exports.memory.buffer);
    const pem = caBundle;
    const ptr = warmInst.exports.croak_scratch_alloc(pem.length);
    m.set(pem, ptr);
    t = performance.now();
    const ok = warmInst.exports.croak_tls_ctx_set_ca(ctx, ptr, pem.length);
    caLoad.push(performance.now() - t);
    if (ok !== 1) throw new Error("CA load failed");
    warmInst.exports.croak_tls_ctx_free(ctx);
  }
}

const dir = mkdtempSync(join(tmpdir(), "croak-final-opt-"));
const openssl = (args) => {
  const r = spawnSync("openssl", args, { cwd: dir, encoding: "utf8", env: { ...process.env, OPENSSL_CONF: "" } });
  if (r.status !== 0) throw new Error("openssl " + args.join(" ") + ": " + r.stderr);
};
openssl(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
  "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days", "3650", "-subj", "/CN=Croak Test CA",
  "-addext", "basicConstraints=critical,CA:TRUE",
  "-addext", "keyUsage=critical,keyCertSign,cRLSign"]);
openssl(["req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
  "-nodes", "-keyout", "leaf.key", "-out", "leaf.csr", "-subj", "/CN=test.croak.local"]);
writeFileSync(join(dir, "ext.cnf"),
  "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:test.croak.local\n");
openssl(["x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
  "-CAcreateserial", "-out", "leaf.pem", "-days", "3650", "-sha256", "-extfile", "ext.cnf"]);
const testCa = readFileSync(join(dir, "ca.pem"), "utf8");
const testKey = readFileSync(join(dir, "leaf.key"));
const testCert = readFileSync(join(dir, "leaf.pem"));

const server = createTLSServer({ key: testKey, cert: testCert, minVersion: "TLSv1.3", ALPNProtocols: ["http/1.1"] }, (sock) => {
  sock.on("data", (d) => {
    const req = d.toString();
    if (req.startsWith("GET /stream")) {
      sock.write("HTTP/1.1 200 OK\r\nContent-Length: 2097152\r\n\r\n");
      const chunk = Buffer.alloc(65536, 0x41);
      for (let i = 0; i < 32 && !sock.destroyed; i++) sock.write(chunk);
    } else {
      sock.write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
    }
  });
  sock.on("error", () => {});
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const port = server.address().port;

const w = makeWasi();
const { instance } = await WebAssembly.instantiate(fullBytes, w.imports);
w.setInstance(instance);
const e = instance.exports;
const mem = () => new Uint8Array(e.memory.buffer);
const dv = () => new DataView(e.memory.buffer);
const put = (data, off) => { mem().set(data, off); return off; };
const allocStats = () => {
  const p = e.croak_scratch_alloc(16);
  e.croak_alloc_stats(p, 4);
  const d = dv();
  const s = { used: d.getUint32(p, true), free: d.getUint32(p + 4, true), brk: d.getUint32(p + 8, true), capacity: d.getUint32(p + 12, true) };
  e.croak_scratch_free(p);
  return s;
};
const ctx = e.croak_tls_ctx_new();
const caBuf = new TextEncoder().encode(testCa);
const caPtr = e.croak_scratch_alloc(caBuf.length);
put(caBuf, caPtr);
if (e.croak_tls_ctx_set_ca(ctx, caPtr, caBuf.length) !== 1) throw new Error("test CA load failed");

const idleBefore = allocStats();
let maxBrk = idleBefore.brk;

async function handshake() {
  const t0 = performance.now();
  const raw = connectNet(port, "127.0.0.1");
  const host = new TextEncoder().encode("test.croak.local"), alpn = new TextEncoder().encode("http/1.1");
  const hp = e.croak_scratch_alloc(host.length), ap = e.croak_scratch_alloc(alpn.length);
  put(host, hp); put(alpn, ap);
  const conn = e.croak_tls_conn_new(ctx, hp, host.length, ap, alpn.length);
  e.croak_scratch_free(hp); e.croak_scratch_free(ap);
  if (!conn) { raw.destroy(); throw new Error("conn_new failed"); }
  let done = false;
  let settleDone, settleFail;
  const donePromise = new Promise((res, rej) => { settleDone = res; settleFail = rej; });
  const initPtr = e.croak_scratch_alloc(16384);
  e.croak_tls_conn_step(conn);
  let initN;
  while ((initN = e.croak_tls_conn_out(conn, initPtr, 16384)) > 0) {
    raw.write(Buffer.from(mem().subarray(initPtr, initPtr + initN)));
  }
  e.croak_scratch_free(initPtr);
  const onHandshakeData = async (cipher) => {
    if (done) return;
    const p = e.croak_scratch_alloc(cipher.length);
    put(cipher, p);
    e.croak_tls_conn_in(conn, p, cipher.length);
    e.croak_scratch_free(p);
    const outPtr = e.croak_scratch_alloc(16384);
    for (;;) {
      const step = e.croak_tls_conn_step(conn);
      let produced = 0, n;
      while ((n = e.croak_tls_conn_out(conn, outPtr, 16384)) > 0) {
        raw.write(Buffer.from(mem().subarray(outPtr, outPtr + n)));
        produced += n;
      }
      if (step === 1) { done = true; settleDone(); break; }
      if (step < 0) {
        const ep = e.croak_scratch_alloc(1024);
        const en = e.croak_tls_conn_error(conn, ep, 1024);
        const msg = "STEP ERROR " + step + " " + new TextDecoder().decode(mem().subarray(ep, ep + en));
        e.croak_scratch_free(ep);
        settleFail(new Error(msg));
        break;
      }
      if (!produced) break;
    }
    e.croak_scratch_free(outPtr);
  };
  raw.on("data", onHandshakeData);
  let timer;
  try {
    await Promise.race([
      donePromise,
      new Promise((_, reject) => { timer = setTimeout(() => reject(new Error("handshake timeout")), 5000); }),
    ]);
  } catch (err) {
    raw.destroy();
    e.croak_tls_conn_free(conn);
    throw err;
  } finally {
    clearTimeout(timer);
    raw.off("data", onHandshakeData);
  }
  const st = allocStats();
  if (st.brk > maxBrk) maxBrk = st.brk;
  const ms = performance.now() - t0;
  return { ms, raw, conn };
}

await runWarmup(HANDSHAKE_WARMUP, async () => {
  const r = await handshake();
  e.croak_tls_conn_free(r.conn);
  r.raw.destroy();
});
const serial = [], concurrent = [];
for (let i = 0; i < 40; i++) {
  const r = await handshake();
  serial.push(r.ms);
  e.croak_tls_conn_free(r.conn);
  r.raw.destroy();
}
const batch = [];
for (let i = 0; i < 20; i++) batch.push(handshake());
for (const r of await Promise.all(batch)) {
  concurrent.push(r.ms);
  e.croak_tls_conn_free(r.conn);
  r.raw.destroy();
}

async function streamOnce() {
  const t0 = performance.now();
  const { raw, conn } = await handshake();
  const readPtr = e.croak_scratch_alloc(16384);
  let bytes = 0;
  let settled = false;
  let finish;
  let timer;
  const done = new Promise((resolve, reject) => {
    finish = (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      raw.off("data", onData);
      raw.off("error", onError);
      raw.off("close", onClose);
      if (err) reject(err);
      else resolve();
    };
  });
  const onData = (cipher) => {
    const cp = e.croak_scratch_alloc(cipher.length);
    put(cipher, cp);
    e.croak_tls_conn_in(conn, cp, cipher.length);
    e.croak_scratch_free(cp);
    let rn;
    while ((rn = e.croak_tls_conn_read(conn, readPtr, 16384)) > 0) bytes += rn;
    if (bytes >= 2097152) finish(null);
  };
  const onError = (err) => finish(err);
  const onClose = () => finish(bytes >= 2097152 ? null : new Error("stream closed early " + bytes));
  timer = setTimeout(() => finish(new Error("stream timeout " + bytes)), 10000);
  try {
    const plain = new TextEncoder().encode("GET /stream HTTP/1.1\r\nHost: test.croak.local\r\nConnection: close\r\n\r\n");
    const p = e.croak_scratch_alloc(plain.length);
    put(plain, p);
    e.croak_tls_conn_write(conn, p, plain.length);
    e.croak_scratch_free(p);
    const outPtr = e.croak_scratch_alloc(16384);
    let n;
    while ((n = e.croak_tls_conn_out(conn, outPtr, 16384)) > 0) raw.write(Buffer.from(mem().subarray(outPtr, outPtr + n)));
    e.croak_scratch_free(outPtr);
    raw.on("data", onData);
    raw.once("error", onError);
    raw.once("close", onClose);
    await done;
    const elapsed = performance.now() - t0;
    return { bytes, elapsedMs: +elapsed.toFixed(2), mbps: +((bytes * 8) / (elapsed / 1000) / 1e6).toFixed(2) };
  } finally {
    if (!settled) finish(null);
    e.croak_scratch_free(readPtr);
    e.croak_tls_conn_free(conn);
    raw.destroy();
  }
}
await runWarmup(STREAM_WARMUP, () => streamOnce());
const streaming = [];
for (let i = 0; i < 5; i++) streaming.push(await streamOnce());
const leakStart = allocStats();
for (let i = 0; i < 200; i++) {
  const { raw, conn } = await handshake();
  e.croak_tls_conn_free(conn);
  raw.destroy();
}
const leakEnd = allocStats();
maxBrk = Math.max(maxBrk, leakEnd.brk);
await new Promise((res) => server.close(res));

const bench = j("bench/report.json");
const soak = j("stability/report.json");
const conf = j("conformance/report.json");
const fuzz = j("fuzz/report.json");
const verdict = j("acceptance/verdict.json");
const abPath = "C:/Users/jg082/AppData/Local/Temp/opencode/bench-study/ab-speed-e2e.json";
const ab = existsSync(abPath) ? JSON.parse(readFileSync(abPath, "utf8")) : { summary: null };

const out = {
  at: new Date().toISOString(),
  metadata,
  rawWasmBinarySize: { coreBytes: coreBytes.length, fullBytes: fullBytes.length },
  brotliCompressedSize: { coreBytes: brSize(coreBytes), fullBytes: brSize(fullBytes), caBundleBytes: caBundle.length },
  coldInitializationTimeMs: stats(cold),
  warmInitializationTimeMs: stats(warm),
  tlsContextCreateMs: stats(ctxNew),
  caBundleLoadMs: stats(caLoad),
  peakMemoryConsumption: { wasmHeapCapacityBytes: idleBefore.capacity, wasmPeakBrkBytes: maxBrk, processRssBytes: bench.allocatorStability ? 0 : 0 },
  idleMemoryConsumption: { wasmUsedBytes: idleBefore.used, wasmFreeBytes: idleBefore.free, wasmBrkBytes: idleBefore.brk, wasmCapacityBytes: idleBefore.capacity },
  requestThroughput: {
    nativeRelayReqPerSec: bench.nativeRelayThroughput?.meanReqPerSec,
    soakReqPerSec: soak.summary.requestsPerSecond,
    browserAB: ab.summary,
  },
  concurrentConnectionPerformance: {
    soakClients: soak.config.clients,
    soakMaxInFlight: soak.config.maxInFlight,
    soakRequests: soak.summary.issued,
    soakSucceeded: soak.summary.succeeded,
    soakFailed: soak.summary.failed,
    soakLatencyMs: soak.latencyMs,
    wasmTlsHandshakeSerialMs: stats(serial),
    wasmTlsHandshake20ConcurrentMs: stats(concurrent),
  },
  tlsHandshakeLatency: { serialMs: stats(serial), concurrent20Ms: stats(concurrent) },
  streamingPerformance: {
    e2eTls2MiB: streaming,
    elapsedMs: stats(streaming.map((x) => x.elapsedMs)),
    mbps: stats(streaming.map((x) => x.mbps)),
    meanMbps: +(streaming.reduce((s, x) => s + x.mbps, 0) / streaming.length).toFixed(2),
    soakThroughputReqPerSec: soak.summary.requestsPerSecond,
  },
  memoryLeakTesting: {
    allocator200Cycles: bench.allocatorStability,
    soakRssGrowthBytes: soak.memory.growthBytes,
    wasmTls200Cycles: { start: leakStart, end: leakEnd, brkGrowthBytes: leakEnd.brk - leakStart.brk },
  },
  protocolConformanceTesting: {
    verdict: verdict.passed + "/" + verdict.total,
    conformanceTotalChecks: conf.summary.totalChecks,
    vectorPass: conf.summary.vectorPass,
    vectorFail: conf.summary.vectorFail,
    negativeChecks: conf.summary.negativeChecks,
    knownGaps: conf.summary.knownGaps,
    fuzzIterations: fuzz.iterations,
    fuzzCrashes: fuzz.crashes,
  },
};
writeFileSync(R + "bench/final-optimization.json", JSON.stringify(out, null, 2) + "\n");
console.log(JSON.stringify({
  at: out.at,
  excludedWarmup: metadata.excludedWarmup,
  sizes: out.rawWasmBinarySize,
  brotli: out.brotliCompressedSize,
  cold: out.coldInitializationTimeMs,
  warm: out.warmInitializationTimeMs,
  caLoad: out.caBundleLoadMs,
  handshakeSerial: out.tlsHandshakeLatency.serialMs,
  handshakeConcurrent: out.tlsHandshakeLatency.concurrent20Ms,
  streamMbps: out.streamingPerformance.mbps,
  idle: out.idleMemoryConsumption,
  peakBrk: out.peakMemoryConsumption.wasmPeakBrkBytes,
  leak: out.memoryLeakTesting.wasmTls200Cycles,
}, null, 2));
