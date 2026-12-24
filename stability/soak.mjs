
import { spawn, execFile } from "node:child_process";
import { promisify } from "node:util";
import net from "node:net";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { startUpstream } from "./lib/upstream.mjs";
import { CgtConnection, AbortError } from "./lib/client.mjs";

const execFileAsync = promisify(execFile);
const here = path.dirname(fileURLToPath(import.meta.url));
const croakRoot = path.resolve(here, "..");

const PROFILES = {
  short: {
    requests: 2400, clients: 16, durationMs: 85000, maxInFlight: 4,
    abortRate: 0.06, creditDelayRate: 0.14, creditDelayMaxMs: 8,
    reconnectEveryMs: 15000, requestTimeoutMs: 8000, rssIntervalMs: 3000,
  },
  long: {
    requests: 12000, clients: 16, durationMs: 300000, maxInFlight: 4,
    abortRate: 0.08, creditDelayRate: 0.18, creditDelayMaxMs: 12,
    reconnectEveryMs: 15000, requestTimeoutMs: 8000, rssIntervalMs: 5000,
  },
};

function parseArgs(argv) {
  const cfg = { profile: "short", seed: 0x50a0, exe: null, out: path.join(here, "report.json") };
  for (let i = 0; i < argv.length; ++i) {
    const a = argv[i];
    const val = () => argv[++i];
    if (a === "--profile") cfg.profile = val();
    else if (a === "--requests") cfg.requests = Number(val());
    else if (a === "--clients") cfg.clients = Number(val());
    else if (a === "--duration-ms") cfg.durationMs = Number(val());
    else if (a === "--seed") cfg.seed = Number(val());
    else if (a === "--abort-rate") cfg.abortRate = Number(val());
    else if (a === "--credit-delay-rate") cfg.creditDelayRate = Number(val());
    else if (a === "--credit-delay-max-ms") cfg.creditDelayMaxMs = Number(val());
    else if (a === "--reconnect-every-ms") cfg.reconnectEveryMs = Number(val());
    else if (a === "--max-in-flight") cfg.maxInFlight = Number(val());
    else if (a === "--exe") cfg.exe = val();
    else if (a === "--out") cfg.out = path.resolve(val());
    else if (a === "--help" || a === "-h") {
      console.log("Usage: node soak.mjs [--profile short|long] [--requests N] [--clients N] " +
                  "[--duration-ms MS] [--seed S] [--max-in-flight N] [--abort-rate R] " +
                  "[--credit-delay-rate R] [--credit-delay-max-ms MS] [--reconnect-every-ms MS] " +
                  "[--exe PATH] [--out report.json]");
      process.exit(0);
    } else throw new Error(`unknown argument: ${a}`);
  }
  const base = PROFILES[cfg.profile];
  if (!base) throw new Error(`unknown profile ${cfg.profile}`);
  return { ...base, ...cfg, profileName: cfg.profile };
}

function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function makeBody(len, seed = 0) {
  const b = Buffer.allocUnsafe(len);
  for (let i = 0; i < len; ++i) b[i] = (i * 31 + seed) & 0xff;
  return b;
}

function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.on("error", reject);
    s.listen(0, "127.0.0.1", () => {
      const p = s.address().port;
      s.close(() => resolve(p));
    });
  });
}

function tcpReady(port, timeoutMs = 400) {
  return new Promise((resolve) => {
    const s = net.connect({ host: "127.0.0.1", port });
    let done = false;
    const finish = (ok) => { if (!done) { done = true; s.destroy(); resolve(ok); } };
    s.setTimeout(timeoutMs, () => finish(false));
    s.on("connect", () => finish(true));
    s.on("error", () => finish(false));
  });
}

async function readRssBytes(pid) {
  if (process.platform === "win32") {
    const { stdout } = await execFileAsync("tasklist",
      ["/FI", `PID eq ${pid}`, "/FO", "CSV", "/NH"], { timeout: 15000 });
    const line = stdout.trim().split(/\r?\n/)[0] || "";
    const cols = line.match(/"([^"]*)"/g)?.map((c) => c.slice(1, -1));
    if (!cols || cols.length < 5 || Number(cols[1]) !== pid) return null;
    const kb = Number(cols[4].replace(/[^\d]/g, ""));
    return Number.isFinite(kb) && kb > 0 ? kb * 1024 : null;
  }
  const { stdout } = await execFileAsync("cat", [`/proc/${pid}/status`], { timeout: 2000 });
  const m = /^VmRSS:\s+(\d+)\s+kB/m.exec(stdout);
  return m ? Number(m[1]) * 1024 : null;
}

function percentile(sorted, p) {
  if (!sorted.length) return null;
  const i = Math.min(sorted.length - 1, Math.floor((sorted.length - 1) * p));
  return sorted[i];
}

function header(headers, name) {
  for (const [k, v] of headers || []) if (String(k).toLowerCase() === name) return v;
  return null;
}

function makeSpec(cfg, rng, upstreamUrl) {
  const r = rng();
  const creditDelayMs = rng() < cfg.creditDelayRate ? Math.floor(rng() * cfg.creditDelayMaxMs) + 1 : 0;
  if (r < 0.58) {
    const len = 512 + Math.floor(rng() * 3584);
    return { method: "GET", url: `${upstreamUrl}/get?len=${len}`, body: Buffer.alloc(0),
             creditDelayMs, timeoutMs: cfg.requestTimeoutMs, kind: "get" };
  }
  if (r < 0.78) {
    const len = 128 * 1024 + Math.floor(rng() * 96 * 1024);
    return { method: "GET", url: `${upstreamUrl}/large?len=${len}`, body: Buffer.alloc(0),
             creditDelayMs, timeoutMs: cfg.requestTimeoutMs, kind: "large" };
  }
  if (r < 0.92) {
    const len = 256 + Math.floor(rng() * 16 * 1024);
    return { method: "POST", url: `${upstreamUrl}/post`, body: makeBody(len, 7),
             creditDelayMs, timeoutMs: cfg.requestTimeoutMs, kind: "post" };
  }
  const len = 32 * 1024 + Math.floor(rng() * 96 * 1024);
  return { method: "GET", url: `${upstreamUrl}/slow?len=${len}`, body: Buffer.alloc(0),
           creditDelayMs, timeoutMs: cfg.requestTimeoutMs, kind: "slow" };
}

function validate(spec, res) {
  if (res.status !== 200) return `status ${res.status} != 200`;
  const h = header(res.headers, spec.kind === "post" ? "x-echo-len" : "x-body-len");
  if (h === null) return "missing x-body-len/x-echo-len header";
  if (Number(h) !== res.bodyLength) return `body length ${res.bodyLength} != header ${h}`;
  if (spec.kind === "post") {
    const expected = makeBody(Math.min(spec.body.length, 65536), 7);
    if (!res.body.equals(expected)) return "POST echo body mismatch";
  }
  return null;
}

async function run() {
  const cfg = parseArgs(process.argv.slice(2));
  const rng = mulberry32(cfg.seed);
  const exe = cfg.exe || path.join(croakRoot, "server", "build",
    process.platform === "win32" ? "croak_relay_test.exe" : "croak_relay_test");
  if (!fs.existsSync(exe)) throw new Error(`relay executable not found: ${exe}`);

  const startedAt = new Date().toISOString();
  const t0 = Date.now();
  const counters = { unexpectedCloses: 0, protocolErrors: 0 };
  const clues = {
    issued: 0, success: 0, failures: 0, intentionalAborts: 0, retries: 0,
    reconnects: 0, abortsInjected: 0, timeouts: 0,
  };
  const latencies = [];
  const errorCounts = {};
  const rssSamples = [];
  let stopping = false;
  let deadlineReached = false;
  let relay = null;
  let relayExit = null;
  let relayCrashed = false;
  let relayOut = "", relayErr = "";
  let upstream = null;
  const clients = [];
  let chaosTimer = null, rssTimer = null, deadlineTimer = null, watchdog = null;

  const writeReport = (extra = {}) => {
    const sorted = [...latencies].sort((a, b) => a - b);
    const elapsedMs = Date.now() - t0;
    const decided = clues.success + clues.failures;
    const rss = rssSamples.map((s) => s.rssBytes);
    const growth = rss.length >= 2 ? rss[rss.length - 1] - rss[0] : 0;
    const peakGrowth = rss.length >= 2 ? Math.max(...rss) - rss[0] : 0;
    const criteria = {
      noRelayCrash: !relayCrashed,
      noUnexpectedCloses: counters.unexpectedCloses === 0,
      noProtocolErrors: counters.protocolErrors === 0,
      successRateAtLeast98Pct: decided > 0 && clues.success / decided >= 0.98,
      rssPeakGrowthUnder64MiB: peakGrowth < 64 * 1024 * 1024,
      completedRequestedVolume: clues.issued >= cfg.requests,
    };
    const report = {
      product: "Croak v0.50.0-alpha",
      harness: "stability/soak.mjs",
      startedAt,
      finishedAt: new Date().toISOString(),
      status: Object.values(criteria).every(Boolean) && !extra.hangDetected ? "PASS" : "FAIL",
      criteria,
      config: {
        profile: cfg.profileName, requests: cfg.requests, clients: cfg.clients,
        maxInFlight: cfg.maxInFlight, durationMs: cfg.durationMs, seed: cfg.seed,
        abortRate: cfg.abortRate, creditDelayRate: cfg.creditDelayRate,
        creditDelayMaxMs: cfg.creditDelayMaxMs, reconnectEveryMs: cfg.reconnectEveryMs,
        requestTimeoutMs: cfg.requestTimeoutMs, relayExecutable: exe,
        relayPort: relayPort,
        upstreamUrls: upstream ? upstream.urls : null,
      },
      summary: {
        elapsedMs,
        issued: clues.issued,
        succeeded: clues.success,
        failed: clues.failures,
        intentionalAborts: clues.intentionalAborts,
        abortsInjected: clues.abortsInjected,
        retries: clues.retries,
        reconnects: clues.reconnects,
        unexpectedCloses: counters.unexpectedCloses,
        protocolErrors: counters.protocolErrors,
        timeouts: clues.timeouts,
        successRate: decided ? Number((clues.success / decided).toFixed(6)) : null,
        requestsPerSecond: elapsedMs ? Number((clues.success / (elapsedMs / 1000)).toFixed(2)) : 0,
        deadlineReached,
      },
      latencyMs: {
        count: sorted.length,
        p50: percentile(sorted, 0.50),
        p95: percentile(sorted, 0.95),
        p99: percentile(sorted, 0.99),
        mean: sorted.length ? Number((sorted.reduce((a, b) => a + b, 0) / sorted.length).toFixed(2)) : null,
        max: sorted.length ? sorted[sorted.length - 1] : null,
      },
      memory: {
        samples: rssSamples.length,
        firstBytes: rss[0] ?? null,
        lastBytes: rss[rss.length - 1] ?? null,
        minBytes: rss.length ? Math.min(...rss) : null,
        maxBytes: rss.length ? Math.max(...rss) : null,
        growthBytes: growth,
        peakGrowthBytes: peakGrowth,
      },
      process: {
        relayPid: relay ? relay.pid : null,
        relayCrashedDuringSoak: relayCrashed,
        relayExitCode: relayExit,
        relayStdoutTail: relayOut.slice(-1000),
        relayStderrTail: relayErr.slice(-1000),
      },
      upstream: upstream ? { ...upstream.stats } : null,
      errorCounts,
      rssSamples,
      ...extra,
    };
    fs.mkdirSync(path.dirname(cfg.out), { recursive: true });
    fs.writeFileSync(cfg.out, JSON.stringify(report, null, 2) + "\n");
    console.log(`SOAK ${report.status}: ${clues.success}/${decided} ok, ` +
      `${clues.intentionalAborts} intentional aborts, ${clues.retries} retries, ` +
      `${clues.reconnects} reconnects, ${counters.unexpectedCloses} unexpected closes, ` +
      `p50=${report.latencyMs.p50}ms p95=${report.latencyMs.p95}ms, ` +
      `rss=${report.memory.firstBytes && Math.round(report.memory.firstBytes / 1048576)}MB->` +
      `${report.memory.lastBytes && Math.round(report.memory.lastBytes / 1048576)}MB, ` +
      `${(elapsedMs / 1000).toFixed(1)}s -> ${cfg.out}`);
    return report;
  };

  let relayPort = await freePort();
  watchdog = setTimeout(() => {
    writeReport({ hangDetected: true, note: "hard watchdog fired: soak-owned code did not settle" });
    process.exit(2);
  }, cfg.durationMs + 25000);

  upstream = await startUpstream(rng, cfg.clients);
  relay = spawn(exe, ["--serve", "--port", String(relayPort)], { stdio: ["ignore", "pipe", "pipe"] });
  relay.stdout.on("data", (d) => { relayOut = (relayOut + d.toString()).slice(-16384); });
  relay.stderr.on("data", (d) => { relayErr = (relayErr + d.toString()).slice(-16384); });
  relay.on("exit", (code, sig) => {
    relayExit = { code, signal: sig };
    if (!stopping) relayCrashed = true;
  });
  relay.on("error", (e) => { relayExit = { error: e.message }; relayCrashed = true; });

  let ready = false;
  for (let i = 0; i < 200; ++i) {
    if (relayExit) throw new Error(`relay exited before ready: ${JSON.stringify(relayExit)} stderr=${relayErr}`);
    if (await tcpReady(relayPort)) { ready = true; break; }
    await new Promise((r) => setTimeout(r, 50));
  }
  if (!ready) throw new Error(`relay did not accept connections on ${relayPort}`);
  console.log(`relay pid=${relay.pid} ws://127.0.0.1:${relayPort}/gtp  upstream=${upstream.url}`);

  const wsUrl = `ws://127.0.0.1:${relayPort}/gtp`;
  for (let i = 0; i < cfg.clients; ++i) {
    const c = new CgtConnection(wsUrl, `client-${i}`, counters);
    await c.connect();
    clients.push(c);
  }

  deadlineTimer = setTimeout(() => { stopping = true; deadlineReached = true; }, cfg.durationMs);

  let sampling = false;
  const sampleRss = async () => {
    if (relayExit || sampling) return;
    sampling = true;
    try {
      const bytes = await readRssBytes(relay.pid);
      if (bytes) rssSamples.push({ tMs: Date.now() - t0, rssBytes: bytes });
    } catch {} finally {
      sampling = false;
    }
  };
  void sampleRss();
  rssTimer = setInterval(sampleRss, cfg.rssIntervalMs);

  let lastReconnect = Date.now();
  const reconnecting = new WeakSet();
  const doReconnect = async (c) => {
    if (reconnecting.has(c)) return;
    reconnecting.add(c);
    try {
      c.close();
      await new Promise((r) => setTimeout(r, 15 + Math.floor(rng() * 30)));
      if (!stopping) { await c.ensureConnected(); clues.reconnects++; }
    } catch (e) {
      errorCounts[`reconnect:${e.name}`] = (errorCounts[`reconnect:${e.name}`] || 0) + 1;
    } finally {
      reconnecting.delete(c);
    }
  };

  chaosTimer = setInterval(() => {
    if (stopping) return;
    if (rng() < cfg.abortRate * 2.5) {
      const candidates = [];
      for (const c of clients) for (const s of c.activeStreams()) {
        candidates.push({ c, s });
      }
      if (candidates.length) {
        const preferred = candidates.filter(({ s }) => s.url.includes("/slow") || s.url.includes("/large"));
        const pool = preferred.length && rng() < 0.85 ? preferred : candidates;
        const pick = pool[Math.floor(rng() * pool.length)];
        if (pick && pick.c.abort(pick.s.id)) clues.abortsInjected++;
      }
    }
    if (Date.now() - lastReconnect >= cfg.reconnectEveryMs) {
      lastReconnect = Date.now();
      const c = clients[Math.floor(rng() * clients.length)];
      void doReconnect(c);
    }
  }, 120);

  const worker = async (c, originUrl) => {
    while (!stopping && clues.issued < cfg.requests) {
      clues.issued++;
      const spec = makeSpec(cfg, rng, originUrl);
      for (let attempt = 1; attempt <= 2; ++attempt) {
        if (stopping) break;
        try {
          await c.ensureConnected();
          const res = await c.request(spec);
          const invalid = validate(spec, res);
          if (invalid) throw new Error(`validation: ${invalid}`);
          clues.success++;
          latencies.push(res.elapsedMs);
          break;
        } catch (e) {
          if (e instanceof AbortError && e.intentional) {
            clues.intentionalAborts++;
            break;
          }
          if (e.name === "TimeoutError") clues.timeouts++;
          const key = `${e.name}:${String(e.message).slice(0, 80)}`;
          errorCounts[key] = (errorCounts[key] || 0) + 1;
          if (attempt === 1 && !stopping) {
            clues.retries++;
            await new Promise((r) => setTimeout(r, 5 + Math.floor(rng() * 20)));
          } else {
            clues.failures++;
          }
        }
      }
    }
  };

  await Promise.all(clients.flatMap((c, i) =>
    Array.from({ length: cfg.maxInFlight }, () => worker(c, upstream.urls[i % upstream.urls.length]))));

  stopping = true;
  clearInterval(chaosTimer);
  clearInterval(rssTimer);
  clearTimeout(deadlineTimer);
  await sampleRss();
  for (const c of clients) c.destroy();
  try { process.kill(relay.pid, "SIGINT"); } catch {}
  await Promise.race([
    new Promise((r) => relay.once("exit", r)),
    new Promise((r) => setTimeout(r, 2500)),
  ]);
  if (relayExit === null) {
    try {
      if (process.platform === "win32") await execFileAsync("taskkill", ["/F", "/PID", String(relay.pid)], { timeout: 3000 });
      else process.kill(relay.pid, "SIGKILL");
    } catch {}
  }
  upstream.close();
  clearTimeout(watchdog);
  return writeReport();
}

run().catch((e) => {
  console.error("SOAK ERROR:", e);
  process.exit(1);
});
