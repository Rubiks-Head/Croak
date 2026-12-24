import { arch, cpus, platform, release, totalmem } from "node:os";
import { performance } from "node:perf_hooks";

export const DEMO_GROUPS = {
  "/scramjet": ["/scramjet/scramjet.js"],
  "/controller": ["/controller/controller.api.js"],
  "/global": ["/global/croak-transport.mjs", "/global/croak-full.wasm"],
  "/dist": ["/dist/cacert.bin", "/dist/cacert.pem"],
};

export const DEFAULT_QUIET = {
  sampleMs: 450,
  maxCpuPercent: 40,
  maxLoopLagMs: 30,
};

const T_CRIT_95 = {
  2: 12.706, 3: 4.303, 4: 3.182, 5: 2.776, 6: 2.571, 7: 2.447, 8: 2.365,
  9: 2.306, 10: 2.262, 11: 2.228, 12: 2.201, 13: 2.179, 14: 2.16, 15: 2.145,
  16: 2.131, 17: 2.12, 18: 2.11, 19: 2.101, 20: 2.093, 21: 2.086, 22: 2.08,
  23: 2.074, 24: 2.069, 25: 2.064, 26: 2.06, 27: 2.056, 28: 2.052, 29: 2.048,
  30: 2.045,
};

export function parseFlags(argv = process.argv.slice(2)) {
  const flags = {
    rounds: null,
    warmup: null,
    requireQuiet: false,
    quietCpuMax: DEFAULT_QUIET.maxCpuPercent,
    quietLagMax: DEFAULT_QUIET.maxLoopLagMs,
  };
  for (const arg of argv) {
    if (arg === "--require-quiet") { flags.requireQuiet = true; continue; }
    if (!arg.startsWith("--") || !arg.includes("=")) continue;
    const eq = arg.indexOf("=");
    const key = arg.slice(2, eq).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
    const raw = arg.slice(eq + 1);
    flags[key] = raw === "true" ? true : raw === "false" ? false : Number.isFinite(Number(raw)) ? Number(raw) : raw;
  }
  return flags;
}

export function runMetadata(name, { rounds, warmup, flags = {}, extra = {} } = {}) {
  const c = cpus();
  return {
    name,
    at: new Date().toISOString(),
    node: process.version,
    platform: `${platform()} ${release()} ${arch()}`,
    cpuCount: c.length,
    cpuModel: c[0]?.model ?? null,
    totalMemoryGiB: +(totalmem() / 1073741824).toFixed(2),
    rounds: rounds ?? null,
    warmup: warmup ?? 0,
    excludedWarmup: warmup ?? 0,
    failures: 0,
    excludedCaptcha: 0,
    flags,
    ...extra,
  };
}

export function percentile(sorted, p) {
  if (!sorted.length) return null;
  const pos = (sorted.length - 1) * p;
  const lo = Math.floor(pos);
  const hi = Math.ceil(pos);
  return sorted[lo] + (sorted[hi] - sorted[lo]) * (pos - lo);
}

export function stats(xs) {
  const a = xs.filter((x) => typeof x === "number" && Number.isFinite(x)).sort((x, y) => x - y);
  const n = a.length;
  if (!n) return null;
  const r = (v) => +v.toFixed(3);
  const mean = a.reduce((s, x) => s + x, 0) / n;
  const variance = n > 1 ? a.reduce((s, x) => s + (x - mean) ** 2, 0) / (n - 1) : 0;
  const stddev = Math.sqrt(variance);
  const t = T_CRIT_95[n] ?? 1.96;
  const halfWidth = n > 1 ? (t * stddev) / Math.sqrt(n) : 0;
  return {
    n,
    mean: r(mean),
    p50: r(percentile(a, 0.5)),
    p90: r(percentile(a, 0.9)),
    p95: r(percentile(a, 0.95)),
    p99: r(percentile(a, 0.99)),
    min: r(a[0]),
    max: r(a[n - 1]),
    stddev: r(stddev),
    ci95: [r(mean - halfWidth), r(mean + halfWidth)],
    ci95HalfWidth: r(halfWidth),
  };
}

export function looksLikeCaptcha(text) {
  if (!text) return false;
  return /\/sorry\/index|unusual traffic|are you a robot|before you continue to google|recaptcha|captcha/i.test(text);
}

export function groupOf(path, groups = DEMO_GROUPS) {
  for (const [group, paths] of Object.entries(groups)) {
    if (paths.includes(path) || path.startsWith(group + "/")) return group;
  }
  return "root";
}

export function expandAssets(spec, groups = DEMO_GROUPS) {
  const out = [];
  for (const item of spec ?? []) {
    if (typeof item === "string" && groups[item]) {
      for (const p of groups[item]) out.push({ group: item, path: p });
    } else if (typeof item === "string") {
      out.push({ group: groupOf(item, groups), path: item });
    } else if (item && typeof item === "object") {
      out.push({ group: item.group ?? groupOf(item.path, groups), path: item.path });
    }
  }
  return out;
}

export async function preflightAssets(arms, { timeoutMs = 5000, groups = DEMO_GROUPS } = {}) {
  const report = { ok: true, at: new Date().toISOString(), arms: {}, failures: [], groupsChecked: [] };
  const seenGroups = new Set();
  for (const arm of arms) {
    const assets = expandAssets(arm.assets ?? arm.groups, groups);
    const results = [];
    for (const asset of assets) {
      seenGroups.add(asset.group);
      const url = new URL(asset.path, arm.url).href;
      const entry = { group: asset.group, path: asset.path, url, ok: false, status: null, bytes: 0, error: null };
      try {
        const res = await fetch(url, { signal: AbortSignal.timeout(timeoutMs), cache: "no-store" });
        entry.status = res.status;
        const buf = await res.arrayBuffer();
        entry.bytes = buf.byteLength;
        const ct = res.headers.get("content-type") ?? "";
        const body = ct.includes("text") || ct.includes("html") ? new TextDecoder().decode(buf) : "";
        if (res.status !== 200) entry.error = `HTTP ${res.status}`;
        else if (!entry.bytes) entry.error = "empty response";
        else if (looksLikeCaptcha(body)) entry.error = "CAPTCHA/sorry page";
        else entry.ok = true;
      } catch (err) {
        entry.error = String(err?.cause?.code ?? err?.message ?? err);
      }
      results.push(entry);
      if (!entry.ok) {
        report.ok = false;
        report.failures.push({ arm: arm.name, ...entry });
      }
    }
    report.arms[arm.name] = {
      url: arm.url,
      ok: results.every((x) => x.ok),
      assets: results,
      missing: results.filter((x) => !x.ok).map((x) => `${x.group}${x.path} (${x.error})`),
    };
  }
  report.groupsChecked = [...seenGroups].sort();
  return report;
}

export function assertPreflight(report) {
  if (report.ok) return;
  const lines = [
    "Benchmark preflight failed: demo assets are missing or unreachable.",
    "An external temp cleaner may have purged sj-demo/public directories (/scramjet, /controller, /global, /dist).",
    "Restore the demo assets before measuring; aborting to avoid a bogus run.",
  ];
  for (const f of report.failures) lines.push(`  ${f.arm} ${f.group}${f.path} -> ${f.error}`);
  throw new Error(lines.join("\n"));
}

export async function checkCpuQuiet({ sampleMs = DEFAULT_QUIET.sampleMs, maxCpuPercent = DEFAULT_QUIET.maxCpuPercent, maxLoopLagMs = DEFAULT_QUIET.maxLoopLagMs } = {}) {
  const before = cpus().map((c) => ({ ...c.times }));
  const t0 = performance.now();
  let maxLag = 0;
  let done = false;
  const tick = () => {
    const lag = performance.now() - t0 - sampleMs;
    if (lag > maxLag) maxLag = lag;
    if (!done) setTimeout(tick, 10);
  };
  setTimeout(tick, 10);
  await new Promise((r) => setTimeout(r, sampleMs));
  done = true;
  const after = cpus().map((c) => ({ ...c.times }));
  let total = 0;
  let idle = 0;
  for (let i = 0; i < Math.min(before.length, after.length); i++) {
    const b = before[i];
    const a = after[i];
    for (const k of Object.keys(b)) total += Math.max(0, a[k] - b[k]);
    idle += Math.max(0, a.idle - b.idle);
  }
  const cpuPercent = total > 0 ? +(((total - idle) / total) * 100).toFixed(1) : 0;
  const eventLoopLagMs = +Math.max(0, maxLag).toFixed(1);
  const reasons = [];
  if (cpuPercent > maxCpuPercent) reasons.push(`CPU ${cpuPercent}% > ${maxCpuPercent}%`);
  if (eventLoopLagMs > maxLoopLagMs) reasons.push(`event loop lag ${eventLoopLagMs}ms > ${maxLoopLagMs}ms`);
  return {
    ok: reasons.length === 0,
    at: new Date().toISOString(),
    sampleMs,
    cpuPercent,
    eventLoopLagMs,
    thresholds: { maxCpuPercent, maxLoopLagMs },
    reason: reasons.join("; ") || null,
  };
}

export function assertQuiet(report) {
  if (!report.ok) throw new Error(`Benchmark preflight failed: host is not CPU-quiet (${report.reason}). Avoid background builds/browser runs, or rerun with --require-quiet omitted.`);
}

export async function runWarmup(count, fn) {
  const records = [];
  for (let i = 0; i < count; i++) records.push(await fn(i));
  return { excludedWarmup: count, records };
}
