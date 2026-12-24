import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, writeFileSync, mkdirSync, rmSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { brotliCompressSync, constants as zlibConst } from "node:zlib";
import { CDP } from "../../harness/lib/cdp.mjs";
import {
  DEMO_GROUPS,
  assertPreflight,
  assertQuiet,
  checkCpuQuiet,
  looksLikeCaptcha,
  parseFlags,
  preflightAssets,
  runMetadata,
  runWarmup,
  stats,
} from "./hygiene.mjs";

const R = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const BASE = join(process.env.TEMP ?? "/tmp", "opencode", "bench-study");
const CHROME = "C:/Program Files/Google/Chrome/Application/chrome.exe";
const CHECKPOINT_EVERY = 10;
const ARMS = [
  {
    name: "libcurl",
    url: "http://127.0.0.1:8090/",
    port: 9991,
    assets: ["/global/index.mjs", "/scram/scramjet.all.js", "/scram/scramjet.wasm.wasm", "/baremux/index.js", "/baremux/worker.js", "/libcurl/index.mjs", "/index.js", "/sw.js"],
  },
  {
    name: "croak",
    url: "http://127.0.0.1:8095/",
    port: 9992,
    assets: ["/scramjet", "/controller", "/global", "/dist", "/app.js", "/sw.js"],
  },
];
const TARGETS = ["https://example.com/", "https://www.google.com/"];
const FLAGS = parseFlags();
const ROUNDS = Number.isFinite(FLAGS.rounds) ? FLAGS.rounds : Number(process.argv[2]) || 40;
const WARMUP = Number.isFinite(FLAGS.warmup) ? FLAGS.warmup : 3;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
mkdirSync(BASE, { recursive: true });

const br = (b) => brotliCompressSync(b, { params: { [zlibConst.BROTLI_PARAM_QUALITY]: 11, [zlibConst.BROTLI_PARAM_SIZE_HINT]: b.length } }).length;
function artifact(p, label) {
  if (!existsSync(p)) return null;
  const b = readFileSync(p);
  return { label, path: p, bytes: b.length, gzipBytes: 0, brotliBytes: br(b), sha256: createHash("sha256").update(b).digest("hex") };
}
const distSizes = {
  croak: [
    artifact(join(R, "dist/croak-e2e.mjs"), "croak-e2e.mjs"),
    artifact(join(R, "dist/croak-full.wasm"), "croak-full.wasm"),
    artifact(join(R, "dist/cacert.pem"), "cacert.pem"),
    artifact(join(R, "dist/cacert.bin"), "cacert.bin"),
  ].filter(Boolean),
  libcurl: [
    artifact(join(process.env.TEMP ?? "/tmp", "opencode/sj-demo/node_modules/@mercuryworkshop/libcurl-transport/dist/index.mjs"), "libcurl-transport/index.mjs"),
    artifact(join(R, "bench/vendor/package/libcurl_full.js"), "libcurl_full.js"),
    artifact(join(R, "bench/vendor/package/libcurl.js"), "libcurl.js"),
    artifact(join(R, "bench/vendor/package/libcurl.wasm"), "libcurl.wasm"),
  ].filter(Boolean),
};
for (const k of Object.keys(distSizes)) {
  distSizes[k + "Total"] = {
    bytes: distSizes[k].reduce((s, a) => s + a.bytes, 0),
    brotliBytes: distSizes[k].reduce((s, a) => s + a.brotliBytes, 0),
  };
}

async function launch(arm) {
  const profile = join(BASE, `final-profile-${arm.name}-${Date.now()}`);
  const proc = spawn(CHROME, [
    "--headless=new", `--remote-debugging-port=${arm.port}`, `--user-data-dir=${profile}`,
    "--no-first-run", "--no-default-browser-check", "--disable-gpu",
    "--disable-background-networking", "about:blank",
  ], { stdio: "ignore", detached: true });
  proc.unref();
  let b;
  for (let i = 0; i < 80; i++) { try { b = await CDP.connectBrowser(arm.port); break; } catch { await sleep(250); } }
  if (!b) throw new Error("CDP did not start for " + arm.name);
  const t = await b.send("Target.createTarget", { url: arm.url });
  const sessionId = (await b.send("Target.attachToTarget", { targetId: t.targetId, flatten: true })).sessionId;
  await b.send("Runtime.enable", {}, sessionId);
  await b.send("Page.enable", {}, sessionId);
  await b.send("Network.enable", {}, sessionId);
  await b.send("Network.setCacheDisabled", { cacheDisabled: true }, sessionId);
  let ready = false, bootError = null;
  for (let i = 0; i < 80; i++) {
    const r = await b.send("Runtime.evaluate", {
      expression: "({input: !!document.querySelector('#sj-address'), form: !!document.querySelector('#sj-form'), booted: !!window.__sj2, error: window.__sj2Error || ''})",
      returnByValue: true,
    }, sessionId);
    const v = r.result?.value;
    if (v?.error) bootError = String(v.error);
    if (v?.input && (v.form || v.booted)) { ready = true; break; }
    await sleep(250);
  }
  if (!ready) throw new Error(`Demo page did not finish booting for ${arm.name} at ${arm.url}${bootError ? ": " + bootError : ""}`);
  return { arm, b, sessionId, proc, profile, browserVersion: b.browserVersion };
}

async function navigate(ctx, target) {
  const start = Date.now();
  ctx.b.events.length = 0;
  const ev = async (expression) => (await ctx.b.send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true }, ctx.sessionId)).result?.value;
  const submitted = await ev(`(() => {
    const inp = document.querySelector('#sj-address');
    if (!inp) return 'no-input';
    inp.value = ${JSON.stringify(target)};
    const form = document.querySelector('#sj-form');
    if (form) { form.requestSubmit(); return 'form'; }
    const go = document.querySelector('#go');
    if (go) { go.click(); return 'button'; }
    return 'no-submit';
  })()`);
  if (submitted !== "form" && submitted !== "button") return { ok: false, wall: Date.now() - start, ttfb: null, total: null, title: "submit failed: " + submitted, captcha: false };
  const deadline = Date.now() + 25000;
  let done = false, last = null, captcha = false;
  while (Date.now() < deadline) {
    await sleep(60);
    try {
      last = await ev(`(() => {
        const f = document.querySelector('#sj-frame');
        if (!f) return { frame: false };
        let title = '', body = '', html = '', url = '';
        try { const d = f.contentDocument; title = d?.title ?? ''; body = (d?.body?.innerText ?? '').slice(0, 300); html = (d?.documentElement?.outerHTML ?? '').slice(0, 300); url = d?.URL ?? ''; }
        catch (e) { body = 'X:' + String(e).slice(0, 100); }
        return { frame: true, title, body, html, url, err: (document.querySelector('#sj-error')||{}).textContent || '' };
      })()`);
      const blob = [last?.title, last?.body, last?.html, last?.url, last?.err].join(" ");
      if (looksLikeCaptcha(blob)) { captcha = true; break; }
      if (last && last.body && !String(last.body).startsWith("X:") && !last.err) { done = true; break; }
    } catch {}
  }
  const wall = Date.now() - start;
  const events = ctx.b.events.filter((e) => e.sessionId === ctx.sessionId);
  const byId = new Map();
  for (const e of events) {
    const p = e.params || {};
    const id = p.requestId;
    if (!id) continue;
    if (e.method === "Network.requestWillBeSent") byId.set(id, { url: p.request.url, req: e.at, encoded: p.request.url.includes("/scramjet/") || p.request.url.includes("/~/sj/") });
    else if (e.method === "Network.responseReceived" && byId.has(id)) { byId.get(id).resp = e.at; byId.get(id).status = p.response.status; }
    else if (e.method === "Network.loadingFinished" && byId.has(id)) byId.get(id).fin = e.at;
  }
  const main = [...byId.values()].find((x) => x.encoded && x.resp && x.status === 200);
  return { ok: done && !captcha, wall, ttfb: main ? main.resp - main.req : null, total: main?.fin ? main.fin - main.req : null, title: last?.title || "", captcha };
}

function summarize(rec, warmup) {
  const wall = stats(rec.wall);
  const cv = wall && wall.mean > 0 ? +(wall.stddev / wall.mean).toFixed(3) : null;
  return {
    wall,
    ttfb: stats(rec.ttfb),
    total: stats(rec.total),
    fails: rec.fails,
    captchaFails: rec.captchaFails,
    warmupExcluded: warmup,
    wallCv: cv,
    highVariance: cv != null && cv > 0.35,
    zeroStats: wall === null,
  };
}

function emptyRec() {
  return { wall: [], ttfb: [], total: [], fails: 0, captchaFails: 0 };
}

const metadata = runMetadata("ab-final", {
  rounds: ROUNDS,
  warmup: WARMUP,
  flags: FLAGS,
  extra: {
    excludedWarmup: WARMUP * TARGETS.length * ARMS.length,
    demoGroups: DEMO_GROUPS,
    targets: TARGETS,
    arms: ARMS.map((a) => ({ name: a.name, url: a.url })),
    checkpointEvery: CHECKPOINT_EVERY,
  },
});
const results = {
  metadata,
  at: metadata.at,
  roundsPerTarget: ROUNDS,
  warmupPerTarget: WARMUP,
  distSizes,
  preflight: null,
  cpuQuiet: null,
  warmupSamples: [],
  samples: [],
  byTarget: {},
  overall: {},
  arms: {},
  runHealth: { status: "pending", reasons: [] },
  aborted: null,
};
const ctxs = {};
let exitCode = 0;

async function checkpointPreflight(reason) {
  const p = await preflightAssets(ARMS);
  if (!p.ok) {
    results.preflight = p;
    results.aborted = { reason, at: new Date().toISOString(), failures: p.failures };
    results.runHealth = { status: "aborted", reasons: [reason, ...p.failures.map((f) => `${f.arm} ${f.group}${f.path}: ${f.error}`)] };
    assertPreflight(p);
  }
  return p;
}

try {
  const quiet = await checkCpuQuiet({
    maxCpuPercent: Number.isFinite(FLAGS.quietCpuMax) ? FLAGS.quietCpuMax : undefined,
    maxLoopLagMs: Number.isFinite(FLAGS.quietLagMax) ? FLAGS.quietLagMax : undefined,
  });
  results.cpuQuiet = quiet;
  metadata.cpuQuiet = quiet;
  if (FLAGS.requireQuiet) assertQuiet(quiet);
  results.preflight = await checkpointPreflight("initial demo asset preflight");
  for (const arm of ARMS) ctxs[arm.name] = await launch(arm);
  console.log("Chrome", ctxs.libcurl.browserVersion, "warmup/target", WARMUP, "rounds/target", ROUNDS, "total nav", (ROUNDS + WARMUP) * TARGETS.length * ARMS.length);

  for (const target of TARGETS) {
    results.byTarget[target] = { libcurl: emptyRec(), croak: emptyRec() };
    await runWarmup(WARMUP, async (w) => {
      const order = w % 2 === 0 ? ARMS : ARMS.slice().reverse();
      for (const arm of order) {
        const m = await navigate(ctxs[arm.name], target);
        results.warmupSamples.push({ warmupRound: w, target, arm: arm.name, wall: m.wall, ttfb: m.ttfb, ok: m.ok, captcha: m.captcha });
      }
    });
    for (let r = 0; r < ROUNDS; r++) {
      const order = r % 2 === 0 ? ARMS : ARMS.slice().reverse();
      for (const arm of order) {
        const m = await navigate(ctxs[arm.name], target);
        const rec = results.byTarget[target][arm.name];
        if (m.captcha) {
          rec.captchaFails++;
          metadata.excludedCaptcha++;
          console.log(`CAPTCHA r${r} ${arm.name} ${target}`, m.title);
        } else if (!m.ok) {
          rec.fails++;
          metadata.failures++;
          console.log(`FAIL r${r} ${arm.name} ${target}`, m.title);
        } else {
          rec.wall.push(m.wall);
          if (m.ttfb != null) rec.ttfb.push(m.ttfb);
          if (m.total != null) rec.total.push(m.total);
        }
        results.samples.push({ round: r, phase: "measured", target, arm: arm.name, wall: m.wall, ttfb: m.ttfb, total: m.total, ok: m.ok, captcha: m.captcha, title: m.title });
      }
      if (r % 20 === 19 && r < ROUNDS - 1) console.log(`... ${r + 1}/${ROUNDS} ${target}`);
      if ((r + 1) % CHECKPOINT_EVERY === 0) await checkpointPreflight(`demo asset preflight at round ${r + 1} of ${target}`);
    }
    for (const arm of ARMS) {
      const rec = results.byTarget[target][arm.name];
      rec.stats = summarize(rec, WARMUP);
      results.overall[arm.name] = results.overall[arm.name] || emptyRec();
      results.overall[arm.name].wall.push(...rec.wall);
      results.overall[arm.name].ttfb.push(...rec.ttfb);
      results.overall[arm.name].total.push(...rec.total);
      results.overall[arm.name].fails += rec.fails;
      results.overall[arm.name].captchaFails += rec.captchaFails;
    }
  }
  await checkpointPreflight("final demo asset preflight");
  for (const arm of ARMS) results.arms[arm.name] = summarize(results.overall[arm.name], WARMUP);
  const reasons = [];
  if (metadata.failures) reasons.push(`${metadata.failures} measured failures`);
  if (metadata.excludedCaptcha) reasons.push(`${metadata.excludedCaptcha} CAPTCHA/sorry pages excluded`);
  if (!quiet.ok) reasons.push(`CPU not quiet: ${quiet.reason}`);
  for (const [name, s] of Object.entries(results.arms)) {
    if (s.zeroStats) reasons.push(`${name} has null stats (no successful measured rounds)`);
    else if (s.highVariance) reasons.push(`${name} high wall CV=${s.wallCv}`);
  }
  results.runHealth = { status: reasons.length ? (results.arms.libcurl.zeroStats || results.arms.croak.zeroStats ? "bad" : "warn") : "ok", reasons };
  console.log("\nOVERALL:", JSON.stringify(results.arms));
  for (const target of TARGETS) console.log(target, JSON.stringify({ libcurl: results.byTarget[target].libcurl.stats.wall, croak: results.byTarget[target].croak.stats.wall }));
  console.log("DIST TOTALS:", JSON.stringify({ croak: distSizes.croakTotal, libcurl: distSizes.libcurlTotal }));
  console.log("RUN HEALTH:", JSON.stringify(results.runHealth));
  writeFileSync(join(BASE, "ab-final.json"), JSON.stringify(results, null, 2) + "\n");
  console.log("EVIDENCE:", join(BASE, "ab-final.json"));
} catch (err) {
  exitCode = 1;
  if (!results.aborted) {
    results.aborted = { reason: String(err?.message ?? err), at: new Date().toISOString(), failures: results.preflight?.failures ?? [] };
    results.runHealth = { status: "aborted", reasons: [String(err?.message ?? err)] };
  }
  console.error(err?.stack ?? String(err));
  writeFileSync(join(BASE, "ab-final.json"), JSON.stringify(results, null, 2) + "\n");
} finally {
  for (const arm of ARMS) {
    const ctx = ctxs[arm.name];
    try { ctx?.b.close(); } catch {}
    if (ctx?.proc?.pid && process.platform === "win32") {
      try { spawnSync("taskkill", ["/PID", String(ctx.proc.pid), "/T", "/F"], { stdio: "ignore" }); } catch {}
    } else if (ctx?.proc?.pid) {
      try { ctx.proc.kill("SIGKILL"); } catch {}
    }
    if (ctx?.profile) { try { rmSync(ctx.profile, { recursive: true, force: true }); } catch {} }
  }
}
process.exit(exitCode);
