
import { spawn, spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { CDP } from "./lib/cdp.mjs";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const arg = (name, fallback) => {
  const hit = process.argv.find((a) => a.startsWith(`--${name}=`));
  return hit ? hit.slice(name.length + 3) : fallback;
};
const flag = (name) => process.argv.includes(`--${name}`);

const DEMO_PORT = arg("port", "8090");
const DEMO = `http://127.0.0.1:${DEMO_PORT}/?transport=croak-quic`;
const DEMO_DIR = arg("demo-dir", resolve(process.env.TEMP ?? "/tmp", "opencode/sj-demo"));
const TRANSPORT_PATH = arg("transport-path", "/global/croak-quic.mjs");
const ENDPOINT = arg("endpoint", "https://127.0.0.1:4433/gtp");
const FALLBACK = arg("fallback", "ws://127.0.0.1:9100/gtp");
const TARGET = process.argv.slice(2).find((a) => !a.startsWith("--")) ?? "https://example.com/";
const CDP_PORT = Number(arg("cdp-port", "9812"));
const PROFILE = arg("profile", `C:/Users/jg082/AppData/Local/Temp/opencode/croak-quic-accept-profile-${process.pid}`);

const SPKI_LIST = arg("spki-list",
  "D8tJlnhcW5E5Hi2l8CvRTuppK6IOgKIvQW0raGzjYW0=,p16Ayj9GEVeDkEEvSuB9dYLUkyZldPQMr96aNWt8d8g=");
const EXTRA_CHROME_ARGS = process.argv.filter((a) => a.startsWith("--chrome-arg="))
  .map((a) => a.slice("--chrome-arg=".length));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const MODULES = [
  "browser/frame.ts",
  "browser/croak/wasm.ts",
  "browser/croak/full-wasm.ts",
  "browser/croak-transport.ts",
  "browser/croak/quic-streams.ts",
  "browser/croak/quic-transport.ts",
];

function strip(rel) {
  return stripTypeScriptTypes(readFileSync(resolve(root, rel), "utf8"), { mode: "strip" });
}

function buildBrowserBundle() {
  const parts = MODULES.map((rel) => strip(rel)
    .replace(/^import[\s\S]*?from\s+["'][^"']+["'];\s*$/gm, "")
    .replace(/^export\s+default\s+.*;?\s*$/gm, "")
    .replace(/^export\s+/gm, "")
    .trim());
  return `// CroakQuicTransport — generated from ${MODULES.join(", ")}\n` +
    parts.join("\n\n") + "\n\nexport { CroakQuicTransport };\nexport default CroakQuicTransport;\n";
}

function prepareArtifacts() {
  const publicGlobal = resolve(DEMO_DIR, "public/global");
  mkdirSync(publicGlobal, { recursive: true });
  const bundlePath = resolve(publicGlobal, "croak-quic.mjs");
  const bundle = buildBrowserBundle();
  writeFileSync(bundlePath, bundle);
  copyFileSync(resolve(root, "dist/croak-full.wasm"), resolve(publicGlobal, "croak-full.wasm"));
  copyFileSync(resolve(root, "dist/croak.wasm"), resolve(publicGlobal, "croak.wasm"));
  const check = spawnSync(process.execPath, ["--check", bundlePath], { encoding: "utf8" });
  if (check.status !== 0) throw new Error(`generated bundle syntax error: ${check.stderr}`);
  console.log(`bundle: ${bundlePath} (${Buffer.byteLength(bundle)} bytes), wasm: croak-full.wasm + croak.wasm`);
  return bundlePath;
}

function patchDemoIndex(transportPath, endpoint, fallback) {
  const indexPath = resolve(DEMO_DIR, "public/index.js");
  const original = readFileSync(indexPath);
  let text = original.toString("utf8");
  const selector = `wantedTransport === "croak-quic" ? ${JSON.stringify(transportPath)} : `;
  const wantedAnchor = 'const wanted = useGlobal ? "/global/index.mjs"';
  if (!text.includes(selector)) {
    if (!text.includes(wantedAnchor)) throw new Error(`cannot patch ${indexPath}: expected transport selector missing`);
    text = text.replace(wantedAnchor, `const wanted = ${selector}useGlobal ? "/global/index.mjs"`);
  }
  const endpointRe = /useGlobal\s*\?\s*\{\s*endpoint:[^}]*\}/;
  const opts = `{ endpoint: ${JSON.stringify(endpoint)}, fallbackEndpoint: ${JSON.stringify(fallback)} }`;
  if (!text.includes(`wantedTransport === "croak-quic" ? ${opts}`)) {
    if (!endpointRe.test(text)) throw new Error(`cannot patch ${indexPath}: expected endpoint selector missing`);
    text = text.replace(endpointRe, `(useGlobal || wantedTransport === "croak-quic") ? ${opts}`);
  }
  writeFileSync(indexPath, text);
  return { indexPath, original };
}

prepareArtifacts();
if (flag("build-only")) process.exit(0);

mkdirSync(PROFILE, { recursive: true });
let patch = null;
let b;
const chromeArgs = [
  "--headless=new",
  `--remote-debugging-port=${CDP_PORT}`,
  `--user-data-dir=${PROFILE}`,
  "--no-first-run",
  "--no-default-browser-check",
  "--disable-gpu",
  "--disable-background-networking",
];
if (flag("ignore-cert-errors")) chromeArgs.push("--ignore-certificate-errors");
if (!flag("no-dev-mode")) {
  chromeArgs.push("--webtransport-developer-mode");
  if (SPKI_LIST) chromeArgs.push(`--ignore-certificate-errors-spki-list=${SPKI_LIST}`);
}
chromeArgs.push(...EXTRA_CHROME_ARGS, "about:blank");
const chrome = spawn("C:/Program Files/Google/Chrome/Application/chrome.exe", chromeArgs, { stdio: "ignore" });

try {
  if (!flag("no-patch")) patch = patchDemoIndex(TRANSPORT_PATH, ENDPOINT, FALLBACK);

  for (let i = 0; i < 50; i++) {
    try { b = await CDP.connectBrowser(CDP_PORT); break; } catch { await sleep(200); }
  }
  if (!b) throw new Error("Chrome CDP did not start");

  const tc = await b.send("Target.createTarget", { url: "about:blank" });
  const ac = await b.send("Target.attachToTarget", { targetId: tc.targetId, flatten: true });
  const S = ac.sessionId;
  const consoleErrors = [];
  const requests = [];
  const websockets = [];
  const wtCreated = [];
  const wtEstablished = [];
  const wtClosed = [];
  const failures = [];
  const requestUrls = new Map();
  const workerSessions = new Map();

  await b.send("Target.setAutoAttach", { autoAttach: true, waitForDebuggerOnStart: false, flatten: true });
  b.on("Target.attachedToTarget", (ev) => {
    const info = ev.params.targetInfo;
    const sid = ev.params.sessionId;
    if (info.type === "worker" || info.type === "shared_worker" || info.type === "service_worker") {
      workerSessions.set(sid, info.url);
      void b.send("Runtime.enable", {}, sid).catch(() => {});
      void b.send("Network.enable", {}, sid).catch(() => {});
    }
  });
  b.on("Runtime.exceptionThrown", (ev) => {
    const d = ev.params.exceptionDetails;
    consoleErrors.push("[session " + (ev.sessionId ?? "page") + "] " + d.text + " " + (d.exception?.description ?? ""));
  });
  b.on("Runtime.consoleAPICalled", (ev) => {
    if (ev.sessionId && ev.params.type === "error") {
      consoleErrors.push("[worker " + ev.sessionId + "] " +
        ev.params.args.map((a) => a.value ?? a.description ?? "").join(" "));
    }
  });
  b.on("Runtime.consoleAPICalled", (ev) => {
    if (ev.params.type === "error") {
      consoleErrors.push(ev.params.args.map((a) => a.value ?? a.description ?? "").join(" "));
    }
  });
  b.on("Network.requestWillBeSent", (ev) => requestUrls.set(ev.params.requestId, ev.params.request.url));
  b.on("Network.responseReceived", (ev) => requests.push(ev.params.response.url));
  b.on("Network.webSocketCreated", (ev) => websockets.push(ev.params.url));
  b.on("Network.webTransportCreated", (ev) => wtCreated.push({ id: ev.params.transportId, url: ev.params.url }));
  b.on("Network.webTransportConnectionEstablished", (ev) => wtEstablished.push(ev.params.transportId));
  b.on("Network.webTransportClosed", (ev) => wtClosed.push(ev.params.transportId));
  b.on("Network.loadingFailed", (ev) => failures.push({
    errorText: ev.params.errorText,
    url: requestUrls.get(ev.params.requestId) ?? "",
  }));
  await b.send("Runtime.enable", {}, S);
  await b.send("Page.enable", {}, S);
  await b.send("Network.enable", {}, S);

  await b.send("Page.navigate", { url: DEMO }, S);
  await sleep(2500);
  const submitted = await b.evaluate(
    S,
    `(() => { const i = document.querySelector('#sj-address'); if (!i) return false; i.value = ${JSON.stringify(TARGET)}; const f = document.querySelector('#sj-form'); if (!f) return false; f.requestSubmit(); return true; })()`,
    true,
    10000,
  );
  console.log("submitted:", submitted, "demo:", DEMO, "target:", TARGET, "endpoint:", ENDPOINT);

  let ok = false;
  let last = "";
  for (let i = 0; i < 60; i++) {
    await sleep(500);
    try {
      const r = await b.evaluate(
        S,
        `(() => { const f = document.querySelector('#sj-frame'); if (!f) return { frame: false };
          let title = '', body = '', html = '';
          try { const d = f.contentDocument; title = d?.title ?? ''; body = (d?.body?.innerText ?? '').slice(0, 400); html = (d?.documentElement?.outerHTML ?? '').slice(0, 500); } catch(e) { body = 'X:' + String(e).slice(0, 120); }
          return { frame: true, src: String(f.src||'').slice(0,120), title, body, html, err: (document.querySelector('#sj-error')||{}).textContent || '' }; })()`,
        true,
        5000,
      );
      last = JSON.stringify(r);
      if ((r.body && !r.body.startsWith("X:")) || (r.title && r.html.length > 300)) {
        if (r.err) continue;
        console.log("FRAME at", i * 0.5, "s:", JSON.stringify({ src: r.src, title: r.title, bodyHead: r.body.slice(0, 160) }));
        ok = true;
        break;
      }
      if (i % 10 === 0) console.log("poll", i * 0.5, "s:", last.slice(0, 220));
    } catch (e) { last = "eval-error:" + String(e).slice(0, 100); }
  }

  const workerResources = [];
  for (const sid of workerSessions.keys()) {
    try {
      const names = await b.evaluate(sid, `performance.getEntriesByType("resource").map(e => e.name)`, true, 5000);
      if (Array.isArray(names)) workerResources.push(...names);
    } catch {}
  }
  const allResources = [...requests, ...workerResources];
  const bundleLoaded = allResources.some((u) => u.includes(TRANSPORT_PATH));
  const fullWasmLoaded = allResources.some((u) => u.includes("/global/croak-full.wasm"));
  const coreWasmLoaded = allResources.some((u) => u.includes("/global/croak.wasm"));
  const gtpWS = websockets.filter((u) => u.includes("/gtp"));
  const quicObserved = wtEstablished.length > 0;
  const quicAttempted = wtCreated.length > 0;
  const fallbackUsed = !quicObserved && gtpWS.length > 0;
  const legacy = allResources.filter((u) => /libcurl|epoxy|wisp/i.test(u));

  console.log("WORKER_RESOURCES:", workerResources.filter((u) => u.includes("/global/")).join(" | ") || "none");
  console.log("BUNDLE:", bundleLoaded, "FULL_WASM:", fullWasmLoaded, "CORE_WASM:", coreWasmLoaded);
  console.log("WEBTRANSPORT_CREATED:", wtCreated.map((w) => w.url).join(" | ") || "none");
  console.log("WEBTRANSPORT_ESTABLISHED:", wtEstablished.join(" | ") || "none");
  console.log("GTP_WS_FALLBACK:", gtpWS.join(" | ") || "none");
  console.log("MODE:", quicObserved ? "webtransport" : fallbackUsed ? "websocket-fallback" : "none");
  console.log("LEGACY_ASSETS:", legacy.slice(0, 5).join(" | ") || "none");
  console.log("NETWORK_FAILS:", failures.slice(0, 10).map((f) => `${f.errorText} ${f.url}`).join(" | ") || "none");
  console.log("CONSOLE_ERRORS:", consoleErrors.slice(0, 10).join(" | ") || "none");

  const contentOk = ok && bundleLoaded && fullWasmLoaded;
  const quicSuccess = contentOk && quicObserved;
  const passed = flag("require-quic") ? quicSuccess : contentOk;
  const claim = quicSuccess ? "webtransport-quic-verified"
    : fallbackUsed ? "websocket-fallback-only-no-quic-evidence" : "no-transport-evidence";
  console.log("OK:", passed, "QUIC_SUCCESS:", quicSuccess, "CLAIM:", claim);

  const evidence = {
    at: new Date().toISOString(),
    target: TARGET,
    transport: TRANSPORT_PATH,
    endpoint: ENDPOINT,
    fallback: FALLBACK,
    chromeArgs,
    claim,
    passed,
    quicSuccess,
    quicAttempted,
    webTransportObserved: quicObserved,
    webTransportCreated: wtCreated,
    webTransportEstablished: wtEstablished,
    webTransportClosed: wtClosed,
    fallbackUsed,
    gtpWS,
    croakBundle: bundleLoaded,
    croakFullWasm: fullWasmLoaded,
    croakCoreWasm: coreWasmLoaded,
    legacyAssets: legacy.slice(0, 10),
    networkFails: failures.slice(0, 10),
    consoleErrors: consoleErrors.slice(0, 10),
    frame: last.slice(0, 600),
  };
  const evDir = resolve(dirname(fileURLToPath(import.meta.url)), "../evidence");
  mkdirSync(evDir, { recursive: true });
  const evFile = resolve(evDir, `croak-quic-accept-${new URL(TARGET).hostname}.json`);
  writeFileSync(evFile, JSON.stringify(evidence, null, 2) + "\n");
  console.log("EVIDENCE:", evFile);
  if (!passed) process.exitCode = 1;
} finally {
  b?.close();
  chrome.kill("SIGKILL");
  if (patch) {
    writeFileSync(patch.indexPath, patch.original);
    console.log(`restored ${patch.indexPath}`);
  }
}
