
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
const DEMO = `http://127.0.0.1:${DEMO_PORT}/?transport=croak`;
const DEMO_DIR = arg("demo-dir", resolve(process.env.TEMP ?? "/tmp", "opencode/sj-demo"));
const TRANSPORT_PATH = arg("transport-path", "/global/croak-transport.mjs");
const RELAY = arg("relay", "ws://127.0.0.1:9100/gtp");
const TARGET = process.argv.slice(2).find((a) => !a.startsWith("--")) ?? "https://example.com/";
const CDP_PORT = Number(arg("cdp-port", "9810"));
const PROFILE = arg("profile", "C:/Users/jg082/AppData/Local/Temp/opencode/croak-accept-profile");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function strip(rel) {
  return stripTypeScriptTypes(readFileSync(resolve(root, rel), "utf8"), { mode: "strip" });
}

function buildBrowserBundle() {
  const frame = strip("browser/frame.ts").replace(/^export /gm, "").trim();
  const wasm = strip("browser/croak/wasm.ts").replace(/^export /gm, "").trim();
  const transport = strip("browser/croak-transport.ts")
    .replace(/^import[\s\S]*?from\s+"\.\/(?:frame\.ts|croak\/wasm\.ts)";\s*$/gm, "")
    .replace(/^export default .*;?\s*$/gm, "")
    .replace(/^export /gm, "")
    .trim();
  return `// CroakTransport — generated from src/frame.ts + src/croak/wasm.ts + src/croak-transport.ts\n` +
    `${frame}\n\n${wasm}\n\n${transport}\n\nexport { CroakTransport };\nexport default CroakTransport;\n`;
}

function prepareArtifacts() {
  const publicGlobal = resolve(DEMO_DIR, "public/global");
  mkdirSync(publicGlobal, { recursive: true });
  const bundlePath = resolve(publicGlobal, "croak-transport.mjs");
  const wasmPath = resolve(publicGlobal, "croak.wasm");
  const bundle = buildBrowserBundle();
  writeFileSync(bundlePath, bundle);
  copyFileSync(resolve(root, "dist/croak.wasm"), wasmPath);
  const check = spawnSync(process.execPath, ["--check", bundlePath], { encoding: "utf8" });
  if (check.status !== 0) throw new Error(`generated bundle syntax error: ${check.stderr}`);
  console.log(`bundle: ${bundlePath} (${Buffer.byteLength(bundle)} bytes), wasm: ${wasmPath}`);
}

function patchDemoIndex(transportPath, relay) {
  const indexPath = resolve(DEMO_DIR, "public/index.js");
  const original = readFileSync(indexPath);
  let text = original.toString("utf8");
  if (text.includes(`wantedTransport === "croak" ? ${JSON.stringify(transportPath)}`)) return null;
  const wantedAnchor = 'const wanted = useGlobal ? "/global/index.mjs"';
  if (!text.includes(wantedAnchor)) {
    throw new Error(`cannot patch ${indexPath}: expected transport selector missing`);
  }
  text = text.replace(
    wantedAnchor,
    `const wanted = wantedTransport === "croak" ? ${JSON.stringify(transportPath)} : useGlobal ? "/global/index.mjs"`,
  );
  const endpointRe = /useGlobal\s*\?\s*\{\s*endpoint:[^}]*\}/;
  if (!endpointRe.test(text)) {
    throw new Error(`cannot patch ${indexPath}: expected endpoint selector missing`);
  }
  text = text.replace(
    endpointRe,
    `(useGlobal || wantedTransport === "croak") ? { endpoint: ${JSON.stringify(relay)} }`,
  );
  writeFileSync(indexPath, text);
  return { indexPath, original };
}

mkdirSync(PROFILE, { recursive: true });
prepareArtifacts();
let patch = null;
let b;
const chrome = spawn(
  "C:/Program Files/Google/Chrome/Application/chrome.exe",
  [
    "--headless=new",
    `--remote-debugging-port=${CDP_PORT}`,
    `--user-data-dir=${PROFILE}`,
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-gpu",
    "--disable-background-networking",
    "about:blank",
  ],
  { stdio: "ignore" },
);

try {
  if (!flag("no-patch")) patch = patchDemoIndex(TRANSPORT_PATH, RELAY);

  for (let i = 0; i < 50; i++) {
    try {
      b = await CDP.connectBrowser(CDP_PORT);
      break;
    } catch {
      await sleep(200);
    }
  }
  if (!b) throw new Error("Chrome CDP did not start");

  const tc = await b.send("Target.createTarget", { url: "about:blank" });
  const ac = await b.send("Target.attachToTarget", { targetId: tc.targetId, flatten: true });
  const S = ac.sessionId;
  const consoleErrors = [];
  const requests = [];
  const websockets = [];
  const failures = [];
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
    consoleErrors.push(ev.params.exceptionDetails.text + " " + (ev.params.exceptionDetails.exception?.description ?? ""));
  });
  b.on("Runtime.consoleAPICalled", (ev) => {
    if (ev.params.type === "error") {
      consoleErrors.push(ev.params.args.map((a) => a.value ?? a.description ?? "").join(" "));
    }
  });
  b.on("Network.responseReceived", (ev) => requests.push(ev.params.response.url));
  b.on("Network.webSocketCreated", (ev) => websockets.push(ev.params.url));
  b.on("Network.loadingFailed", (ev) => failures.push(ev.params.errorText));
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
  console.log("submitted:", submitted, "demo:", DEMO, "target:", TARGET);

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
        console.log("FRAME at", i * 0.5, "s:", JSON.stringify({ src: r.src, title: r.title, bodyLen: r.body.length, bodyHead: r.body.slice(0, 200), htmlHead: r.html.slice(0, 300) }));
        ok = true;
        break;
      }
      if (i % 10 === 0) console.log("poll", i * 0.5, "s:", last.slice(0, 250));
    } catch (e) {
      last = "eval-error:" + String(e).slice(0, 100);
    }
  }
  const workerResources = [];
  for (const sid of workerSessions.keys()) {
    try {
      const names = await b.evaluate(
        sid,
        `performance.getEntriesByType("resource").map(e => e.name)`,
        true,
        5000,
      );
      if (Array.isArray(names)) workerResources.push(...names);
    } catch {}
  }
  const allResources = [...requests, ...workerResources];
  const wasmLoaded = allResources.some((u) => u.includes("/global/croak.wasm"));
  const bundleLoaded = allResources.some((u) => u.includes(TRANSPORT_PATH));
  const gtpWS = websockets.filter((u) => u.includes("/gtp"));
  const legacy = allResources.filter((u) => /libcurl|epoxy|wisp/i.test(u));
  console.log("WORKER_RESOURCES:", workerResources.filter((u) => u.includes("/global/")).join(" | ") || "none");
  console.log("CROAK_BUNDLE:", bundleLoaded, "CROAK_WASM:", wasmLoaded, "GTP_WS:", gtpWS.join(" | "));
  console.log("LEGACY_ASSETS:", legacy.slice(0, 5).join(" | ") || "none");
  console.log("NETWORK_FAILS:", failures.slice(0, 10).join(" | ") || "none");
  console.log("CONSOLE_ERRORS:", consoleErrors.slice(0, 10).join(" | ") || "none");
  const passed = ok && wasmLoaded && bundleLoaded && gtpWS.length > 0;
  console.log("OK:", passed, "last:", last.slice(0, 300));
  const evidence = {
    at: new Date().toISOString(),
    target: TARGET,
    transport: TRANSPORT_PATH,
    passed,
    croakBundle: bundleLoaded,
    croakWasm: wasmLoaded,
    gtpWS,
    legacyAssets: legacy.slice(0, 10),
    networkFails: failures.slice(0, 10),
    consoleErrors: consoleErrors.slice(0, 10),
    frame: last.slice(0, 600),
  };
  const evDir = resolve(dirname(fileURLToPath(import.meta.url)), "../evidence");
  mkdirSync(evDir, { recursive: true });
  const evFile = resolve(evDir, `croak-accept-${new URL(TARGET).hostname}.json`);
  writeFileSync(evFile, JSON.stringify(evidence, null, 2) + "\n");
  try {
    const png = await b.send("Page.captureScreenshot", { format: "png", captureBeyondViewport: false }, S);
    const pngFile = evFile.replace(/\.json$/, ".png").replace(/([\\/])evidence\1/, "$1evidence$1screenshots$1");
    writeFileSync(pngFile, Buffer.from(png.data, "base64"));
    console.log("SCREENSHOT:", pngFile);
  } catch {}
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
