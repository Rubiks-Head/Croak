
import { spawn } from "node:child_process";
import { mkdirSync } from "node:fs";
import { CDP } from "./lib/cdp.mjs";

const CDP_PORT = 9809;
const PROFILE = "C:/Users/jg082/AppData/Local/Temp/opencode/cgt-accept-profile";
const DEMO = "http://127.0.0.1:8090/?transport=global";
const TARGET = process.argv[2] ?? "https://example.com/";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

mkdirSync(PROFILE, { recursive: true });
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

let b;
try {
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
  const network = [];
  await b.send("Runtime.enable", {}, S);
  await b.send("Page.enable", {}, S);
  await b.send("Network.enable", {}, S);
  b.on("Runtime.exceptionThrown", (ev) => {
    if (ev.sessionId === S) consoleErrors.push(ev.params.exceptionDetails.text + " " + (ev.params.exceptionDetails.exception?.description ?? ""));
  });
  b.on("Runtime.consoleAPICalled", (ev) => {
    if (ev.sessionId === S && ev.params.type === "error") {
      consoleErrors.push(ev.params.args.map((a) => a.value ?? a.description ?? "").join(" "));
    }
  });
  b.on("Network.webSocketCreated", (ev) => {
    if (ev.sessionId === S) network.push("WS " + ev.params.url);
  });
  b.on("Network.loadingFailed", (ev) => {
    if (ev.sessionId === S) network.push("FAIL " + ev.params.errorText);
  });

  await b.send("Page.navigate", { url: DEMO }, S);
  await sleep(2500);
  const submitted = await b.evaluate(
    S,
    `(() => { const i = document.querySelector('#sj-address'); if (!i) return false; i.value = ${JSON.stringify(TARGET)}; const f = document.querySelector('#sj-form'); if (!f) return false; f.requestSubmit(); return true; })()`,
    true,
    10000,
  );
  console.log("submitted:", submitted, "target:", TARGET);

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
      if (r.body && !r.body.startsWith("X:") && !r.err) {
        console.log("FRAME at", i * 0.5, "s:", JSON.stringify({ src: r.src, title: r.title, bodyLen: r.body.length, bodyHead: r.body.slice(0, 200), htmlHead: r.html.slice(0, 300) }));
        ok = true;
        break;
      }
      if (i % 10 === 0) console.log("poll", i * 0.5, "s:", last.slice(0, 250));
    } catch (e) {
      last = "eval-error:" + String(e).slice(0, 100);
    }
  }
  console.log("OK:", ok, "last:", last.slice(0, 300));
  console.log("WS:", network.filter((x) => x.startsWith("WS")).join(" | "));
  console.log("NETWORK_FAILS:", network.filter((x) => x.startsWith("FAIL")).slice(0, 10).join(" | "));
  console.log("CONSOLE_ERRORS:", consoleErrors.slice(0, 10).join(" | "));
  if (!ok) process.exitCode = 1;
} finally {
  b?.close();
  chrome.kill("SIGKILL");
}
