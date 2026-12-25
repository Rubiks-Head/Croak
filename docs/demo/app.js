import { BareMuxConnection } from "/vendor/baremux/index.mjs";

const form = document.getElementById("form");
const engineInput = document.getElementById("engine");
const transportInput = document.getElementById("transport");
const transportRow = document.getElementById("transport-row");
const endpointInput = document.getElementById("endpoint");
const targetInput = document.getElementById("target");
const statusArea = document.getElementById("status");
const viewBox = document.getElementById("view-box");

const defaultEndpoint = `${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/wisp/`;
endpointInput.value = defaultEndpoint;

function log(message) {
  statusArea.textContent += `${message}\n`;
}

function syncMode() {
  transportRow.hidden = engineInput.value === "dynamo";
}

function checkEndpoint(value) {
  let url;
  try {
    url = new URL(value.trim());
  } catch {
    throw new Error("Relay endpoint is not a valid URL.");
  }
  if (url.protocol !== "ws:" && url.protocol !== "wss:") {
    throw new Error("Relay endpoint must start with ws:// or wss://.");
  }
  if (!url.pathname.endsWith("/")) {
    throw new Error("Relay endpoint must end with a slash.");
  }
  const local = location.hostname === "localhost" || location.hostname === "127.0.0.1";
  if (url.host === location.host && !local) {
    throw new Error("GitHub Pages has no relay. Enter your own ws:// or wss:// Wisp endpoint.");
  }
  return url.href;
}

function checkTarget(value) {
  try {
    const url = new URL(value.trim());
    if (url.protocol !== "http:" && url.protocol !== "https:") throw new Error();
    return url.href;
  } catch {
    throw new Error("Target must be a full http:// or https:// URL.");
  }
}

async function waitActive(reg) {
  const sw = reg.installing || reg.waiting || reg.active;
  if (sw && sw.state !== "activated") {
    await new Promise((resolve, reject) => {
      const done = () => {
        if (sw.state === "activated") {
          sw.removeEventListener("statechange", done);
          resolve();
        } else if (sw.state === "redundant") {
          sw.removeEventListener("statechange", done);
          reject(new Error("Service worker failed to activate."));
        }
      };
      sw.addEventListener("statechange", done);
      done();
    });
  }
}

async function waitController() {
  if (navigator.serviceWorker.controller) return;
  await new Promise((resolve) => {
    navigator.serviceWorker.addEventListener("controllerchange", resolve, { once: true });
  });
}

async function unregisterOther(which) {
  const regs = await navigator.serviceWorker.getRegistrations();
  for (const reg of regs) {
    const script = reg.active?.scriptURL || reg.waiting?.scriptURL || reg.installing?.scriptURL || "";
    const isDynamo = script.includes("/vendor/dynamo/");
    if (which === "scramjet" && isDynamo) await reg.unregister();
    if (which === "dynamo" && !isDynamo) await reg.unregister();
  }
}

function transportConfig(wisp) {
  const choice = transportInput.value;
  if (choice === "epoxy") return { path: "/vendor/epoxy/index.mjs", args: [{ wisp }] };
  if (choice === "croak") return { path: "/vendor/croak/croak.mjs", args: [{ endpoint: wisp }] };
  return { path: "/vendor/libcurl/index.mjs", args: [{ websocket: wisp }] };
}

async function runScramjet(wisp, target) {
  const { ScramjetController } = $scramjetLoadController();
  const controller = new ScramjetController({
    serviceworker: "/sw.js",
    files: {
      wasm: "/vendor/scramjet/scramjet.wasm.wasm",
      all: "/vendor/scramjet/scramjet.all.js",
      sync: "/vendor/scramjet/scramjet.sync.js",
    },
  });
  await controller.init();
  const reg = await navigator.serviceWorker.register("/sw.js", { updateViaCache: "none" });
  await waitActive(reg);
  await waitController();
  const connection = new BareMuxConnection("/vendor/baremux/worker.js");
  const config = transportConfig(wisp);
  if ((await connection.getTransport()) !== config.path) {
    await connection.setTransport(config.path, config.args);
  }
  log(`Scramjet ready with ${transportInput.value} over ${wisp}`);
  const frame = controller.createFrame();
  frame.frame.id = "view";
  viewBox.replaceChildren(frame.frame);
  frame.go(target);
}

async function runDynamo(wisp, target) {
  const { Dynamo } = await import("/vendor/dynamo/host.mjs");
  const originalRegister = Dynamo.register;
  Dynamo.register = async (script, scope) => {
    const url = new URL(script, location.origin);
    url.pathname = "/vendor/dynamo/sw-croak.js";
    url.searchParams.set("endpoint", wisp);
    return originalRegister(url.pathname + url.search, scope);
  };
  let dy;
  try {
    dy = new Dynamo({ base: "/vendor/dynamo/", codec: "plain", transport: "auto" });
    await dy.ready;
  } finally {
    Dynamo.register = originalRegister;
  }
  log(`Dynamo ready with Croak over ${wisp}`);
  const frame = dy.frame(document.getElementById("view"));
  frame.go(target);
}

engineInput.addEventListener("change", syncMode);
syncMode();
log(`Default endpoint: ${defaultEndpoint}`);

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    const wisp = checkEndpoint(endpointInput.value);
    const target = checkTarget(targetInput.value);
    log("Starting...");
    await unregisterOther(engineInput.value);
    if (engineInput.value === "dynamo") await runDynamo(wisp, target);
    else await runScramjet(wisp, target);
    log(`Loading ${target}`);
  } catch (error) {
    log(`Error: ${error?.message || String(error)}`);
  }
});
