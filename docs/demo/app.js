const BASE = new URL("./", location.href).href;
const form = document.getElementById("form");
const handlerInput = document.getElementById("handler");
const tlsInput = document.getElementById("tls");
const tlsRow = document.getElementById("tls-row");
const endpointInput = document.getElementById("endpoint");
const targetInput = document.getElementById("target");
const statusArea = document.getElementById("status");
const viewBox = document.getElementById("view-box");

function log(message) {
  statusArea.textContent += `${message}\n`;
}

function syncHandler() {
  tlsRow.hidden = handlerInput.value === "dynamo";
}

function checkEndpoint(value) {
  let url;
  try {
    url = new URL(value.trim());
  } catch {
    throw new Error("Wisp server is not a valid URL.");
  }
  if (url.protocol !== "ws:" && url.protocol !== "wss:") {
    throw new Error("Wisp server must start with ws:// or wss://.");
  }
  if (!url.pathname.endsWith("/")) url.pathname += "/";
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

async function waitController() {
  while (!navigator.serviceWorker.controller) {
    await new Promise((resolve) => {
      navigator.serviceWorker.addEventListener("controllerchange", resolve, { once: true });
      setTimeout(resolve, 500);
    });
  }
  return navigator.serviceWorker.controller;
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

async function createTransport(wisp) {
  const choice = tlsInput.value;
  if (choice === "croak") {
    const { Croak } = await import(new URL("vendor/croak/croak.wasm.js", BASE));
    return new Croak({ endpoint: wisp });
  }
  if (choice === "epoxy") {
    const { default: Epoxy } = await import(new URL("vendor/epoxy/index.mjs", BASE));
    return new Epoxy({ wisp });
  }
  const { default: Libcurl } = await import(new URL("vendor/libcurl/scramjet.mjs", BASE));
  return new Libcurl({ websocket: wisp });
}

async function runScramjet(wisp, target) {
  await navigator.serviceWorker.register(new URL("sw.js", BASE), {
    scope: BASE,
    updateViaCache: "none",
  });
  const sw = await waitController();
  const transport = await createTransport(wisp);
  const controller = new $scramjetController.Controller({
    config: {
      prefix: new URL("~/sj/", BASE).pathname,
      scramjetPath: `${BASE}vendor/scramjet2/scramjet.js`,
      injectPath: `${BASE}vendor/scramjet2/controller.inject.js`,
      wasmPath: `${BASE}vendor/scramjet2/scramjet.wasm`,
      virtualWasmPath: "scramjet.wasm.js",
    },
    serviceworker: sw,
    transport,
    scramjetConfig: {
      flags: {
        ...$scramjet.defaultConfigDev.flags,
        allowFailedIntercepts: true,
      },
    },
  });
  await controller.wait();
  log(`Scramjet ready with ${tlsInput.value} over ${wisp}`);
  const el = document.createElement("iframe");
  viewBox.replaceChildren(el);
  const frame = controller.createFrame(el);
  frame.go(target);
}

async function runDynamo(wisp, target) {
  const { Dynamo } = await import(new URL("vendor/dynamo/host.mjs", BASE));
  const originalRegister = Dynamo.register;
  Dynamo.register = async (script, scope) => {
    const url = new URL(new URL("vendor/dynamo/sw-croak.js", BASE).href);
    url.searchParams.set("endpoint", wisp);
    return originalRegister(url.pathname + url.search, scope);
  };
  let dy;
  try {
    dy = new Dynamo({ base: new URL("vendor/dynamo/", BASE).pathname, codec: "plain", transport: "auto" });
    await dy.ready;
  } finally {
    Dynamo.register = originalRegister;
  }
  log(`Dynamo ready with Croak over ${wisp}`);
  const el = document.createElement("iframe");
  viewBox.replaceChildren(el);
  const frame = dy.frame(el);
  frame.go(target);
}

handlerInput.addEventListener("change", syncHandler);
syncHandler();

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    const wisp = checkEndpoint(endpointInput.value);
    const target = checkTarget(targetInput.value);
    log("Starting...");
    await unregisterOther(handlerInput.value);
    if (handlerInput.value === "dynamo") await runDynamo(wisp, target);
    else await runScramjet(wisp, target);
    log(`Loading ${target}`);
  } catch (error) {
    log(`Error: ${error?.message || String(error)}`);
  }
});
