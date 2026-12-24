import Croak from "/croak.wasm.js";

const endpoint = "ws://<host>/wisp/";
const targetUrl = "https://example.com/";

export async function createCroakTransport() {
  const transport = new Croak({ endpoint });
  await transport.init();
  return transport;
}

export async function startScramjetWithCroak(createController, frameElement) {
  const transport = await createCroakTransport();

  const controllerOptions = {
    serviceworker: "/sw.js",
    transport,
    scramjetConfig: {},
  };

  const controller = createController(controllerOptions);
  await controller.wait();

  const frame = frameElement ?? document.createElement("iframe");
  if (!frame.isConnected) document.body.append(frame);
  return controller.createFrame(frame).go(targetUrl);
}

if (typeof globalThis.createScramjetController === "function") {
  await startScramjetWithCroak(globalThis.createScramjetController);
}
