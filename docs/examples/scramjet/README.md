# Scramjet with Croak

Croak does TLS in the browser. It ships one browser file, `dist/croak.wasm.js`, which exports `Croak` as the default and named export. The file inlines BoringSSL WASM and the WebPKI root set, so you only serve that one file.

Croak uses any Wisp v2 WebSocket server at `ws://<host>/wisp/`. No custom Croak server is required. The Wisp server opens the TCP socket and forwards raw bytes. It only sees the destination host and port plus TLS ciphertext. It cannot see URLs, headers, cookies, or page bodies. SNI and ALPN are still visible in the ClientHello.

## 1. Build and serve the browser file

From the Croak root, build the single file:

```powershell
node tools/build-wasm-full.mjs
node tools/build/build-ca-bundle.mjs
node tools/build/build-browser-e2e.mjs
node tools/build/build-single-file.mjs
```

Copy `dist/croak.wasm.js` to your static web root so the host page can load `/croak.wasm.js`.

Serve the host page over `http://localhost` or `https`. WebCrypto needs a secure context for random bytes and CA checks. Do not set COOP or COEP on the host page unless you also send `Cross-Origin-Resource-Policy: cross-origin`.

## 2. Start a Wisp v2 server

If your Scramjet host already exposes `/wisp/`, skip this step. Otherwise install `wisp-js` and run the included host:

```powershell
npm install @mercuryworkshop/wisp-js
node docs/examples/scramjet/wisp-host.mjs
```

`wisp-host.mjs` serves static files and routes WebSocket upgrades on `/wisp/` to `wisp-js`. It defaults to `127.0.0.1:8080` and serves the built `dist` folder. Pass another static directory as the first argument if your host files live elsewhere. It sets the `wisp-js` log level to WARN so destination hostnames are not printed.

## 3. Wire the transport into Scramjet

In your host page, import the single file and pass the transport to a Scramjet style controller. Any setup that accepts an async `ProxyTransport` works. `example.mjs` shows the same wiring with an injected controller factory, so it is not tied to one Scramjet version.

```js
import Croak from "/croak.wasm.js";

const transport = new Croak({
  endpoint: "ws://<host>/wisp/",
});

await transport.init();

const controller = new ScramjetController({
  serviceworker: "/sw.js",
  transport,
});

await controller.wait();
controller.createFrame(frameElement).go("https://example.com/");
```

`Croak` implements `init()`, `ready`, `request(remote, method, body, headers, signal)`, and `connect(...)`. Response headers come back as `[name, value]` pairs with a `location` property for redirects.

Wisp v2 is the only browser server path. No custom Croak server is needed. The `server/`, `modules/` and `src/` trees hold the native C++ engine and its independent tests.
