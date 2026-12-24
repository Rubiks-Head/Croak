# Dynamo with Croak

## What Dynamo is

Dynamo (`dynamo-proxy` 0.5.0, github.com/astrine-works/dynamo) is a service worker web proxy engine. The server is Node (`server/index.js`) and the browser side is a service worker (`src/sw/index.js`) plus an in page runtime (`src/client/`). Proxied URLs keep the real path and query and only encode the origin (`docs/page-api.md:98-111`). The host page loads `/dynamo/host.js` or `/dynamo/host.mjs`, which registers `<base>sw.js` (`src/host/index.js:52-73`).

## What Dynamo actually exposes

Dynamo documents two transports in `docs/transports.md`.

Conduit is the default. TLS happens in the browser through Epoxy or libcurl.js running in a SharedWorker, over Wisp v2 TCP tunnels to `<base>c`. See `src/conduit/epoxy.js:43-93`, `src/conduit/worker.js`, `src/conduit/index.js:14-193`, `server/wisp.js:4-44` and `72-183`, and `server/index.js:526-538`.

The relay uses ordinary `fetch()` to `<base>r`, plus one multiplexed WebSocket at `<base>m` when the relay is reached over HTTP/1.1. See `src/sw/transport.js:36-111` and `server/mux.js`.

Dynamo has no `ProxyTransport` constructor option and no plugin slot for a conduit TLS client. The `new Dynamo(options)` options are `base`, `codec`, `search`, `transport`, `conduit`, `directWebSockets`, `webrtc`, and `debug` (`docs/page-api.md:18-38`). Croak cannot be passed straight into Dynamo. An adapter is needed.

The real hook is `self.dynamoTransport`. In `src/sw/transport.js:36-37`, `createTransport` returns `globalThis.dynamoTransport` immediately if it exists. `src/sw/index.js:30-34` calls `createTransport`, and `src/sw/index.js:485-492` calls `transport.request(target.href, { method, keyed, loose, body, cache, signal })`. The `keyed` and `loose` values are `[name, value][]` request header pairs. `body` is an ArrayBuffer or undefined. The return object needs `status`, `statusText`, `headers` as `[name, value][]`, `body` as a ReadableStream, and `arrayBuffer()`. `docs/transports.md:156-176` documents the hook and tells you to define it before `sw.js` runs by copying `dist/` elsewhere and prepending your code to its `sw.js`, then passing that directory as the server `dist` option. Pair it with `transport: 'auto'`.

Dynamo already serves a Wisp v2 endpoint at `/dynamo/c`. `server/index.js:534-537` accepts the `wisp-v2` WebSocket subprotocol, and `server/wisp.js:42-44` sends the Wisp v2 INFO packet `[2, 0]`. Croak speaks the same handshake (`browser/croak-e2e/transport.ts:263-335`) and does TLS in browser WASM BoringSSL, so Croak can connect to Dynamo's own Wisp server. No custom Croak server is required.

## Step by step wiring

1. Build the Croak single browser file from the Croak root. Copy `dist/croak.wasm.js` to your web root so it loads as `/croak.wasm.js`.

```powershell
node tools/build-wasm-full.mjs
node tools/build/build-ca-bundle.mjs
node tools/build/build-browser-e2e.mjs
node tools/build/build-single-file.mjs
```

2. Install or build Dynamo to get its `dist/` folder. Node 18 or newer is required.

```powershell
npm install dynamo-proxy
```

3. Copy Dynamo's `dist/` to a new directory and prepend `example.mjs` to that copy's `sw.js`. The example uses dynamic `import('/croak.wasm.js')` inside the service worker and sets `self.dynamoTransport` before Dynamo's bundled code runs. Redo this step after every Dynamo upgrade.

```js
import { cpSync, readFileSync, writeFileSync } from "node:fs";

cpSync("node_modules/dynamo-proxy/dist", "dynamo-dist-croak", { recursive: true });
const bridge = readFileSync("Croak/docs/examples/dynamo/example.mjs", "utf8");
const sw = readFileSync("dynamo-dist-croak/sw.js", "utf8");
writeFileSync("dynamo-dist-croak/sw.js", `${bridge}\n${sw}`);
```

4. Start a Node server using the copied directory. Keep the `upgrade` handler, because `/dynamo/c` Wisp, `/dynamo/r` fallback, and `/dynamo/w` WebSockets all arrive as upgrades (`docs/getting-started.md:70-72`, `server/index.js:526-542`).

```js
import { createServer } from "node:http";
import { dynamo } from "dynamo-proxy";

const dy = dynamo({ dist: "dynamo-dist-croak" });

createServer((req, res) => {
  if (dy.handle(req, res)) return;
  res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
  res.end(`<!doctype html>
<script type="module">
  import { Dynamo } from "/dynamo/host.mjs";
  const dy = new Dynamo({ transport: "auto" });
  await dy.ready;
  const frame = dy.frame(document.getElementById("view"));
  frame.go("https://example.com");
</script>
<iframe id="view" style="width:100%;height:90vh"></iframe>`);
})
  .on("upgrade", (req, socket, head) => dy.upgrade(req, socket, head) || socket.destroy())
  .listen(8080);
```

Open `http://localhost:8080/`. Both the server and `new Dynamo()` default `base` to `/dynamo/`, so they match. Do not enable conduit in the page. `transport: 'auto'` leaves the conduit SharedWorker off and routes every request through `self.dynamoTransport` (`src/host/index.js:34-52`, `src/sw/index.js:65`).

5. In `example.mjs`, `croakEndpoint` points to `ws(s)://<host>/dynamo/c`. To use a separate Wisp v2 server such as `ws://<host>/wisp/`, change that value. Wisp v2 is the only browser server path, and no custom Croak server is needed.

6. Serve the host page over `http://localhost` or `https`. WebCrypto needs a secure context for random bytes and CA checks. Do not set COOP or COEP on the host page unless you also send `Cross-Origin-Resource-Policy: cross-origin`.

## What the adapter does

Dynamo passes a URL string and two header arrays. Croak expects a `URL` object, `method`, `body`, `headers` as `[name, value]` pairs, and `signal`. The adapter merges `keyed` and `loose`, drops `accept-encoding` so upstream sends uncompressed bytes, and adds `arrayBuffer()`, which Dynamo calls for scripts and stylesheets (`src/sw/index.js:611` and `624`). Dropping `accept-encoding` matters because Dynamo strips `content-encoding` from response headers in a custom transport (`src/sw/index.js:309-332`) without decompressing the body.

HTTPS URLs go through `Croak.request`. HTTP URLs go to Dynamo's own relay at `/dynamo/r`, because `Croak.request` requires `https:` (`browser/croak-e2e/transport.ts:518-520`). The relay branch reproduces the `x-dy` header encoding used in `src/sw/transport.js:43-83`.

The `location` property that Croak adds to response headers for redirects is harmless here. Dynamo reads `location` from the `[name, value]` pairs (`src/sw/index.js:688-691`).

## Honest limits

Dynamo has no pluggable browser `ProxyTransport` and no Conduit TLS plugin. Putting Croak in place of Epoxy or libcurl inside Dynamo's conduit would require adding a new conduit client adapter under `src/conduit/` and a way to select it in `src/conduit/page.js` and the page options.

The `self.dynamoTransport` hook only has `request()`. Proxied WebSockets bypass it and go through `/dynamo/w` on the Node server (`src/client/net.js:145-190`, `server/index.js:539-541`), or through conduit's SharedWorker when conduit is enabled. Croak's `connect()` method (`browser/croak-e2e/transport.ts:580-594`) is not used. Routing page WebSockets through Croak would require a `connect` hook on the custom transport plus a branch in `src/client/net.js`.

Croak opens a new Wisp TCP tunnel and TLS handshake per HTTP request, with no connection pooling. Pages with many subresources will be slower than with Epoxy or libcurl.js.

Dynamo's conduit fallback logic (`src/conduit/index.js:213-274`) is bypassed because the custom transport replaces the relay transport entirely (`src/sw/index.js:65`).

Access control still applies. Dynamo's `filter` option runs inside `server/wisp.js:95-102` with `tcp://hostname:port` and no request object, and private addresses are blocked unless `allowPrivate` is set (`server/index.js:126-136`). Croak blocks private IPs by default as well.

This wiring uses dynamic `import()` inside a classic service worker. Modern Chromium and Firefox support it. For browsers without it, build a classic script version of the Croak bundle and load it with `importScripts` instead.
