# Static proxy engine demo

This folder is the site root for GitHub Pages. It serves a simple page to pick a proxy engine and a transport.

## Enable GitHub Pages

1. In the repository Settings, open Pages.
2. Set Source to GitHub Actions.
3. Run the workflow `.github/workflows/pages.yml` from the Actions tab, or push a change to `docs/demo` on `main`.

The workflow uploads `docs/demo` as the site root. Paths in the page start with `/`, for example `/app.js`, `/sw.js`, and `/vendor/scramjet/scramjet.all.js`.

## Supply your own Wisp relay

GitHub Pages serves static files only. It does not run a relay. The endpoint field defaults to `wss://<your-host>/wisp/`, which will not work on Pages. Enter a Wisp v2 WebSocket address that you run yourself, for example `wss://relay.example/wisp/`. The address must end with `/`.

For local testing you can run a Wisp server on `ws://127.0.0.1:9100/wisp/` or `ws://localhost:8080/wisp/`. Plain `ws://` is allowed on `localhost` and `127.0.0.1`. On Pages use `wss://`.

The relay opens TCP sockets and forwards raw bytes. With Croak, TLS stays in the browser WASM build, so the relay only sees the destination host and port plus encrypted traffic. With libcurl.js and epoxy, TLS is handled by those transports.

## HTTPS and CORS notes

- Service workers and WebCrypto need HTTPS. `http://localhost` and `http://127.0.0.1` also work for local testing.
- The Wisp relay must accept WebSocket upgrades from your Pages origin. WebSockets do not use CORS, but the relay may still check the `Origin` header.
- All service worker scripts must be on the same origin as the page. That is why the demo carries its own copies under `vendor/`.
- Do not set COOP or COEP on the host page unless the relay and target resources also send the matching cross origin headers.
- For the Dynamo HTTP relay used by plain `http` links, the relay must allow your origin and expose `x-dy`, `x-dy-n`, `x-dy-h`, `x-dy-status`, `x-dy-st`, and `x-dy-error` headers.

## Engine and transport combinations

| Engine | Transport | Works from static Pages with your own Wisp v2 relay |
| --- | --- | --- |
| Scramjet | libcurl.js | Yes |
| Scramjet | epoxy | Yes |
| Scramjet | Croak | Yes |
| Dynamo | Croak over `self.dynamoTransport` | Yes for `https` targets |

For Scramjet, bare-mux loads `/vendor/baremux/worker.js` and one of `/vendor/libcurl/index.mjs`, `/vendor/epoxy/index.mjs`, or `/vendor/croak/croak.mjs`. The Croak wrapper loads `/vendor/croak/croak.wasm.js` and constructs `new Croak({ endpoint })`. The WASM and root CA store are inside that one file.

For Dynamo, the host loads `/vendor/dynamo/host.mjs` with `base: "/vendor/dynamo/"` and `transport: "auto"`. Its worker is `/vendor/dynamo/sw-croak.js`, which sets `self.dynamoTransport` before the unmodified Dynamo worker code. HTTPS requests go through Croak over the Wisp endpoint. Plain HTTP requests need a Dynamo HTTP relay on the same origin at `/dynamo/r`.

## Limitations

- GitHub Pages is static only. No relay, Node server, or Dynamo server is included.
- If the endpoint still points at the Pages host, the page shows an error asking for your own Wisp endpoint.
- Dynamo built in conduit, its HTTP relay, its mux WebSocket, and proxied page WebSockets need a running Dynamo Node server. They are not available from Pages alone.
- Croak opens one Wisp tunnel and TLS handshake per request. Pages with many subresources load slower than with libcurl.js or epoxy.
- Proxied pages need HTTPS or localhost for service workers and WebCrypto. Some sites refuse to load in an iframe.
