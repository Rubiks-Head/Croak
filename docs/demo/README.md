# Static proxy demo

This folder is the site root for GitHub Pages. It shows a simple page with a Settings dropdown for the handler, TLS engine, and Wisp server.

## Enable GitHub Pages

1. In the repository Settings, open Pages.
2. Set Source to GitHub Actions.
3. Run the workflow `.github/workflows/pages.yml` from the Actions tab, or push a change to `docs/demo` on `main`.

The workflow uploads `docs/demo` as the site root. All asset paths are relative to the page, so the demo works at `/Croak/` on GitHub Pages and at `/` on a local server.

## Wisp server

The default is `wss://wisp.freewisp.org/`, a public Wisp v2 server. You can change it in Settings to any Wisp v2 WebSocket address you trust. Plain `ws://` is allowed on `localhost` and `127.0.0.1`. On Pages use `wss://`.

GitHub Pages serves static files only. It does not run a relay. The Wisp server opens TCP sockets and forwards raw bytes. With Croak, TLS stays in the browser WASM build, so the Wisp server only sees the destination host and port plus encrypted traffic. With libcurl.js and epoxy, TLS is handled by those transports.

For Croak, the Wisp server must negotiate the `wisp-v2` subprotocol and send a CONTINUE frame on each new stream. Not every public Wisp server does this. If Croak fails on one server, try another or run your own Wisp v2 server.

## HTTPS and CORS notes

- Service workers and WebCrypto need HTTPS. `http://localhost` and `http://127.0.0.1` also work for local testing.
- The Wisp server must accept WebSocket upgrades from your Pages origin. WebSockets do not use CORS, but the server may still check the `Origin` header.
- All service worker scripts must be on the same origin as the page. That is why the demo carries its own copies under `vendor/`.
- Do not set COOP or COEP on the host page unless the relay and target resources also send the matching cross origin headers.
- For the Dynamo HTTP relay used by plain `http` links, the relay must allow your origin and expose `x-dy`, `x-dy-n`, `x-dy-h`, `x-dy-status`, `x-dy-st`, and `x-dy-error` headers.

## Handler and TLS engine

| Handler | TLS engine | Works from static Pages with a public Wisp v2 server |
| --- | --- | --- |
| Scramjet | libcurl.js | Yes |
| Scramjet | epoxy | Yes |
| Scramjet | Croak | Yes |
| Dynamo | Croak over `self.dynamoTransport` | Yes for `https` targets |

Scramjet 2.1.0 takes a transport object directly. The demo loads `vendor/scramjet2/scramjet.js`, `controller.api.js`, and `controller.sw.js`. The Croak transport is `new Croak({ endpoint })` from `vendor/croak/croak.wasm.js`, with WASM and root CA inlined in that one file. The libcurl.js and epoxy bundles are also vendored under `vendor/`.

For Dynamo, the host loads `vendor/dynamo/host.mjs` with `base` set to `vendor/dynamo/`. Its worker is `vendor/dynamo/sw-croak.js`, which loads `vendor/croak/croak.iife.js` and sets `self.dynamoTransport` before the unmodified Dynamo worker code. HTTPS requests go through Croak over the Wisp endpoint. Plain HTTP requests need a Dynamo HTTP relay on the same origin.

## Limitations

- GitHub Pages is static only. No relay, Node server, or Dynamo server is included.
- The public Wisp server is a third party service. Do not use it for private traffic, and expect rate limits, flaky connections, or outages.
- Dynamo built in conduit, its HTTP relay, its mux WebSocket, and proxied page WebSockets need a running Dynamo Node server. They are not available from Pages alone.
- Croak opens one Wisp tunnel and TLS handshake per request. Pages with many subresources load slower than with libcurl.js or epoxy.
- Proxied pages need HTTPS or localhost for service workers and WebCrypto. Some sites refuse to load in an iframe.
