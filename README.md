<img width="100%" height="1344" alt="image" src="https://github.com/user-attachments/assets/3fc5aff5-7b74-4774-80c3-f7f0f860bf64"/>


Croak is a small C++17 TLS, QUIC and HTTP engine. It also ships a browser ProxyTransport for Scramjet.

TLS runs inside the browser using upstream BoringSSL compiled to WASM. Croak uses any standard Wisp v2 server for raw TCP bytes. No custom Croak server is needed. The Wisp server cannot read URLs, headers, cookies or bodies.

Wisp v2 is the only browser server path. The `server/`, `modules/` and `src/` trees hold the native C++ engine and its independent tests.

## Folder map

| Folder | What it holds |
| --- | --- |
| include, src | Core C++ engine and WASM entry |
| modules | HTTP/1.1, H2, H3, QUIC, PQ TLS, WS, cookies, TLS checks |
| wasm-full | Browser BoringSSL WASM build and CA bundle loader |
| server | Native C++ engine relay and self tests (not used by browser Croak) |
| browser | TypeScript ProxyTransport and WASM loaders |
| sdk | Fetch, cancellation and type definitions |
| dist | Source CA bundle and browser ESM bundle |
| tools | Build, lint and verification scripts |
| acceptance, conformance, fuzz, stability, bench, tests | Verification suites and reports |
| docs | Guides, protocol spec, security notes, release notes |
| harness, evidence | Browser CDP drivers and saved results |

## Build and check

Requires Node 22+, CMake, Ninja, a C++17 compiler, and Zig for the WASM build. BoringSSL is pinned by commit and sha256 in boringssl.json and fetched by tools/build.mjs.

```powershell
node tools/build.mjs
node tools/verify-all.mjs
node acceptance/check.mjs
node acceptance/v050.mjs
node tools/lint-repo.mjs --all
```

The full gate runs 88 checks. Conformance has 578 RFC wire vectors and 0 failures.

## Use Croak with Scramjet

Croak works as a general ProxyTransport. These steps work with any Scramjet setup that accepts an async transport object.

1. Build the single browser file.

```powershell
node tools/build-wasm-full.mjs
node tools/build/build-ca-bundle.mjs
node tools/build/build-browser-e2e.mjs
node tools/build/build-single-file.mjs
```

This gives you dist/croak.wasm.js. It contains the browser BoringSSL WASM and the WebPKI root set inlined as base64. Serve that one file on your web host.

2. Use a Wisp v2 server.

Most Scramjet hosts already expose one at ws://your-host/wisp/. If you need one, run wisp-js. No Croak server is needed.

3. Register the transport in your proxy host.

```js
import { Croak } from "/croak.wasm.js";

const transport = new Croak({
  endpoint: "ws://127.0.0.1:8090/wisp/",
});

await transport.init();

const controller = new ScramjetController({
  serviceworker: "/sw.js",
  transport,
  scramjetConfig: defaultConfig,
});

await controller.wait();
controller.createFrame(frameElement).go("https://example.com/");
```

4. Host notes.

- Serve the host page over http://localhost or https. WebCrypto needs a secure context for random bytes and CA hash checks.
- Do not set COOP or COEP on the host page unless you also send Cross-Origin-Resource-Policy cross-origin.
- Response headers are returned as [name, value] pairs with a location field for redirects. This fits proxy-transports and bare-mux style consumers.

## Native C++ engine

The `server/`, `modules/` and `src/` trees hold the C++17 engine, its native relay self tests and WebTransport checks. They are tested independently and are not part of the browser transport path.

## Security boundary

- Browser WASM BoringSSL does the TLS handshake, CA check, hostname check and certificate pin check.
- The Wisp v2 server sees only the TCP host and port plus TLS record bytes. It does not terminate TLS.
- SNI and ALPN are visible in the ClientHello. Use ECH if you need to hide them.
- Private and metadata IPs are blocked by default. DNS results are checked before connect.
- Browsers do not expose their root CA store to page JavaScript. Croak therefore inlines a pinned WebPKI root set inside croak.wasm.js, like libcurl.js does. You can pass a custom caPem if you need your own roots.

## Limits

- Independent third party audit is still pending. The internal audit report is in security-audit/REPORT.md.
- External interop runners such as h2spec, Autobahn and quic-interop-runner are not bundled.
- HTTP/1.1 chunked trailers, cookie prefixes, H2 priority and WS masking direction are fixed. See docs/gaps/PROTOCOL_GAPS.md.
- Google sign in can still fail under shared IP load. This is not fixed by the transport alone.
- No TLS fingerprint forgery or bot challenge solving.

## Examples

- docs/examples/scramjet/: Scramjet host and wisp-js example
- docs/examples/dynamo/: Dynamo custom service worker transport adapter

## Guides

- AGENTS.md: short rules for code changes
- docs/AI_GUIDE.md: map for AI agents
- docs/protocol.md: Wisp v2 browser transport notes and native C++ engine protocol reference
- docs/e2e/E2E_TLS_CONTRACT.md: browser TLS and Wisp v2 contract
- docs/e2e/E2E_TLS_SECURITY.md: trust assets and limits
- docs/gaps/PROTOCOL_GAPS.md: all six original gaps and their status
- bench/FINAL_OPTIMIZATION.md: final measurements

License: MIT. See LICENSE.
