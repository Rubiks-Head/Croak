# Croak native C++ engine and relay self tests

This folder holds the C++17 relay engine, raw tunnel policy, WebSocket codec,
and loopback self tests. It is tested independently by `tools/verify-all.mjs`
and `acceptance/check.mjs`. Browser Croak does **not** use this path: browser
Croak uses Wisp v2 only and needs no custom Croak server.

No Node, no Wisp, no libcurl, no MbedTLS, and no unmodified-upstream BoringSSL
patches. Native tests exercise `croak_core`, `libcroak_client.a`,
`croak::h2::H2Client`, `croak::h3::H3ClientSession`, upstream BoringSSL
`libssl.a`/`libcrypto.a`, zlib and Winsock2 against local loopback upstreams.

## Build (GCC 13.2 / CMake / Ninja, same ABI as supplied static libs)

```powershell
cmake -S Croak/server `
      -B Croak/server/build -G Ninja
cmake --build Croak/server/build -j 4
```

Cache defaults (all overridable with `-D`): `CROAK_ROOT=..`,
`CROAK_CORE=../build/croak/libcroak_core.a`,
`CROAK_CLIENT_LIB=../build/modules/client/libcroak_client.a`,
`CROAK_BORINGSSL_BUILD=../build/boringssl`,
`CROAK_BORINGSSL_ROOT=../build/vendor/boringssl-main`,
`CROAK_ZLIB_INCLUDE=C:/Strawberry/c/include`,
`CROAK_ZLIB_LIBRARY=C:/Strawberry/c/lib/libz.a`,
`CROAK_CODEC_BUILD=../build/vendor/codec-build` (brotli/zstd needed by a
newer prebuilt `libcroak_client.a`).

## Verify

```powershell
.\Croak\server\build\croak_relay_test.exe
```

Verifies **27/27** loopback checks: RFC 6455 ingress handshake, GET/POST
(300 KiB body with byte-credit replenishment), verbatim 302 redirect,
HTTPS/ALPN h2 600 KiB stream with >=9 pull credits and 256 KiB initial window,
H2 and HTTP/1.1 per-origin session reuse, BoringSSL TLS 1.3 certificate
verification, 3 concurrent multiplexed origins, ABORT cancelling an upstream H2
`/slow` stream, `ws://` and `wss://` WebSocket tunnels, raw-tunnel checks
(ciphertext-only forwarding, SSRF target rejection, credit/abort behavior), and
a 40-request H2 throughput check (**26.32 req/s** native self-test mean;
**656.35 req/s** soak in
[../bench/FINAL_OPTIMIZATION.md](../bench/FINAL_OPTIMIZATION.md)).

Options for the standalone launcher: `--host`, `--port`, `--path`, `--ca root.pem`
(custom BoringSSL root PEM), `--no-verify`, `--proxy http://host:port`
(optional `croak::client` CONNECT/HTTP proxy egress), `--help`.

## Layout and behaviour

| File | Responsibility |
| --- | --- |
| `relay.h`, `relay.cpp` | `CroakRelay` loopback TCP/WebSocket ingress, CGT/1 dispatch, multiplexed streams, byte credits, abort |
| `detail/rawtunnel/` | Native raw-TCP tunnel, egress policy, ciphertext forwarding, tunnel checks |
| `detail/egress.h/.cpp`, `detail/sessions/*` | Global egress engine pool: H3 (when a QUIC `H3Driver` is injected), H2 (`H2Client` + ALPN `h2`), HTTP/1.1 keep-alive, optional `croak::client` proxy |
| `detail/net/common.*`, `detail/net/json.cpp` | CGT/1 frame codec, JSON, URL/header filtering, `SocketTransport`, shared BoringSSL `SSL_CTX` (`SharedTls`), `ByteQueue` |
| `detail/ws/ws.*`, `detail/ws/ws_client.*`, `detail/tunnel/tunnel.*` | RFC 6455 server/client handshake + frame codec, WSS BoringSSL tunnel |
| `detail/cli.*` | `--serve` standalone launcher |
| `detail/testsupport/*` | Local HTTP/1.1, TLS 1.3 + ALPN h2/http1.1, H2, WS/WSS upstream servers and RFC 6455 test client |

Egress selection order: H3 if a QUIC driver is supplied; otherwise TLS ALPN
`h2,http/1.1` selects `H2Client` when the origin negotiates `h2`, else a
keep-alive HTTP/1.1 session over Croak's BoringSSL `TlsSession`. 3xx responses
are returned verbatim with `location`; hop-by-hop headers are filtered;
`ABORT` propagates cancellation to the pooled origin session.

## Current ingress limits (honest scope)

- **Implemented and tested (this relay, WebSocket TCP):** CGT/1 frame codec,
  opaque raw-TCP ciphertext tunnel with egress policy, multiplexed HTTP/WS
  streams, byte-credit backpressure, pooled BoringSSL H2/H1 + WS/WSS egress and
  prompt upstream abort (**27/27 checks**). The `EgressPool` H3 driver hook is
  not wired (`egress.h3 == 0`); HTTP/3 egress is proven in `modules/quic_driver`.
- **Implemented and tested (sibling `server/webtransport/`):** native UDP
  WebTransport/QUIC ingress (`croak_wt_core.exe --serve-wt --port 4433`) with
  QUIC v1 + BoringSSL TLS 1.3 + ALPN `h3`, H3 SETTINGS `0x2a9a`/`0x2a9b`,
  extended CONNECT, varint-prefixed control stream + QUIC datagrams
  (`webtransport_relay_test`: `15/15 checks`).
- **Deployment caveat:** Chrome's WebTransport verifier requires a CA in the
  Chrome Root Store (enterprise policy/admin install); local self-signed CAs are
  rejected with `QUIC_TLS_CERTIFICATE_UNKNOWN` even with
  `--ignore-certificate-errors`. This applies only to the native WebTransport
  self-test harness, not to browser Croak over Wisp v2.
