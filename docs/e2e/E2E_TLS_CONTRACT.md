# Croak E2E TLS contract (browser-terminated TLS over Wisp v2)

Goal: TLS terminates in the browser inside `dist/croak-full.wasm` using upstream
BoringSSL. `Croak` loads `dist/cacert.bin` (113 DER WebPKI roots, `CRKD` v1
container; PEM also accepted), with DER trust-bundle load near 1.5 ms.

Wisp v2 is the only browser server path. Croak needs no custom server. The Wisp
server opens the raw TCP socket and forwards raw bytes. It never calls SSL/TLS,
never parses HTTP, and never sees plaintext, headers, cookies, or URLs beyond the
TCP `host:port` needed to open the socket. The native C++ engine under `server/`,
`modules/` and `src/` is tested independently and is not part of this browser
path.

## 1. Wisp v2 wire contract

Packet = `[type:u8][streamId:u32le][payload]`.
Types: CONNECT 0x01, DATA 0x02, CONTINUE 0x03, CLOSE 0x04, INFO 0x05.
WebSocket subprotocol is `wisp-v2`. Derived endpoint is `/wisp/` on the current
page origin, or the caller supplied `endpoint`.

Handshake: server sends INFO (stream 0), client replies INFO `[2][0]`, server
sends CONTINUE (stream 0) with the initial credit window. Client sends CONNECT
`[stream_type=1][port:u16le][host UTF-8]` with stream id starting at 1. DATA
carries raw TLS ciphertext both ways. CONTINUE on the stream id carries more
client send credits. CLOSE `[reason:u8]` ends the stream. Reason `0x02` is
voluntary close; reasons `0x41` and above are stream errors.

## 2. WASM BoringSSL TLS ABI (exports of `croak-full.wasm`)

All pointers are offsets into WASM linear memory. Functions return `uint32`.
Error strings are NUL-free UTF-8 written into caller buffer with length returned.

| Export | Signature | Meaning |
| --- | --- | --- |
| `croak_tls_ctx_new` | `() -> handle` | TLS 1.3 (TLS 1.2 allowed), peer verification ON by default |
| `croak_tls_ctx_set_ca` | `(ctx, ptr, len) -> 1/0` | Load `CRKD` DER (`dist/cacert.bin`, 113 roots) or PEM CA bundle into `X509_STORE` |
| `croak_tls_ctx_set_verify` | `(ctx, mode) -> 1/0` | 1 = verify peer + hostname (default), 0 = off (explicit opt-in) |
| `croak_tls_ctx_free` | `(ctx) -> void` | |
| `croak_tls_conn_new` | `(ctx, host_ptr, host_len, alpn_ptr, alpn_len) -> handle` | Sets SNI, `SSL_set1_host`, ALPN (`h2,http/1.1`) |
| `croak_tls_conn_free` | `(conn) -> void` | |
| `croak_tls_conn_in` | `(conn, ptr, len) -> 1/0` | Append incoming TLS ciphertext to input BIO |
| `croak_tls_conn_out` | `(conn, out_ptr, cap) -> uint32` | Drain pending outgoing TLS ciphertext |
| `croak_tls_conn_step` | `(conn) -> int32` | Drive `SSL_do_handshake`; 0 = need IO, 1 = complete, <0 = error |
| `croak_tls_conn_write` | `(conn, ptr, len) -> int32` | `SSL_write` plaintext (>0 bytes, 0 = retry, <0 = error) |
| `croak_tls_conn_read` | `(conn, out_ptr, cap) -> int32` | `SSL_read` plaintext (>0 bytes, 0 = need ciphertext, -1 = EOF, <-1 = error) |
| `croak_tls_conn_error` | `(conn, out_ptr, cap) -> uint32` | Last error string |
| `croak_tls_conn_peer_spki` | `(conn, out_ptr, cap) -> uint32` | Peer cert DER SPKI for pinning |

Implementation uses an in-memory custom `BIO_METHOD` (non-blocking, input queue +
output queue) with `SSL_set_bio`, `SSL_do_handshake`, `SSL_read`, `SSL_write`;
WASI `random_get` must use WebCrypto CSPRNG (no `Math.random` fallback).

## 3. Browser transport

`Croak` implements Scramjet 2.x `ProxyTransport` (`init`, `ready`,
`request`, `connect`):

1. `init()` loads `croak-full.wasm` + `dist/cacert.bin` (DER WebPKI roots) and
   opens one `wisp-v2` WebSocket. It waits for server INFO and connection
   CONTINUE.
2. `request()` opens a Wisp TCP stream with CONNECT, drives the WASM TLS
   handshake over DATA, sends the HTTP/1.1 request through
   `croak_tls_conn_write`, parses the HTTP/1.1 response from
   `croak_tls_conn_read`, and returns `TransferrableResponse` with `RawHeaders`
   pairs plus a `location` property.
3. `connect()` (WS/WSS) runs the same E2E TLS stream plus RFC 6455 handshake
   and frames.
4. Nothing plaintext ever enters the Wisp server: all DATA bytes are TLS records.

## 4. Verification criteria

- Wisp ciphertext-only proof: capture Wisp DATA bytes; assert TLS record `0x16`
  prefix and zero occurrences of HTTP methods, headers, cookies, or URLs in
  Wisp DATA payloads.
- Certificate verification: valid CA chain passes; self-signed, wrong-host,
  expired, and tampered-chain fail; SPKI pin works.
- Live Croak E2E ProxyTransport host: `example.org`, `www.google.com`, and Google
  sign-in identifier stage (`MI613e FIRST_AUTH_FACTOR`, no `rrk=46`).
- `tests/tls-verify.mjs`: **7/7** WASM BoringSSL certificate/hostname/SPKI
  contract assertions; `tests/tls/tls-versions.mjs`: **PASS** for TLS 1.2 and
  TLS 1.3 separately.
- Final gates: `acceptance/check.mjs` **11/11**, `acceptance/v050.mjs` **88/88**,
  `tools/verify-all.mjs` **44/44**, conformance **578/578 RFC wire vectors /
  9,316 checks / 1 documented gap** ([PROTOCOL_GAPS.md](../gaps/PROTOCOL_GAPS.md)),
  **100,000 fuzz iterations / 0 crashes**; Croak E2E ProxyTransport host passes
  the Google sign-in identifier stage.
