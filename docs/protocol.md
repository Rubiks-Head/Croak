# Croak browser transport protocol

Browser Croak uses Wisp v2 over a standard WebSocket with subprotocol `wisp-v2`.
It needs no custom Croak server. Any Wisp v2 server can open the raw TCP socket
and forward bytes.

TLS terminates in the browser inside upstream BoringSSL compiled to
`dist/croak-full.wasm` (670,588 B, 35 exported functions, 20 MiB heap). The Wisp
server sees only the destination `host:port` from CONNECT and TLS record
ciphertext in DATA packets. It does not terminate TLS, parse HTTP, or read URLs,
headers, cookies, or bodies. SNI and ALPN remain visible in the ClientHello.

## Comparison with libcurl.js

| Property | libcurl.js + Wisp | epoxy-tls + Wisp | Croak + Wisp v2 |
| --- | --- | --- | --- |
| Browser payload | ~2.1 MB WASM + ~2.0 MB bundle | ~1.7 MB WASM + ~1.7 MB bundle | `dist/croak.wasm.js` single file with inline WASM and roots |
| TLS endpoint | browser (Mbed TLS) | browser (BoringSSL WASM) | browser (upstream BoringSSL WASM, WebPKI DER roots, `SSL_VERIFY_PEER` + `SSL_set1_host`) |
| Server requirement | raw TCP Wisp relay | raw TCP Wisp relay | any standard Wisp v2 server |
| HTTP/2 | libcurl.js in WASM | epoxy in WASM | browser E2E TLS ALPN `h2,http/1.1` with HTTP/1.1 over the E2E stream |
| Stream backpressure | connection-level | connection-level | per-stream packet credits |
| WebSocket tunnels | Wisp stream | Wisp stream | E2E TLS stream with RFC 6455 frames |

No site whitelist, no Bare or TompHTTP headers, and no forged browser TLS
internals. Chrome is the behavioural reference. See
[E2E_TLS_CONTRACT.md](./e2e/E2E_TLS_CONTRACT.md) for the full Wisp v2 wire
contract and WASM ABI.

## Wisp v2 wire format

One WebSocket carrying binary messages. Every message has a 5-byte header:

```
+----------------+----------------------------+-------------------------+
| type (u8)      | stream id (u32 little-end) | payload (0..N bytes)    |
+----------------+----------------------------+-------------------------+
```

| Type | Value | Direction | Payload |
| --- | --- | --- | --- |
| `CONNECT` | `0x01` | C->S | `[stream_type=1][port:u16le][host UTF-8]` |
| `DATA` | `0x02` | both | raw bytes (TLS ciphertext in both directions) |
| `CONTINUE` | `0x03` | S->C | `u32le` packet credits |
| `CLOSE` | `0x04` | both | `[reason:u8]` |
| `INFO` | `0x05` | both | `[major:u8][minor:u8][extensions]` |

Stream IDs start at 1. Stream 0 carries connection level INFO and CONTINUE.

### Handshake

1. Client opens `ws(s)://<host>/wisp/` with subprotocol `wisp-v2`.
2. Server sends INFO on stream 0 with major version 2.
3. Client replies INFO `[2][0]` on stream 0.
4. Server sends CONTINUE on stream 0 with the initial credit window.
5. `init()` resolves once both INFO and CONTINUE have been received.

### Stream flow control

`request()` and `connect()` each open one Wisp TCP stream with `CONNECT`
(`stream_type=1`, little-endian port, UTF-8 hostname). DATA carries TLS
ciphertext both ways. CONTINUE on the stream id grants additional outbound DATA
packet credits. CLOSE ends the stream. Reason `0x02` is voluntary close; reasons
`0x41` and above are errors.

The browser buffers outgoing ciphertext when credits run out and resumes when
CONTINUE arrives. Inbound DATA packets are reassembled into TLS records before
being fed to WASM BoringSSL.

## HTTP semantics

- 3xx responses are returned verbatim with `location`; Scramjet's
  `BareCompatibleClient` / `BareClient` follows them so `Response.url` and
  `Response.redirected` match Chrome.
- HTTP/1.1 request and response bytes travel as plaintext inside the
  browser-terminated TLS stream, never as plaintext Wisp DATA.
- `AbortSignal` aborts the tunnel and sends Wisp CLOSE reason `0x02`.
- Forbidden hop-by-hop headers (`connection`, `host`, `transfer-encoding`,
  `content-length`, `upgrade`) are filtered on the HTTP path.

## WebSocket semantics

`connect()` requires a `wss:` target. It opens a Wisp TCP stream, completes the
E2E TLS handshake, and runs an RFC 6455 upgrade inside the encrypted stream.
Text, binary, ping, pong and close frames are encoded inside TLS. The Wisp server
only sees ciphertext.

## Native C++ engine

`server/`, `modules/` and `src/` hold the native C++17 engine and its own CGT/1
frame codec, raw tunnel policy and loopback self tests. They are verified
independently by `server/relay_test.cpp`, `acceptance/check.mjs` and
`tools/verify-all.mjs`. Browser Croak does not use this path.
