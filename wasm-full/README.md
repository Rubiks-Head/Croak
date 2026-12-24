# croak-full.wasm

Freestanding C ABI combining the Croak core codecs, RFC 9001 QUIC packet
protection, RFC 9204 full QPACK decoding, and **upstream BoringSSL crypto + SSL**
(pinned by `boringssl.json`) compiled to `wasm32-wasi-musl`.
`dist/croak-full.wasm` is **670,448 B with 35 exported functions**, 2 WASI
imports, and a **20 MiB reserved linear memory** (free-list allocator; peak
`brk` 1,201,936 B in final benchmark). It performs **browser-terminated E2E TLS**
over an in-memory non-blocking `BIO_METHOD` pumping TLS record ciphertext
through the CGT/1 raw-TCP tunnel: `dist/cacert.bin` (120,438 B, 113 DER WebPKI
roots, `CRKD` v1 container; PEM also accepted) loads in **1.52 ms** (was
412 ms PEM), with `SSL_VERIFY_PEER` + `SSL_set1_host` by default, TLS 1.3
session resumption (32-slot cache), optional peer DER SPKI pinning, and
TLS 1.2 / 1.3 verified separately (`tests/tls/tls-versions.mjs`). Built with
`-DOPENSSL_SMALL=1 -Os` and minimized after linking with
`wasm-opt -Oz --strip-debug --strip-producers --enable-bulk-memory --enable-simd
--enable-sign-ext --enable-mutable-globals --enable-nontrapping-float-to-int`
(converged over up to 4 size-reducing passes).

## Build & verify

From `Croak/`:

```powershell
node tools/build/build-ca-bundle.mjs # dist/cacert.bin from dist/cacert.pem
node tools/build-wasm-full.mjs # dist/croak-full.wasm
node tests/wasm-full-smoke.mjs
node wasm-full/smoke-extended.mjs
node tests/tls-verify.mjs # 7/7 E2E cert/hostname/SPKI contract
node tests/tls/tls-versions.mjs # TLS 1.2 + 1.3 separately
```

`build-wasm-full.mjs` generates small `zig` wrapper `.cmd` files in
`build/wasm-full-wrappers/`, configures BoringSSL with `wasm-full/zig-wasi.cmake`
(`-DOPENSSL_NO_ASM=ON`, `-DBUILD_SHARED_LIBS=OFF`, `-DBUILD_TESTING=OFF`,
`-DOPENSSL_NO_SOCK=1`, `OPENSSL_NO_THREADS_CORRUPT_MEMORY_AND_LEAK_SECRETS_IF_THREADED=1`,
`-DOPENSSL_SMALL=1`, `-Oz`, `MinSizeRel`), builds `libssl.a` + `libcrypto.a`, then links them with
`wasm-full/wasi_shims.c`, `wasm-full/wasm_full.cpp`, the core `.cpp` files and
`modules/quic/quic_packet_crypto.cpp` + `modules/h3/qpack/{qpack_codec,qpack_table,huffman}.cpp`
using `-nostdlib` + Zig sysroot headers. No libc++/libc runtime is linked;
`-D_LIBCPP_ABI_NAMESPACE=__1` keeps libc++ mangling aligned with BoringSSL's
wasm objects, and `wasm-full/wasm_full.cpp` supplies the single out-of-line
`std::__1::__sort<unsigned short>` instantiation referenced by `ssl/extensions.cc`.

## Host imports

The module imports exactly two WASI preview1 functions:

| Import | Used for | Host implementation |
| --- | --- | --- |
| `wasi_snapshot_preview1.random_get(ptr, len)` | BoringSSL `getentropy()` / TLS ECDHE + client random + key generation in E2E TLS | WebCrypto `crypto.getRandomValues` in browsers (fails closed, no `Math.random` fallback, H-05 fixed); `crypto.randomFillSync` in Node |
| `wasi_snapshot_preview1.clock_time_get(0, precision, outPtr)` | `time()` for X.509 validity checks | `Date.now() * 1e6` (realtime ns) |

Both return `0` on success; `random_get` must never return predictable bytes.

## C ABI exports (35 functions)

Browser-terminated E2E TLS / BoringSSL (in-memory BIOs, DER/PEM CA loader,
peer SPKI, 32-slot `SSL_SESSION` cache):
- `croak_tls_ctx_new() -> u32 handle` (`SSL_VERIFY_PEER` + TLS 1.2 - 1.3)
- `croak_tls_ctx_set_ca(ctx, ptr, len) -> 1 | 0`, accepts `CRKD` v1 DER bundle
  (`dist/cacert.bin`, 113 roots) or concatenated PEM (`dist/cacert.pem`)
- `croak_tls_ctx_set_verify(ctx, mode) -> 1 | 0`, `1` = peer + hostname verify
  (default), `0` = explicit opt-in disable
- `croak_tls_ctx_free(ctx)`
- `croak_tls_conn_new(ctx, host, hostLen, alpn, alpnLen) -> u32 handle`, sets SNI, `SSL_set1_host`, ALPN (`h2,http/1.1`)
- `croak_tls_conn_free(conn)`
- `croak_tls_conn_in(conn, ptr, len) -> 1 | 0`, append incoming TLS ciphertext
- `croak_tls_conn_out(conn, out, cap) -> u32 len`, drain pending TLS ciphertext
- `croak_tls_conn_step(conn) -> i32`, `SSL_do_handshake`; `0` need IO, `1` done, `<0` error
- `croak_tls_conn_write(conn, ptr, len) -> i32`, `SSL_write` plaintext
- `croak_tls_conn_read(conn, out, cap) -> i32`, `SSL_read` plaintext (`-1` EOF, `<-1` error)
- `croak_tls_conn_error(conn, out, cap) -> u32 len`
- `croak_tls_conn_peer_spki(conn, out, cap) -> u32 len`, peer DER SPKI for pinning
- `croak_scratch_alloc(len) -> u32 ptr`, `croak_scratch_free(ptr)`

ClientHello + RFC 9001/9204 codecs:
- `croak_version()`
- `croak_tls_client_hello(handle, host, alpn, out, cap) -> u32 len`
- `croak_tls_client_hello_with_sni(handle, host, alpn, out, cap, info, infoCap) -> u32 len`, `info` is `u32[16]` LE: `[0]=totalLen, [1]=sniOffset, [2]=sniLen,
  [3]=alpnCount (<=6), [4..15]=6 (offset,len) pairs` (offsets into `out`)
- `croak_tls_last_error(handle, out, cap) -> u32 len`

RFC 9001 QUIC packet protection (`cipher`: `0`=AES-128-GCM, `1`=ChaCha20-Poly1305):
- `croak_quic_initial_keys(dcid, dcidLen, out, cap) -> 88 | 0`, `[client_key:16][client_iv:12][client_hp:16][server_key:16][server_iv:12][server_hp:16]`
- `croak_quic_build_header(type, dcid, dcidLen, scid, scidLen, token, tokenLen,
  pn, pnLen, payloadLen, pnOffsetOut, out, cap) -> u32 hdrLen | 0`, `type`: `0`=Initial, `1`=0-RTT, `2`=Handshake, `4`=ShortHeader
- `croak_quic_seal(cipher, key, iv, hp, header, headerLen, pnOffset, pnLen, pn,
  plaintext, plaintextLen, out, cap) -> u32 packetLen | 0`
- `croak_quic_open(cipher, key, iv, hp, packet, packetLen, largestAcked, shortDcidLen,
  info, infoCap, plaintext, plainCap) -> u32 plaintextLen | 0`, `info` (56 bytes): `pn:u64`, `pnLen:u8`, `headerLen:u32`, `type:u8`,
  `dcidLen:u8`, `scidLen:u8`, `dcid[20]`, `scid[20]`

RFC 9204 QPACK (static + dynamic table + Huffman):
- `croak_qpack_decoder_new(maxTableCapacity) -> u32 handle`
- `croak_qpack_decoder_free(handle)`
- `croak_qpack_encoder_stream(handle, data, len) -> 1 | 0`
- `croak_qpack_decode(handle, block, blockLen, out, cap) -> u32 len | 0`, `handle=0` is static-only; output is NUL-terminated `name\0value\0` pairs

Allocator & core codecs:
- `croak_alloc_stats(out, cap) -> u32 used`, `out` is `u32[4]`:
  `[used, free, brk, capacity]` (20 MiB reserved linear memory, first-fit +
  coalescing free list; 0 B `brk` growth over 200 cycles, peak `brk`
  1,201,936 B, idle `used` 8,416 B in final benchmark)
- `croak_quic_varint`, `croak_h3_frame`, `croak_qpack_request`,
  `croak_mux_open`, `croak_mux_close`, `croak_mux_take_credit`, `croak_mux_grant_credit`
