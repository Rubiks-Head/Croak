# Croak Final Optimization - measured results

Generated: 2026-12-24T21:38:16.006Z | Tree: `C:\Users\jg082\Downloads\Cloud\Croak` | Architecture: **browser-terminated E2E TLS** (BoringSSL in `croak-full.wasm`, DER WebPKI roots, any Wisp v2 server; Wisp server never sees plaintext)

| # | Metric | Result | Detail |
| ---: | --- | --- | --- |
| 1 | Raw WASM Binary Size | core **383,573 B** | full **670,588 B** (35 exports, BoringSSL TLS 1.2/1.3 + QUIC/H3) |
| 2 | Brotli Compressed Size (q11) | core **76,177 B** | full **232,109 B** + `cacert.bin` 120,438 B (113 DER roots) |
| 3 | Cold Initialization Time | mean **3.47 ms**, p50 3.39, p95 4.91 | `WebAssembly.instantiate`; DER trust-bundle load **1.43 ms** (was 412 ms PEM) |
| 4 | Warm Initialization Time | mean **0.49 ms**, p50 0.42, p95 1.62 | `new WebAssembly.Instance(module, wasi)` |
| 5 | Peak Memory Consumption | WASM peak `brk` **442,160 B** of 20 MiB capacity | peak drops from ~880 KiB (PEM roots) to 442,160 B (DER lazy roots + zero-copy WS parser); soak RSS growth 0 KiB |
| 6 | Idle Memory Consumption | `used` **8,368 B**, `brk` 8,944 B | WASM bump allocator after free; 20 MiB reserved linear memory |
| 7 | Request Throughput | native relay **26.57 req/s** | soak **667.41 req/s**; browser E2E A/B (40 rounds/target + 3 warmup excluded, 160 navigations) below |
| 8 | Concurrent Connection Performance | soak **2400 req / 16 clients / 4 in-flight**, 0 failures | 20 concurrent WASM TLS handshakes mean **46.29 ms** (was 324.58 ms pre-optimization) |
| 9 | TLS Handshake Latency | serial mean **3.77 ms** (p50 3.47, p95 5.11) | WASM BoringSSL TLS 1.3 + SSL_VERIFY_PEER/SSL_set1_host + session resumption; **TLS 1.2 verified separately** (`tests/tls/tls-versions.mjs`: 27/27) |
| 10 | Streaming Performance | **281.78 Mbps** over E2E TLS 2 MiB stream (5 runs) | zero-copy WSFrameParser (1,316 -> 1.2 us/64 KiB); native C++ tunnel self-test 8-stream 16 KiB 909 Mbps |
| 11 | Memory Leak Testing | **PASS** - 200-cycle allocator `brk` growth **0 B** | 200 E2E TLS handshakes `brk` growth **0 B**; soak RSS growth 0 KiB |
| 12 | Protocol Conformance Testing | **11/11** acceptance | **9,621 checks**, 578/578 RFC wire vectors, 35 negative cases, 100,000 fuzz / 0 crashes; 1 documented gap (external interop), 5 former gaps fixed - `docs/gaps/PROTOCOL_GAPS.md` |

## Total dist sizes (JS + WASM + cert bundles)

| Side | Artifacts | Raw total | Brotli q11 total |
| --- | --- | ---: | ---: |
| Croak E2E | croak-e2e.mjs + croak-full.wasm + cacert.pem + cacert.bin | **1,047,631 B** | **432,590 B** |
| libcurl.js | libcurl-transport/index.mjs + libcurl_full.js + libcurl.js + libcurl.wasm | 5,777,083 B | 2,007,569 B |

## Browser E2E A/B (libcurl.js vs Croak, same egress IP)

Two 40-rounds-per-target runs (160 navigations each), both arms browser-terminated TLS, cache disabled, warmup excluded:

| Run | Condition | Croak mean / p50 / p95 | libcurl.js mean / p50 / p95 |
| --- | --- | --- | --- |
| Quiet run (pre-remediation E2E transport) | CPU quiet, CV low | **95.17 / 83 / 173 ms** | 128.55 / 89 / 296 ms |
| Final run (post-remediation, zero-copy WS parser) | warn: CPU 50.6%, high CV both arms | 122.70 / 99.5 / 206 ms | 119.25 / 79 / 289.7 ms |

The final run was marked high variance by bench/lib/hygiene.mjs because CPU was not quiet. It is not a clean head to head result. Croak leads on google.com (116.38 vs 162.80 ms) and trails on example.com (129.03 vs 75.70 ms) in that run. Run node bench/lib/ab-final.mjs --rounds=40 --require-quiet on an idle machine for a clean result.

## Methodology
- Cold/warm init: 100 iterations each, 2-WASI-import allowlist (CSPRNG `random_get`, `clock_time_get`); DER trust-bundle load 20 iterations, one-time per browser session.
- Session resumption automatic (32-slot WASM SSL_SESSION cache); serial/concurrent handshake numbers are event-driven (no polling-interval inflation).
- Streaming is loopback WASM TLS decryption + Wisp v2 byte forwarding; no public-internet bandwidth claim.
- Conformance: 1 documented limit (`GAP-EXTERNAL-INTEROP`); QUIC initial PTO reclassified as NOT A GAP (RFC 9002 section 6.2.1/section 6.2.2 yields 999000 us, matching Croak).

Machine-readable sources: `bench/final-optimization.json`, `%TEMP%\opencode\bench-study\ab-final.json`.
