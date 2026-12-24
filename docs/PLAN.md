# Croak v0.50.0-alpha, execution plan & ownership map

Each item below was implemented by a dedicated parallel subagent under its own
disjoint path. **Final verification (browser-terminated E2E TLS over Wisp v2,
native C++ engine tested independently): `node croak/acceptance/v050.mjs` = 88/88 passed;
`node croak/acceptance/check.mjs` = 11/11 (FULL SPEC CLAIMABLE);
`node croak/tools/verify-all.mjs` = 44/44 passed.**

## Core Networking
| Item | Owner path | Status |
| --- | --- | --- |
| BoringSSL Integration (immutable commit pin + updater) | `boringssl.json`, `tools/update-boringssl.mjs` | done (v0.50 base) |
| TLS 1.2 / 1.3 + cert validation | `modules/security/`, `browser/croak-e2e/tls.ts`, `dist/cacert.bin` | done (613 checks; IDNA/wildcards/SPKI pins/chain; E2E WebPKI DER roots 113, 7/7 `tests/tls-verify.mjs`; TLS 1.2 + 1.3 verified separately via `tests/tls/tls-versions.mjs`) |
| HTTP/1.1, HTTP/2, HTTP/3 | `src/http.cpp`, `modules/h2/`, `modules/h3/` | done + H2 GOAWAY fix in progress |
| Full QUIC Integration | `modules/quic/`, `modules/quic_driver/` | done (v0.50 base) |
| WebSocket Support (RFC 6455 module) | `modules/ws/` | done (161 checks, permessage-deflate, wss) |
| C++ to WASM Compilation | `tools/build-wasm*.mjs`, `wasm-full/` | done (`croak.wasm` 383,615 B; `croak-full.wasm` 670,448 B, 35 exported functions, 20 MiB heap) |
| Connection & Stream Multiplexing | `src/quic.cpp` (`StreamMux`), `server/` | done |
| Bidirectional Streaming | `server/relay.cpp`, `modules/h3/` | done |
| Certificate Validation | `modules/security/`, `src/tls_boringssl.cpp`, `wasm-full/wasm_full.cpp` | done (`SSL_VERIFY_PEER` + `SSL_set1_host` default; DER/PEM CA load 1.52 ms; 613 checks + 7/7 E2E TLS contract) |
| Pluggable Transports | `plugins/` | done (121 checks, ABI v1, dynamic load off by default) |
| Fetch-Compatible API | `sdk/fetch/` | done (15 tests, MDN-cited) |
| Cloudflare H2 GOAWAY live fix | `server/detail/sessions/h2.cpp`, `server/relay.cpp` | done (example.com + google.com render cleanly 3/3 & 2/2) |

## Performance
| Item | Owner path | Status |
| --- | --- | --- |
| Reduced Memory Copying | `perf/zerocopy/` | done (65,678,000 B -> 0 B copied, 154.81 MiB/s) |
| WASM SIMD Optimizations | `perf/simd/` | done (7115 B standalone SIMD128 module, 227 checks) |
| Adaptive Buffer Allocation | `perf/buffers/` | done (4637 checks; 8.27 MB burst in 57 KiB peak ring) |
| Improved Connection Scheduling | `perf/scheduler/` | done (898 checks; weighted DRR, EDF, credit-aware, rebalancing) |
| Faster Connection Establishment | `perf/fastconnect/` | done (92 checks; TLS 1.3 resumption + replay-safe 0-RTT) |
| Reduced WASM Binary Size | `perf/size/`, `tools/build-wasm-full.mjs`, `tools/build/build-ca-bundle.mjs` | done (671,937 -> 670,448 B with E2E TLS ABI, 35 exported functions; DER `dist/cacert.bin` 120,438 B loads in 1.52 ms vs 412 ms PEM) |
| Predictable Memory Consumption | `wasm-full/wasi_shims.c` (free-list + stress) | done (v0.50 base) |
| Stream Backpressure | `src/quic.cpp`, `server/`, `src/client.ts` | done |

## Adaptive Networking
| Item | Owner path | Status |
| --- | --- | --- |
| Network Quality Monitoring | `adaptive/quality/` | done (856 checks) |
| Adaptive HTTP Version Selection | `adaptive/version/` | done (102 checks) |
| Intelligent Connection Pooling | `adaptive/pool/` | done (92 checks; circuit breaker, warm standby, LRU) |
| Bandwidth Allocation / Congested Networks | `adaptive/bandwidth/` | done (44 checks; BBR 7.549 MB/s vs Reno 0.053 MB/s under 2% loss, 142.98×) |

## Advanced Protocols
| Item | Owner path | Status |
| --- | --- | --- |
| WebTransport | `server/webtransport/`, `browser/croak/quic-transport.ts` | done (15/15 loopback + **live Chrome `quicSuccess: true`** with developer mode + SPKI allowlist) |
| HTTP/3 Datagrams | `modules/h3/datagrams/` | done (289 checks, RFC 9221 + RFC 9000 section 19.14) |
| Post-Quantum TLS | `modules/pqtls/` | done (99 checks, real X25519MLKEM768 `0x11ec` TLS 1.3 handshake) |
| Modular Protocol Implementations / Experimental | `experimental/` | done (131 checks, 9 flags, safe defaults) |

## Developer Experience
| Item | Owner path | Status |
| --- | --- | --- |
| Stable Public SDK | `sdk/types/` | in progress |
| Automated Dependency Maintenance | `tools/update-boringssl.mjs`, `modules/client/extra/fetch_vendor.mjs` | done (v0.50 base) |
| TypeScript Definitions | `sdk/types/croak-wasm.d.ts`, `index.d.ts` | done (35+8 export parity verified) |
| Cancellation and Timeout Handling | `sdk/cancellation/` | done (28 tests) |
| Brotli, Gzip, Deflate Compression | `modules/client/`, `modules/client/extra/` | done (v0.50 base) |

## Production Readiness
| Item | Owner path | Status |
| --- | --- | --- |
| Production Stability | `stability/soak.mjs`, `stability/report.json` | done (2400 req, 0 failures, 656.35 req/s, p50 47 ms, 0 RSS growth) |
| Independent Security Audits | [security-audit/REPORT.md](../security-audit/REPORT.md) (internal: 25 findings, 12/12 static checks); C-01 fixed (62/62), H-05 fail-closed (8/8); **external third-party sign-off still pending** | internal done + critical/high remediated; external audit pending |
| Extensive Protocol Conformance Testing | `conformance/run.mjs`, `conformance/report.json`, [conformance/vectors.md](../conformance/vectors.md), [gaps/PROTOCOL_GAPS.md](./gaps/PROTOCOL_GAPS.md) | done (578/578 RFC wire vectors, 9,316 checks, 35 negative cases, 1 documented external-interop gap; 4 code fixes + QUIC Initial PTO reclassified NOT A GAP at 999000 us) |
| Fuzz Testing | `fuzz/`, `fuzz/report.json` | done (100,000 iterations / 8 targets, 0 crashes; ASan/UBSan commands documented) |
| Comparative libcurl.js Benchmarks | [bench/FINAL_OPTIMIZATION.md](../bench/FINAL_OPTIMIZATION.md), `bench/final-optimization.json`, `bench/bench.mjs` | done (browser E2E A/B 95.17 ms / 173 p95 vs libcurl.js 128.55 / 296; dist 1.04 MB vs 5.78 MB; TLS 1.2 + 1.3 verified separately) |
| Long-Term Support Policy | [LTS.md](./LTS.md), [SECURITY.md](./SECURITY.md), [RELEASES.md](./RELEASES.md), [e2e/E2E_TLS_SECURITY.md](./e2e/E2E_TLS_SECURITY.md) | done |

## Repo Standards
- All new/substantially updated files <500 lines, <100 functions; ≤5 files per folder (subfolders group concerns).
- No curl/MbedTLS source, no BoringSSL fork, no commits.
- Every module compiles and runs its own deterministic test.
