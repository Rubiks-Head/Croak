# File-responsibility index

One line per file or small folder. Ownership is exclusive; never duplicate a responsibility.
Generated trees (`build/`, `dist/*.wasm`, `dist/cacert.bin`, `*/build/`, `vendor/`, `node_modules/`) are not indexed.

| Path | Owns | Must never own |
| --- | --- | --- |
| `.gitignore` | Ignored build, vendor, generated WASM/bundle/report patterns | source or committed baseline assets |
| `LICENSE` | MIT grant and copyright holder (`Croak contributors`) | code or policy |
| `CONTRIBUTING.md` | Contribution standards, test and benchmark hygiene | feature implementation |
| `README.md`, `STRUCTURE.md` | Public overview, measured results, honest limits; exclusive file-responsibility index | protocol specification |
| `.github/workflows/ci.yml` | GitHub Actions build and verification pipeline | local machine configuration |
| `boringssl.json` | Immutable upstream BoringSSL ref + tarball sha256 pin | vendored sources |
| `CMakeLists.txt` | Root C++17 core library and `croak_test` target | module targets |
| `include/croak/buffer.h` | `Bytes`, `View`, `append`, `sub` | socket or TLS state |
| `include/croak/http.h` | HTTP request/response structs, parsers, status text | transport implementation |
| `include/croak/tls.h` | `TlsConfig`, `ByteTransport`, `TlsClient` interface | BoringSSL internals |
| `include/croak/quic.h` | QUIC packet, stream, recovery interfaces | H3 framing |
| `include/croak/engine.h` | Public C++ engine API | WASM ABI |
| `src/engine.cpp`, `src/http.cpp`, `src/quic.cpp` | Core engine, HTTP codecs, QUIC state | relay sockets |
| `src/tls_boringssl.cpp` | Upstream BoringSSL client context and handshake | HTTP semantics |
| `src/wasm.cpp`, `src/net/` | Core WASM exports and WASI/net shims | relay egress |
| `modules/client/` | curl-compatible HTTP client, cookies, codecs, retry | relay ingress |
| `modules/h2/` | HTTP/2 framing, HPACK, client | origin sessions |
| `modules/h3/` | HTTP/3 framing, QPACK, datagrams | UDP sockets |
| `modules/quic/`, `modules/quic_driver/` | QUIC v1 packet crypto, loss recovery, TLS driver | H3 semantics |
| `modules/pqtls/` | Post-quantum TLS group configuration | handshake orchestration |
| `modules/security/`, `modules/ws/` | Certificate validation, WebSocket codec | relay policy |
| `wasm-full/wasm_full.cpp`, `wasm-full/wasi_shims.c`, `wasm-full/zig-wasi.cmake` | BoringSSL E2E TLS WASM ABI, WASI shims, Zig toolchain | browser transport semantics |
| `wasm-full/detail/` | WASM core declarations, TLS session cache, DER/PEM CA loader | frame codecs |
| `wasm-full/README.md`, `wasm-full/smoke-extended.mjs` | WASM ABI docs and allocation/extended-ABI stress | build scripts |
| `server/relay.cpp`, `server/relay.h`, `server/relay_test.cpp` | Native C++ relay ingress, stream mux, relay self-test | browser transport path |
| `server/detail/cli.*`, `server/detail/egress.*` | Native relay CLI and origin session pool | browser transport path |
| `server/detail/net/` | Shared socket/BoringSSL/DoH/JSON helpers | session state |
| `server/detail/sessions/` | H1/H2/H3 origin session exchange | ingress framing |
| `server/detail/h3driver/` | H3 origin egress driver, trust store, tests | WebTransport ingress |
| `server/detail/rawtunnel/` | Native raw-TCP tunnel checks and egress policy | browser transport path |
| `server/detail/ws/`, `server/detail/tunnel/`, `server/detail/testsupport/` | WS ingress/upstream, tunnel, local test fixtures | production egress |
| `server/perf/` | Frame stack, thread priority and reaper | protocol logic |
| `server/webtransport/` | Native WebTransport/QUIC relay and Chrome wire compat docs | browser transport path |
| `browser/frame.ts` | CGT/1 binary frame codec shared by native tests | browser E2E framing |
| `browser/croak-transport.ts` | Scramjet 2.x/1.x `ProxyTransport` adapter, WASM telemetry | relay behavior |
| `browser/croak/` | WASM loaders, QUIC streams and WebTransport transport | Scramjet internals |
| `browser/croak-e2e/http.ts`, `tls.ts`, `transport.ts` | Browser E2E HTTP/WS codec, BoringSSL TLS ABI bridge, Wisp v2 `Croak` transport | CGT/1 framing, custom server |
| `browser/croak-e2e/tunnel/` | Wisp v2 tunnel, shared tunnel core, WS session, test fakes | CGT/1 raw tunnel |
| `browser/croak-e2e/transport.test.ts` | Wisp v2 E2E transport unit tests | product code |
| `browser/relay/` | Node/TS CGT/1 reference relay for native tests | browser transport |
| `sdk/` | Fetch/Headers, cancellation, TypeScript types | transport wire |
| `dist/croak.wasm.js` | Committed single file ESM import with inline BoringSSL WASM and WebPKI roots | source |
| `dist/cacert.pem`, `dist/croak-e2e.mjs` | Committed WebPKI root PEM (113 DER roots) and intermediate browser ESM bundle | generated WASM/DER binaries |
| `harness/` | Live Chrome CDP drivers and browser bundle builders | product code |
| `acceptance/` | 11-criterion spec gate, 88-check aggregate gate, verdicts | feature implementation |
| `conformance/`, `fuzz/`, `stability/` | RFC wire vectors, fuzz targets, soak harness and reports | product code |
| `bench/` | Comparison harness, final optimization report, libcurl.js vendor tarball | product code |
| `bench/lib/` | A/B browser harness, final report builder, benchmark hygiene helpers | product code |
| `tests/tls/` | TLS 1.2/1.3 WASM version checks and WASM TLS handshake suite | product code |
| `tests/` | Core engine test and WASM smoke drivers | relay core |
| `adaptive/`, `experimental/`, `perf/`, `plugins/` | Adaptive tuning, feature flags, microbenchmarks, plugin ABI | relay core |
| `security-audit/` | Static checks, internal findings, C-01/H-05 remediations | product code |
| `tools/` | Build, upstream pin update, aggregate verifier | runtime code |
| `tools/build/` | DER CA bundle builder and browser E2E ESM bundler | runtime code |
| `docs/README.md` | Documentation index and reading order | code |
| `docs/e2e/` | Browser-terminated E2E TLS contract and security boundary | historical relay-terminated claims |
| `docs/gaps/` | Six original protocol-gap dispositions (5 resolved: 4 code fixes + QUIC Initial PTO reclassified NOT A GAP at 999000 us; 1 external-tooling limit) | generated conformance report |
| `docs/` | Release notes, LTS, plan, protocol spec, security policy | source code |
| `evidence/` | Saved live browser acceptance evidence (JSON + screenshots) | code |

## Standards

- C++17 / TypeScript; <500 lines per file; <=5 files per folder (excluding generated trees).
- Zero source comments; no dead or scratch diagnostic code.
- Upstream BoringSSL pinned by commit and sha256 in `boringssl.json`.
- Generated artifacts are gitignored; committed browser import is `dist/croak.wasm.js`
  and root source of truth is `dist/cacert.pem`. See `.gitignore` for exact regeneration commands.
