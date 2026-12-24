# Croak v0.50.0-alpha, Internal Security Audit

**Scope**: `Croak` plus Scramjet browser SDK (`browser/croak*`, `browser/croak-transport.ts`).
**Date**: 2026-12-23. **Auditor role**: internal engineering review (source inspection + static invariant checks).
**Pin reviewed**: BoringSSL `887a56d68bdec6e6b5c7e50d8039aa0a6b958a68`, cached tarball SHA-256 `f5954559b3af33f9e570d747b2403de1e76e5c3016723ab71db923c6786cf810`.

> **Status notice, NOT an independent audit.** This document is an **INTERNAL audit**, not an "Independent Security Audits" sign-off. Under [PLAN.md](../docs/PLAN.md), external third-party sign-off remains an open **process milestone** requiring a qualified independent party. Passing `acceptance/check.mjs` (11/11), `acceptance/v050.mjs` (88/88), `tools/verify-all.mjs` (44/44), `conformance/run.mjs` (578/578 RFC wire vectors, 9,316 checks, 1 documented external-interop gap), `fuzz/run.mjs` (100,000 iterations / 0 crashes), and `security-audit/checks.mjs` (12/12) demonstrates functional and static-invariant gates, **not** adversarial security assurance (no ASan/UBSan campaign evidence). See [docs/SECURITY.md](../docs/SECURITY.md) section 7 for honest public disclosure.
>
> **Architecture update (2026-12-24):** TLS now terminates **in the browser** inside `dist/croak-full.wasm` (670,588 B, 35 exported functions, 20 MiB heap) over any Wisp v2 WebSocket server. The Wisp server forwards TLS record ciphertext verbatim and never terminates TLS or parses HTTP. Wisp v2 is the only browser server path; `server/`, `modules/` and `src/` hold the native C++ engine and its independent tests. See [docs/e2e/E2E_TLS_CONTRACT.md](../docs/e2e/E2E_TLS_CONTRACT.md) and [docs/e2e/E2E_TLS_SECURITY.md](../docs/e2e/E2E_TLS_SECURITY.md) for the current trust boundary; the findings below are retained with the E2E pivot noted where relevant.

## 1. Threat model

| Asset | Trust boundary / owner |
| --- | --- |
| Browser WebPKI roots (`dist/cacert.bin`, 120,438 B DER / 113 roots), TLS session keys and plaintext HTTP | Browser `croak-full.wasm` (BoringSSL) + `Croak`; the relay never holds E2E session keys or plaintext |
| Relay process memory, legacy origin egress TLS config, OS trust anchors, CA PEM, proxy credentials (native self-test / H3 origin-driver path only) | `server/` C++ process (CLI `--ca`, `--proxy`, `--no-verify`; `server/detail/cli.cpp`) |
| Wisp v2 control WebSocket | Untrusted browser/guest client sending Wisp CONNECT, DATA, CONTINUE, CLOSE and INFO packets (`browser/croak-e2e/tunnel/wisp.ts`) |
| Wisp server TCP egress, native C++ engine ingress | Egress IP/port policy and DNS rebinding protection at the Wisp server; native C++ engine findings below apply to `server/`, `modules/` and `src/` self-test paths |
| `croak.wasm` (8 exports) and `croak-full.wasm` (35 exported functions, 20 MiB heap, BoringSSL E2E TLS ABI) | Browser linear memory, host-provided WASI imports `random_get` / `clock_time_get` (`wasm-full/wasi_shims.c`, `browser/croak/full-wasm.ts`) |
| Upstream dependency tarballs (BoringSSL, brotli, zstd) | GitHub codeload over TLS, verified by SHA-256 (`boringssl.json`, `tools/update-boringssl.mjs`, `modules/client/extra/vendor.json`) |

**Adversaries**: (A1) malicious guest controlling Wisp CONNECT `host:port` and native CGT/1 frames; (A2) on-path network attacker near the Wisp server, Wisp control WebSocket, or native DoH bootstrap IPs; (A3) malicious origin sending malformed HTTP/1.1, H2, H3, QPACK, WS or TLS records; (A4) hostile WASM caller passing invalid handles/pointers/caps; (A5) compromised or tampered upstream tarball; (A6) any holder of a locally installed Chrome-trusted root CA in native WebTransport self-test deployment.

**Security goals & controls present**: browser-terminated E2E TLS 1.2 - 1.3 via upstream BoringSSL in `croak-full.wasm` with `SSL_VERIFY_PEER` + `SSL_set1_host` by default and DER `dist/cacert.bin` WebPKI anchors (`wasm-full/wasm_full.cpp`, `browser/croak-e2e/tls.ts`); ciphertext-only Wisp v2 byte tunnel with no TLS/HTTP parsing; SPKI pinning + session cache in the E2E WASM ABI (`croak_tls_conn_peer_spki`) and parity client; frame/credit/window bounds; 2-import WASI allowlist with WebCrypto CSPRNG (H-05 remediated); static bounded WASM heaps; no `eval`/`Function` in browser SDK; SHA-256 pinned dependencies.

## 2. Findings (ranked)

Severity counts: **1 Critical, 6 High, 10 Medium, 5 Low, 3 Info** (25 findings total).

### Critical

**C-01, CRLF injection / HTTP request smuggling on HTTP/1.1 and WS egress**
- Evidence: `server/relay.cpp:212-220` takes `method`, `url`, `headers`, `origin`, `referrer` verbatim from `HTTPOpen` JSON; `server/detail/net/json.cpp:106-137,265-272` JSON string decoder accepts `\r`, `\n`, `\u000a` and `headersFromJson` emits raw pairs; `modules/client/detail/codec.cpp:89-153` `parseUrl` never rejects CR/LF/control bytes in host, path, or query; `server/detail/sessions/common.cpp:34-57` `serializeH1` concatenates method/path/query/authority/header name+value straight into the wire with `\r\n` and `Connection: keep-alive` (`:56`); `server/detail/ws/ws_client.cpp:99-118` concatenates target, `opts.protocols`, and headers into the WS GET; `src/http.cpp:40-68` core `serializeRequest` likewise.
- Impact: a guest can inject `\r\n` into a header or URL path to split the upstream request, smuggle an arbitrary second request (e.g. to internal/metadata endpoints), override `Host`, or poison a pooled keep-alive `H1Session` for later requests. H2/H3 binary framing is not line-split, but H1 fallback (`server/detail/egress.cpp:130-138`) makes this reachable on the legacy origin-egress path.
- **Status: FIXED.** Ingress validation rejects CRLF/control bytes; `security-audit/checks.mjs` C-01 remediation passes **62/62** checks. In the browser E2E path, HTTP/1.1 requests are serialized inside browser-terminated TLS and the relay does no HTTP parsing.

### High

**H-01, Unrestricted SSRF, arbitrary-port egress and DNS-rebinding TOCTOU**
- Evidence: `server/relay.cpp:212-222` accepts arbitrary `url`; `server/detail/egress.cpp:108-115` checks only `scheme` (`http`/`https`); `server/detail/net/common.cpp:154-172` `parseTargetUrl` enforces scheme but no IP/CIDR/deny-list; `server/detail/sessions/common.cpp:16-32` `connectOrigin` -> `SocketTransport::connect` (`common.cpp:326-390`) resolves via `resolveHost` (`server/detail/net/doh.cpp:58-80`) then connects with no resolved-IP pin; `server/detail/tunnel/tunnel.cpp:19-27` permits arbitrary `ws:`/`wss:` targets.
- Impact: with `--host` exposed beyond loopback (`server/detail/cli.cpp:49`), any guest can reach `127.0.0.1`, `169.254.169.254`, RFC1918 services, and scan ports. Plain HTTP has no IP binding between resolve and connect (classic DNS rebinding); HTTPS is mitigated by `SSL_set1_host` (`common.cpp:452`, `src/tls_boringssl.cpp:204`) but not by an egress policy.
- Remediation: add configurable egress policy (deny link-local/loopback/private/reserved ranges unless explicitly allowed, port allowlist, redirect re-validation); pin the validated resolved IP across connect; bind the Wisp server to loopback by default. Accepted risk only for isolated/loopback deployments with explicit documentation. **Still open under E2E TLS:** Wisp CONNECT asks the server to open plain TCP before any TLS handshake, so browser certificate verification does not mitigate H-01; see [docs/e2e/E2E_TLS_SECURITY.md](../docs/e2e/E2E_TLS_SECURITY.md) section 1.1.

**H-02, DoH bootstrap disables certificate verification (DNS poisoning trust tradeoff)**
- Evidence: `server/detail/net/doh.cpp:24-29` sets `tlsOpts.host = ip; tlsOpts.verify = false; // encrypted bootstrap against OS DNS failure`; hardcoded resolvers `1.1.1.1` (`/dns-query`, Host `1.1.1.1`) and `8.8.8.8` (`/resolve`, Host `dns.google`) at `doh.cpp:82-87`; invoked when `getaddrinfo` fails 3× (`doh.cpp:64-77`); response parsed by substring search for `"data":"` / `"Address":"` and dot/count check only (`doh.cpp:42-53`).
- Impact: an on-path attacker able to hijack traffic to those two IPs can return arbitrary A records with no authentication; the loose parser also accepts non-answer JSON fields as IPs. Combined with H-01 this steers egress to attacker infrastructure.
- Remediation: set `tlsOpts.host` to `cloudflare-dns.com`/`dns.google`, keep `verify = true` with pinned CA/SPKI, use strict JSON/DNS-wire parsing that checks `Answer[].type == A` and TTL, and make DoH fallback opt-in via `experimental::FeatureFlag::DOH_FALLBACK` (`experimental/feature_flags.h:26`). Alternatively accept as documented best-effort recovery only when OS DNS is unavailable **and** authenticated DoH is implemented.

**H-03, Windows `FD_SET` stack-buffer overflow on descriptors >= 64**
- Evidence: `server/detail/net/common.cpp:354-358` calls `FD_SET(s, &wfds)` for a freshly created socket `s` with no `s < FD_SETSIZE` guard; `common.cpp:292-296` likewise `FD_SET(fd_, &rfds)` in `acceptOne`. On Winsock, `fd_set` is a fixed 64-slot stack array.
- Impact: under high descriptor load on Windows (the verified build platform, `README.md:48`), `FD_SET` writes past `fd_array` onto the stack -> memory corruption / crash, potentially exploitable.
- Remediation: replace `select` with `WSAPoll` (Windows) / `poll` (POSIX) for connect readiness and accept; or guard `static_cast<size_t>(s) >= FD_SETSIZE` and reject/fallback. Add a test with descriptors >= 64.

**H-04, Unbounded client-controlled request bodies, streams, chunks and credit overflow (DoS)**
- Evidence: `server/relay.cpp:112-121` `HttpOpen` inserts any `f.id` with no per-connection/global stream cap and spawns a `std::thread` per stream (`relay.cpp:197-201`); `relay.cpp:130-138` `Op::Data` appends to `hs->reqBody` without debiting the 256 KiB credit window it granted at `:117`; `relay.cpp:225-242` accumulates `body` unbounded; `relay.cpp:123-128` `hs->credits += decodeCredit(...)` can overflow `uint64_t`; `relay.cpp:243-256` allows 8192 queued chunks × 64 KiB ≈ 512 MiB per stream; identical patterns in `server/webtransport/detail/cgt/cgt_session.cpp:91-111`.
- Impact: a single guest can exhaust RAM or thread limits with one control socket, ignoring credit grants.
- Remediation: enforce server-side C->S credit ledger (debit on `Op::Data`, replenish only on `Op::Credit`), saturating credit arithmetic, cap concurrent streams/threads per connection and globally, cap request/response body bytes and `s->out` bytes (not just chunk count). **Still open for Wisp deployments:** server-side stream/connection caps and credit accounting are required before exposing a Wisp server to untrusted guests; see [docs/e2e/E2E_TLS_SECURITY.md](../docs/e2e/E2E_TLS_SECURITY.md) section 4.

**H-05, CSPRNG downgrade to `Math.random()` in browser WASM entropy shim**
- Evidence (historical): `browser/croak/full-wasm.ts` previously filled `random_get` with `Math.random() * 256` when `crypto.getRandomValues` was unavailable; `wasm-full/wasi_shims.c` forwards `getentropy` to `wasi_random_get` for BoringSSL client random and key generation; `wasm-full/README.md` requires `random_get` never to return predictable bytes.
- Impact: in a non-secure context or legacy browser, TLS ClientHello randomness / key-share entropy becomes predictable, critical now that `croak-full.wasm` performs full browser-terminated E2E TLS key generation.
- **Status: FIXED (fail-closed).** `browser/croak/full-wasm.ts` throws when WebCrypto `crypto.getRandomValues` is missing, with no `Math.random` fallback; `security-audit/checks.mjs` H-05 remediation passes **8/8**. Static check labels S7/S12 retain the historical advisory text intentionally.

**H-06, Auto-generated local WebTransport root CA + cleartext private key deployment risk**
- Evidence: `server/webtransport/detail/cert/cert.cpp:135-193` generates a local root CA + leaf on first run, writes leaf cert, root cert, and unencrypted leaf private key to one PEM file with `BIO_new_file(certPath, "wb")` (no `0600`/ACL hardening, `:166-174`); fixed serials `0x47747041`/`0x47747042` (`:66,97`); `README.md:76-88` instructs installing this CA in the Chrome Root Store via enterprise policy for live WebTransport.
- Impact: installing an auto-generated root whose private key sits in the relay's working directory into Chrome's Root Store grants that key global HTTPS/WebTransport trust; weak/non-random serials and world-readable PEM widen exposure.
- Remediation: use a CA-trusted certificate (ACME/public CA) for any non-test deployment; if local CA is unavoidable, restrict to dedicated test profiles, write key with `0600` on POSIX / restricted ACL on Windows, use random 128-bit serials, and separate key file from cert chain.

### Medium

**M-01, HTTP/1.1 response parser integer overflow and framing ambiguity**, `src/http.cpp:135-148` `n = n * 16 + v` unchecked in chunk-size parsing (wrap -> chunk desync); `src/http.cpp:106-112` `Transfer-Encoding: chunked` overrides `Content-Length` and multiple/conflicting `Content-Length` are last-wins (smuggling per RFC 9112 section 6.3); `src/http.cpp:80` accumulates unbounded lines; `server/detail/sessions/h1.cpp:62-68,100-101` buffers `raw` before header-end validation with no header-size cap. Fix: overflow-checked hex with cap, reject conflicting CL/TE, cap header bytes (64 KiB) and body.

**M-02, WASM boundary dereferences unvalidated `u32` handles as pointers**, `wasm-full/wasm_full.cpp:227-234` casts `handle` directly to `QpackCtx*` (only `handle == 0` is special-cased); `:273-278` and `:298-306` dereference `TlsCtx*` without null check; `:413-418` same for QPACK. A hostile host can pass an arbitrary linear-memory address -> trap or pointer confusion inside the sandbox. Fix: opaque small integer handle table with magic/generation checks and null validation on every export.

**M-03, Free-list allocator lacks corruption/double-free defenses; formatter overflow**, `wasm-full/wasi_shims.c:106-128` `free()` trusts arbitrary `ptr` and `hdr[1]` with no alignment/range/canary/double-free check; `malloc` (`:37-52`) and `free` coalescing (`:118-127`) can loop or stall on `block_size == 0`; `realloc` (`:94-104`) uses user size `hdr[0]` instead of block capacity; `vsnprintf` width/precision parsing (`:309-317`) and `emit`/`o->len` (`:270-273,357`) have unchecked arithmetic / `int` truncation. Contained by WASM linear memory + 20 MiB static free-list heap and 200-cycle stress (`wasm-full/smoke-extended.mjs`), but not hostile-input safe. Fix: header magic + double-free detection, checked integer math, width/precision caps, fuzz with malformed free sequences.

**M-04, Core WASM bump allocator overflow and no reclamation**, `src/wasm.cpp:18-24` `n = (n + 15u) & ~size_t(15)` and `g_brk + n` can wrap for hostile sizes; `:59-64` `operator delete` is a no-op; `StreamMux::open` (`src/quic.cpp:262-269`) uses `std::map` (`operator new`) with no stream cap, so repeated `croak_mux_open` exhausts the 256 KiB heap (`browser/croak/wasm.ts:175-179` has no cap). Fix: checked size rounding, cap `StreamMux` streams, reject inputs exceeding scratch bounds before allocation.

**M-05, Unchecked `size_t`->`int` casts and frame-length addition in native paths**, `server/detail/net/common.cpp:392-402` `SocketTransport::send`, `src/tls_boringssl.cpp:256-266` `BoringSslSession::write`, `src/tls_boringssl.cpp:186` `BIO_new_mem_buf(..., static_cast<int>(opts.caPem.size()))`, `server/detail/net/common.cpp:120-129` `out.resize(5 + payload.size)` (unreachable under 32 MiB WS frame cap but unguarded), `server/detail/sessions/h2.cpp:71-78` unbounded `ByteQueue::push` (`common.cpp:468-471`). Fix: chunk loops at `INT32_MAX`, checked additions, cap `ByteQueue`.

**M-06, CA store and pinning gaps**, `src/tls_boringssl.cpp:21-39` `loadSystemRootCerts` imports every cert in Windows `ROOT` via `CertOpenSystemStoreW`/`X509_STORE_add_cert` without honoring Windows disallowed/untrusted CTL or per-cert trust settings and ignores `X509_STORE_add_cert` failure (`:31`); `server/detail/net/common.cpp:416-431` similarly ignores `X509_STORE_add_cert` return (`:422`); SPKI pinning lives only in `modules/client/extra/tls/tls_ext.cpp:88-98,289-291` and is not exposed by relay `TlsConfig` (`common.h:124-130`) or `EgressPool`; no OCSP/CRL/CT enforcement. Fix: use platform chain verification / disallowed-cert filtering, propagate `X509_STORE_add_cert` errors, add optional SPKI pin list to `TlsConfig`, define CT/OCSP policy.

**M-07, Case-sensitive WebSocket forbidden-header filter**, `server/detail/net/common.cpp:190-194` `isForbiddenWsHeader` compares names to lowercase literals with `==` after `isHopHeader` (which is case-insensitive); canonical `Sec-WebSocket-Key`, `Sec-WebSocket-Protocol`, etc. bypass the filter in `server/detail/ws/ws_client.cpp:115-118`, allowing duplicate/conflicting upgrade headers on egress. Fix: case-insensitive comparison for all forbidden names.

**M-08, Relay concurrency and lifecycle races**, `server/relay.cpp:172-181` `Op::Abort` reads `hs->url` while `handleHttp` writes it at `:222` outside `s->mu` (data race; cancel can target wrong/empty origin); `relay.cpp:402-424` detached accept thread captures `this` and may outlive `CroakRelay::stop()` before `conns_` insertion (UAF window); `WsFraming::closed_` plain `bool` (`server/detail/ws/ws.h:52`) read by `sendGt` (`relay.cpp:95`) while `shutdown()` calls `ws_->close()` (`relay.cpp:72`), data race; similar in `server/webtransport/detail/cgt/cgt_session.cpp:25-62`. Fix: guard `url` under mutex, track/join detached threads, make `closed_` atomic.

**M-09, Post-quantum TLS module not wired into production TLS paths**, `modules/pqtls/pqtls.cpp:112-157` exposes `configurePqGroups` (`X25519MLKEM768`, hybrid fallback to classic; `X-Wing` explicitly unsupported at `:119-121`), gated by `experimental/feature_flags.h:19` `PQ_TLS` (default OFF), but neither `src/tls_boringssl.cpp:178-198` nor `server/detail/net/common.cpp:411-432` calls it. Egress therefore negotiates classic groups only (harvest-now-decrypt-later exposure). Fix: wire `configurePqGroups` into `SSL_CTX` setup behind the flag and test negotiation against the pinned BoringSSL.

**M-10, URL path canonicalization gaps**, `modules/client/detail/codec.cpp:12-38` `removeDotSegments` does not normalize backslashes or percent-encoded `%2e%2e` segments; `parseTargetUrl` (`common.cpp:154-172`) allows arbitrary authority characters besides scheme checks. Fix: reject control characters and backslashes in path/query, apply percent-decoding before dot-segment removal or reject encoded dots consistently; combine with C-01 validation.

### Low

**L-01, Error reflection to guest**, `server/relay.cpp:280,328` sends `egressErr` verbatim in `Op::Error`; `server/detail/sessions/h1.cpp:59,104,118`, `server/detail/sessions/h2.cpp:52-53`, `server/detail/net/doh.cpp:78` include host/URL/TLS error strings. May disclose internal hostnames, resolved IPs, or proxy URL credentials. Fix: redact userinfo and map internal errors to generic codes.

**L-02, Debug/verbose logging of sensitive URLs and headers**, `server/detail/sessions/h2.cpp:11-18,52` (`CROAK_DEBUG` env -> stderr with full `req.url`); `server/webtransport/webtransport_relay.cpp:189-195` unconditionally logs `sec-webtransport*` header name/value and path to stderr. Fix: gate WT header logging, redact userinfo/auth/cookie values, avoid logging full request URLs in production.

**L-03, Unbounded CA PEM file read / PEM size cast**, `server/detail/cli.cpp:20-26` slurps `--ca` file into `std::string` with no size cap; `src/tls_boringssl.cpp:186` casts `caPem.size()` to `int`; `modules/client/extra/tls/tls_ext.cpp:149`. Fix: cap CA file size (e.g. 1 MiB) and check before cast.

**L-04, WASM clock fallback (E2E TLS context now verifies peers)**, `wasm-full/wasi_shims.c` silently returns epoch 0 when `clock_time_get` fails, and `browser/croak/full-wasm.ts` uses `Date.now()` for realtime ns; `croak_tls_ctx_new` now defaults to `SSL_VERIFY_PEER` + `SSL_set1_host` (only `croak_tls_ctx_set_verify(ctx, 0)` disables it by explicit opt-in), so the old "ClientHello-only, no peer certificate validated" caveat no longer applies. Fix: propagate clock errors; never use `verify = 0` in production.

**L-05, Unauthenticated WS frame masking tolerance, FIXED**, `server/detail/ws/ws.cpp` now rejects `masked == maskOut_` per RFC 6455 section 5.1 (client->server frames must be masked; server->client frames must not be), with companion `WsClient` fix; `ws_masking_test`: 11/11 passed, `c01_test`: 62/62 passed.

### Info

**I-01, Verified positive controls**, no curl/MbedTLS symbols (`S1`); SHA-256 pins enforced on BoringSSL/brotli/zstd (`boringssl.json:3-4`, `tools/update-boringssl.mjs:56-60`, `modules/client/extra/vendor.json:9,24`, `modules/client/extra/fetch_vendor.mjs:57-61`); no `eval`/`Function`/string-code in browser SDK (`S4`); exactly 2 WASI imports in source, compiled binary, and host bridge (`S5 - S7`); C ABI out-param cap guards (`S9`, `wasm-full/wasm_full.cpp:202,302,312,344,365,434,447,456,471`; `src/wasm.cpp:73,82,98`); frame/body bounds (`S8`); TLS 1.2+ minimum, `SSL_VERIFY_PEER` + `SSL_set1_host` defaults (`S11`); WebSocket path checks in native self-test ingress (`server/detail/ws/ws.cpp:58-64`, `server/webtransport/webtransport_relay.cpp:170`); `RAND_bytes` WebTransport session IDs (`server/webtransport/webtransport_relay.cpp:184-186`).

**I-02, Supply-chain caveats**, `tools/update-boringssl.mjs:26` and `modules/client/extra/fetch_vendor.mjs:23` pass `--ssl-no-revoke` on Windows (disables cert revocation checking during download); `update-boringssl.mjs:45` honors optional `pin.tarball` URL override; `tar -xzf` extraction relies on the pinned hash without path validation; `--check` only prints upstream HEAD (`update-boringssl.mjs:35-43`) and pin updates are manual (`README.md:66-74`) with no GPG signature, SBOM, or CVE feed. `experimental/feature_flags.h:3-4` defaults all experimental flags OFF (safe default).

**I-03, Verification scope**, `acceptance/verdict.json` 11/11, `acceptance/v050-report.json` 88/88, `tools/verify-all.mjs` 44/44, `conformance/report.json` 578/578 RFC wire vectors / 9,316 checks / 1 documented gap, `fuzz/report.json` 100,000 iterations / 0 crashes, and `security-audit/checks.json` 12/12 are deterministic functional/static gates; they do not cover ASan/UBSan/MSan or third-party adversarial code review (tracked in [PLAN.md](../docs/PLAN.md)).

## 3. Automated static check results

Command: `node Croak/security-audit/checks.mjs`
Result: **12/12 PASS** (`ok: true`; final run `2026-12-24T03:31:25.216Z`), written to `security-audit/checks.json`.

| ID | Invariant | Result | Key evidence |
| --- | --- | --- | --- |
| S1 | No curl/MbedTLS API symbols | PASS | 200 sources scanned at final run, 0 hits |
| S2 | BoringSSL sha256 pin matches cached tarball | PASS | `ref=887a56d6...`, `pin=cached=f5954559b3af33f9`, updater rejects mismatch |
| S3 | Brotli/Zstd sha256 pins enforced | PASS | `brotli@v1.1.0:e720a6ca2942`, `zstd@v1.5.7:37d7284556b2` |
| S4 | No eval/Function/string-code in browser SDK | PASS | 6 TS files, 0 hits |
| S5 | WASI source import allowlist | PASS | `wasi_snapshot_preview1.random_get`, `.clock_time_get` |
| S6 | Compiled `croak-full.wasm` import allowlist | PASS | 2 imports, both allowlisted (binary import section parsed) |
| S7 | Browser WASI host bridge allowlist + WebCrypto | PASS | `methods=random_get,clock_time_get`; historical advisory label `hasInsecureMathRandomFallback=true` (H-05 remediated fail-closed in `browser/croak/full-wasm.ts`, 8/8) |
| S8 | Max-frame / buffer bounds present | PASS | WS 32 MiB, H1 64 MiB, DoH 1 MiB, handshake 64 KiB, CGT/1 64 KiB chunk |
| S9 | WASM C ABI out-param cap checks | PASS | 5 full + 3 core `> cap` guards, QPACK `need > cap - off`, info struct caps |
| S10 | Static bounded WASM heap + overflow guards | PASS | 20 MiB free-list heap (`croak-full.wasm`; core 256 KiB bump heap), `calloc` overflow guard |
| S11 | TLS verification + hostname check defaults | PASS | `verify=true`, `SSL_VERIFY_PEER`, `SSL_set1_host`, `--no-verify` opt-in |
| S12 | WASM entropy primary source CSPRNG | PASS | `getentropy`->`wasi_random_get` (256 B cap), WebCrypto primary; H-05 fallback removed |

**Note on static gates**: S7/S12 retain the historical `hasInsecureMathRandomFallback=true` advisory label from the original H-05 finding, which is now remediated fail-closed (8/8). Static checks enforce invariants present in code; they do not prove absence of the remaining C-01..M-10 findings.

## 4. Recommended priority order

1. **H-01 + H-04 (Wisp server exposure)**: enforce server-side egress IP/port policy with resolved-IP pinning on Wisp CONNECT, plus credit accounting, stream/thread/body caps before exposing a Wisp server to untrusted guests.
2. **H-02 + H-03**: authenticate DoH bootstrap; replace Winsock `select` with `WSAPoll` (or `FD_SETSIZE` guard).
3. **H-06 + M-07**: harden/handle WebTransport local CA/key lifecycle; case-insensitive forbidden-header filters.
4. **M-01..M-10**: parser overflow/framing checks, WASM handle table, allocator hardening, CA/pinning wiring, concurrency fixes, PQ flag wiring.
5. **External third-party audit + ASan/UBSan campaign**: required before claiming "Independent Security Audits" complete ([PLAN.md](../docs/PLAN.md), [docs/SECURITY.md](../docs/SECURITY.md) section 7).

**Resolved since the original audit:** C-01 (62/62), H-05 (8/8), L-05 (11/11 `ws_masking_test`).
