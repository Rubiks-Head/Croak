# Croak, Changelog & Release Notes

All notable changes to Croak are documented here. Format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versioning
follows SemVer with the pre-1.0 rules in [LTS.md](./LTS.md).
Security reports and disclosure process: [SECURITY.md](./SECURITY.md); browser-terminated E2E TLS trust boundary: [E2E_TLS_SECURITY.md](./e2e/E2E_TLS_SECURITY.md).

## Changelog template

Copy this block for each new tag and fill in every section (`None` if empty):

```markdown
## [X.Y.Z(-prerelease)] - YYYY-MM-DD

### Summary
One-paragraph description of the release theme and compatibility stance.

### Pinned dependencies
- BoringSSL: `<commit SHA>` / tarball sha256 `<sha256>` (upstream, unmodified)
- Brotli: `<ref>` / sha256 `<sha256>`
- Zstd: `<ref>` / sha256 `<sha256>`

### Added
- ...

### Changed
- ... (call out breaking changes and migration steps explicitly)

### Fixed
- ...

### Security

- None published for v0.50.0-alpha (no CVEs assigned to Croak to date).
- **Independent third-party audit is planned, not completed.** The internal
  audit ([security-audit/REPORT.md](../security-audit/REPORT.md), 25 findings,
  12/12 static checks) is complete; Critical C-01 (CRLF injection, 62/62) and
  High H-05 (insecure `Math.random` CSPRNG fallback, 8/8) are remediated.
  External sign-off is still required. See [SECURITY.md](./SECURITY.md) section 7 and
  [E2E_TLS_SECURITY.md](./e2e/E2E_TLS_SECURITY.md) section 4.

### Target scope (clarified)

Croak targets **parity with what libcurl.js 0.7.5 actually provides** for web
transport (HTTP/1.1, HTTP/2, HTTPS/TLS, WebSocket, cookies, redirects, auth,
compression, streaming, TLS config/CA/pinning, C++->WASM), plus HTTP/3 + QUIC
where libcurl.js has no backend. Full curl-CLI non-HTTP protocol support
(FTP/SFTP/SMTP/LDAP/etc.) is **not** a target and is outside Scramjet's
`ProxyTransport` (HTTP(S)+WS(S)) surface.

### Known limitations

1. **Browser-terminated E2E TLS over Wisp v2.**
   Like libcurl.js, Croak terminates TLS **in the browser** inside upstream
   BoringSSL compiled to `dist/croak-full.wasm` (670,588 B, 35 exported
   functions, 20 MiB reserved WASM heap). `Croak` loads the WebPKI
   anchor set from `dist/cacert.bin` (120,438 B, 113 DER roots, `CRKD` v1
   container; PEM also accepted), enforces `SSL_VERIFY_PEER` + `SSL_set1_host`
   by default, and supports optional SPKI pinning; TLS 1.2 and 1.3 are verified
   separately (`tests/tls/tls-versions.mjs`). Wisp v2 is the only browser server
   path. Any Wisp v2 server opens plain TCP to the requested `host:port` and
   forwards TLS record ciphertext verbatim, with no TLS termination and no
   HTTP/header/cookie parsing. Server-side SSRF/egress controls (`H-01`) remain
   mandatory at TCP connect
   (see [E2E_TLS_CONTRACT.md](./e2e/E2E_TLS_CONTRACT.md) and
   [E2E_TLS_SECURITY.md](./e2e/E2E_TLS_SECURITY.md)).
2. **Native C++ engine tested independently.** The `server/`, `modules/` and
   `src/` trees hold the C++17 engine, native WebTransport/QUIC ingress and
   loopback self tests. They are not used by browser Croak.
3. **H3 origin egress (loopback-verified; outbound UDP blocked on this host).**
   `server/detail/h3driver/` wires real QUIC v1 + TLS 1.3 + H3 origin egress
   into `EgressPool` with OS root trust and generic H2/H1 fallback;
   `croak_h3driver_test` passes 18/18 (GET/POST/large/abort/fallback/reject).
   Live public H3 origins could not be reached because outbound UDP is blocked
   here (H2 fallback succeeded). Multi-megabyte H3 bodies and long-lived H3
   session reuse over loopback are not asserted.
4. **Remaining internal audit findings.** 23 of 25 internal findings are not
   demonstrably remediated (H-01 SSRF/rebinding, H-02 DoH bootstrap
   `verify=false`, H-03 `FD_SET` guard, H-04 credit caps, H-06 local dev CA).
   See [security-audit/REPORT.md](../security-audit/REPORT.md) and
   [SECURITY.md](./SECURITY.md) section 7; this is not an external audit sign-off.
5. **No TLS fingerprint forgery / bot-challenge solving**, and H2 server push,
   ECH, and non-HTTP curl schemes are not implemented (libcurl.js 0.7.5 also
   ignores PUSH_PROMISE and has no ECH backend).
6. **an older Scramjet host fails Google sign-in attestation (`rrk=46`) identically to
   libcurl.js.** Scramjet **2.1.0 + Croak E2E (`Croak`)** passes
   Google's sign-in identifier stage: `MI613e` returns `FIRST_AUTH_FACTOR` /
   `INITIALIZED` and reaches `/v3/signin/challenge/pwd` with zero `rrk=` codes
   (verified with test email `082011jg@gmail.com` on 2026-12-24, no password
   entered; same Wisp server, IP, and Chrome 159 headful flags). The minimal transport
   adapter change is `formatRawHeaders()` (RawHeaders pairs + `location`
   property, default in `src/croak-transport.ts`, opt-out `rawHeaders: false`
   for legacy 1.x/`.bare-mux` bundles). Complete sign-in past the password/2FA
   stage was not exercised (user credentials are not held by this harness).

### Verification evidence (2026-12-24, Windows, GCC 13.2 / Zig clang 22, CMake/Ninja, `wasm-opt` 112)

| Suite / gate | Result |
| --- | --- |
| `node acceptance/check.mjs` | **11/11** (`claimable: true`, incl. separate TLS 1.2/1.3 verification) |
| `node acceptance/v050.mjs` | **88/88 passed** (fail-fast aggregate across all modules + reports) |
| `node tools/verify-all.mjs` | **44/44 passed** |
| `node conformance/run.mjs` | **578/578 RFC wire vectors**, **9,316 checks** (35 negative cases), **1 documented gap** (`GAP-EXTERNAL-INTEROP` only); see [PROTOCOL_GAPS.md](./gaps/PROTOCOL_GAPS.md) |
| `node fuzz/run.mjs` | **100,000 iterations / 8 targets, 0 crashes** |
| `node stability/soak.mjs --profile short` | **2400 req, 0 failures**, 656.35 req/s, p50 47 ms, 0 RSS growth |
| `tests/tls-verify.mjs` | **7/7** E2E TLS contract assertions (WebPKI DER load, valid chain, self-signed/wrong-host/expired/tampered rejection, SPKI pin) |
| `tests/tls/tls-versions.mjs` | **PASS** TLS 1.2 and TLS 1.3 separately, with full `SSL_VERIFY_PEER` / `SSL_set1_host` |
| `modules/quic_driver/quic_e2e_test.exe` | **43 checks** (real UDP QUIC v1 + TLS 1.3 + H3 + loss recovery) |
| `server/build/croak_h3driver_test.exe` | **18/18** (native H3 origin egress check) |
| `server/build/croak_relay_test.exe` | **27/27** (native C++ relay self-test) |
| `server/webtransport/build/webtransport_relay_test.exe` | **15/15** (+ Chrome compat opt-in via `-DCROAK_CHROME_COMPAT=ON`) |
| `modules/security/cert_validation_test.exe` | **613 checks** |
| `security-audit/checks.mjs` | **12/12 PASS**, C-01 (62/62) + H-05 (8/8) remediations green |
| `dist/croak.wasm` / `dist/croak-full.wasm` | **383,615 B** / **670,448 B** (35 exported functions, 2 WASI imports, 20 MiB heap, −67.5% vs libcurl.js 2,065,318 B) |
| `dist/cacert.bin` | **120,438 B** DER WebPKI bundle, 113 roots (`CRKD` v1), CA load **1.52 ms** (was 412 ms PEM) |
| Live Croak E2E ProxyTransport host (`example.org`, `www.google.com`) | **OK**, browser-terminated TLS in `croak-full.wasm`, ciphertext-only Wisp v2 tunnel, zero legacy assets |
| Separate TLS 1.2/1.3 verification (`tests/tls/tls-versions.mjs`) | **PASS**, `SSL_VERIFY_PEER` + `SSL_set1_host`, ALPN, resumption, wrong-host rejection |
| Croak E2E ProxyTransport host Google sign-in identifier stage | **password stage reached** (`MI613e FIRST_AUTH_FACTOR`, 0 `rrk=`; 1.1.0 + Croak and 1.1.0 + libcurl.js both `rrk=46`) |

### Final optimization results

Measured final E2E-TLS results are in [bench/FINAL_OPTIMIZATION.md](../bench/FINAL_OPTIMIZATION.md)
(machine-readable source: `bench/final-optimization.json`):

- **CA load:** 1.52 ms from `dist/cacert.bin` (113 DER roots) vs 412 ms PEM; cold init 3.51 ms, warm init 0.55 ms.
- **Browser A/B (40 rounds/target, 160 navigations):** Croak 95.17 ms mean / 173 ms p95 vs libcurl.js 128.55 ms / 296 ms (−26.0% mean, −41.6% p95); TLS 1.2 and 1.3 verified separately.
- **Distribution size:** Croak E2E 1,040,880 B raw / 430,616 B brotli q11 vs libcurl.js 5,777,083 B / 2,007,569 B.
- **Conformance / robustness:** the gate table above (4 code fixes plus `GAP-QUIC-INITIAL-PTO` reclassified as NOT A GAP at 999000 us per RFC 9002 section 6.2.1; 1 external-interop limit documented in [PROTOCOL_GAPS.md](./gaps/PROTOCOL_GAPS.md)).

**Reproduce:**

```powershell
node Croak/tools/build.mjs
node Croak/tools/verify-all.mjs
node Croak/acceptance/check.mjs
node Croak/acceptance/v050.mjs
node Croak/conformance/run.mjs
node Croak/tools/update-boringssl.mjs --check
```

Conformance, fuzz, benchmark, and stability suites are now green; their status
and release-gate requirements are tracked in [PLAN.md](./PLAN.md),
[FINAL_OPTIMIZATION.md](../bench/FINAL_OPTIMIZATION.md), and [LTS.md](./LTS.md) section 8.
