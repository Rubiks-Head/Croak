# Croak E2E TLS, Security Boundary & Trust Assets

**Date:** 2026-12-24 · **Applies to:** `Croak v0.50.0-alpha` browser E2E TLS over Wisp v2
**See also:** [E2E_TLS_CONTRACT.md](./E2E_TLS_CONTRACT.md), [SECURITY.md](../SECURITY.md) section 3.1 and section 7,
[../../security-audit/REPORT.md](../../security-audit/REPORT.md),
[../../tests/tls-verify.mjs](../../tests/tls-verify.mjs),
[../../tests/tls/tls-versions.mjs](../../tests/tls/tls-versions.mjs)

## 1. Trust boundary

TLS is terminated **inside the browser**, in `dist/croak-full.wasm` (670,588 B,
35 exported functions, 20 MiB reserved heap; pinned upstream BoringSSL), not at
the Wisp server. Every trust decision about the remote origin therefore happens
in client-controlled WASM code running in the browser. TLS 1.2 and 1.3 are
verified separately (`../../tests/tls/tls-versions.mjs`).

| Layer | Trust responsibilities | What it must NOT do |
| --- | --- | --- |
| Browser `croak-full.wasm` (BoringSSL) | Load 113 WebPKI DER roots from `dist/cacert.bin` into `X509_STORE` (`croak_tls_ctx_set_ca`; 1.52 ms vs 412 ms PEM; PEM also accepted); `SSL_VERIFY_PEER` + `SSL_set1_host` by default (`croak_tls_ctx_set_verify(ctx, 1)`); SNI + ALPN (`h2,http/1.1`); handshake via in-memory non-blocking BIOs; 32-slot `SSL_SESSION` resumption cache; expose peer DER SPKI (`croak_tls_conn_peer_spki`) for optional pinning | Never disable verification except by explicit opt-in (`mode = 0`); never trust a bundled test CA in production; never send HTTP plaintext before the handshake succeeds and hostname/pin checks pass |
| Browser WASI host bridge | `wasi_snapshot_preview1.random_get` backed by WebCrypto `crypto.getRandomValues` (CSPRNG for ClientHello random, key shares, and E2E key generation); `clock_time_get` for X.509 validity checking; exactly 2 allowed imports | No `Math.random` fallback (H-05 remediated fail-closed in `browser/croak/full-wasm.ts`, 8/8; `security-audit/checks.mjs` S7/S12 still record the historical advisory in their labels) |
| Wisp v2 server (any implementation) | WebSocket subprotocol `wisp-v2`; CONNECT supplies the TCP `host:port`; DATA forwards TLS record ciphertext verbatim; CONTINUE grants per-stream packet credits; CLOSE ends the stream | No TLS termination, no `SSL_*`, no HTTP parsing, no header/cookie/URL/body inspection, no plaintext logging |

Consequence: the Wisp server operator (or anyone on its network path) sees only
TLS record bytes (`0x16` handshake prefix, then encrypted application data) plus
the TCP `host:port` from Wisp CONNECT. It cannot read or modify HTTP requests,
cookies, headers, or response bodies without breaking BoringSSL record integrity.
The Wisp control WebSocket itself must be protected (WSS/TLS or trusted
loopback), otherwise an attacker could tamper with ciphertext or CONNECT targets.

### 1.1 SSRF still applies at TCP connect

Browser-side TLS certificate verification does **not** stop SSRF. Wisp CONNECT
asks the server to open a plain TCP socket to an arbitrary `host:port`, before
any TLS handshake occurs. A guest can still probe internal ports or reach a
service with a valid certificate (or speak non-TLS protocols), and DNS rebinding
can change the resolved address between policy check and `connect()`.

Mandatory server-side controls:

- Deny IP literals and resolved addresses in loopback, RFC 1918 private,
  link-local / `169.254.169.254` metadata, multicast, and reserved ranges unless
  explicitly allowlisted for an isolated deployment.
- Enforce a port allowlist (for example 443 only) and re-validate on every
  redirect.
- Pin the validated resolved IP across DNS resolution and `connect()` (TOCTOU).
- Bind the Wisp server to loopback by default; never expose it broadly without
  the egress policy above.

### 1.2 SPKI pinning

`croak_tls_conn_peer_spki` returns the peer certificate's DER SubjectPublicKeyInfo.
Pin enforcement is caller-side: compare its SHA-256 (or exact DER) against an
expected pin with constant-time comparison **after** handshake success and
**before** `croak_tls_conn_write`, failing closed on mismatch. `tests/tls-verify.mjs`
exercises both the matching-pin and mismatched-pin branches. With WebPKI roots
as the trust base, pinning is an optional extra defense, not a replacement for
chain + hostname verification.

## 2. WebPKI CA trust bundle

`Croak.init()` loads the compiled DER bundle `dist/cacert.bin`
(default `caURL: "/dist/cacert.bin"`) and passes it to `croak_tls_ctx_set_ca`,
which detects the `CRKD` v1 header (20-byte header + length-prefixed DER certs)
and loads all 113 roots into `X509_STORE` in **1.52 ms** (was 412 ms PEM).
PEM input is still accepted by `croak_tls_ctx_set_ca` for compatibility.

| Field | Value |
| --- | --- |
| Runtime bundle path | `Croak/dist/cacert.bin` (`CRKD` v1, 113 DER roots) |
| Runtime bundle size | `120438` bytes |
| Runtime bundle SHA-256 | `5b5269f4a47f06c55c6b6517c8b029dc75bc0ac78a8cb7c1897a37193e947dff` |
| Source of truth | `Croak/dist/cacert.pem` (`189475` bytes, 113 certs, SHA-256 `e356a5219f234da64b8589947e3a6f1ed9fc0906358c8d354d804bf3c0ff2f12`) |
| Source URL | `https://curl.se/ca/cacert.pem` (Mozilla `certdata.txt` extraction, https://curl.se/docs/caextract.html) |
| Upstream cert data date | `Thu Dec 3 04:12:02 2026 GMT` (bundle header) |
| Fetched | 2026-12-23 |

This is a static snapshot: refresh it on a regular cadence (and immediately on
a CA compromise / Mozilla root change), record the new sizes/sha256/cert count
and source date here, rebuild `dist/cacert.bin`, and re-run
`node tests/tls-verify.mjs` and `node tests/tls/tls-versions.mjs`.

Refresh command (PowerShell, from `Croak/`):

```powershell
Invoke-WebRequest -Uri 'https://curl.se/ca/cacert.pem' -OutFile 'dist/cacert.pem'
node -e "const fs=require('fs'),c=require('crypto');const b=fs.readFileSync('dist/cacert.pem');console.log(b.length,c.createHash('sha256').update(b).digest('hex'),(b.toString().match(/-----BEGIN CERTIFICATE-----/g)||[]).length)"
node tools/build/build-ca-bundle.mjs
node tests/tls-verify.mjs
node tests/tls/tls-versions.mjs
```

## 3. Verification harness

`node tests/tls-verify.mjs` loads `dist/croak-full.wasm` (or `dist/croak.wasm`),
verifies the WASM import allowlist, checks `dist/cacert.pem` (189,475 B, 113
certs) integrity and `dist/cacert.bin` DER bundle loading, generates an
**ephemeral local test CA** plus 6 leaf certificates in a temp directory with
OpenSSL, and drives the BoringSSL WASM connection ABI against a loopback
`node:tls` server (raw ciphertext pumped through `node:net`, mirroring a Wisp
byte tunnel). The local test CA is injected via `croak_tls_ctx_set_ca` only
inside this offline harness; production uses `dist/cacert.bin`.

Assertions (7/7 passed on 2026-12-24 with `dist/croak-full.wasm`, 670,588 B,
35 exported functions + `memory`; DER CA bundle load 4.65 ms in this harness,
1.52 ms in the final optimization benchmark):

1. `webpkibundle-load`, `dist/cacert.pem` loads into the WASM `X509_STORE`.
2. `valid-chain-hostmatch`, valid chain + matching SAN passes, HTTP plaintext roundtrip succeeds.
3. `self-signed`, rejected (`CERTIFICATE_VERIFY_FAILED`).
4. `wrong-hostname`, rejected (`CERTIFICATE_VERIFY_FAILED`).
5. `expired`, rejected (`CERTIFICATE_VERIFY_FAILED`).
6. `tampered-signature`, rejected (`BAD_SIGNATURE`).
7. `spki-pin`, `croak_tls_conn_peer_spki` matches the leaf DER SPKI; a modified pin fails.

If the 13 `croak_tls_ctx_*` / `croak_tls_conn_*` exports are missing from the
binary, the script prints explicit `SKIP TLS-CONTRACT` markers and executes **zero**
contract assertions (never a fake pass), plus the exact commands:

```powershell
node tools/build-wasm-full.mjs
node tests/tls-verify.mjs
node tests/tls/tls-versions.mjs
```

Scope note: this harness covers certificate/hostname/pin verification
(`E2E_TLS_CONTRACT.md` section 4 bullet 2) plus TLS 1.2/1.3 version checks via
`tests/tls/tls-versions.mjs`. Wisp ciphertext-only proof (bullet 1) and live
Scramjet host acceptance (bullet 3) are covered by the acceptance/CDP suites
(final gates: `acceptance/check.mjs` 11/11, `acceptance/v050.mjs` 88/88,
`tools/verify-all.mjs` 44/44, conformance 578/578 vectors / 9,316 checks /
1 documented gap, 100,000 fuzz / 0 crashes).

## 4. Remaining audit items and honest status

The internal audit (`security-audit/REPORT.md`) is **not** an independent
third-party sign-off. Open items relevant to this pivot:

- **H-01, Unrestricted SSRF / DNS-rebinding TOCTOU (High):** still required at
  the Wisp server TCP connect boundary even with browser-terminated TLS
  (section 1.1).
- **H-04, Unbounded client-controlled streams, chunks and credit overflow (High):**
  credit accounting, saturating credit arithmetic, and stream/connection caps are
  required before exposing a Wisp server to untrusted guests.
- **H-02 (authenticated DoH bootstrap), H-03 (Winsock `FD_SET` overflow),
  H-06 (WebTransport local CA/key lifecycle), M-01..M-10:** these apply to the
  native C++ engine under `server/`, `modules/` and `src/`, verified
  independently. See `security-audit/REPORT.md` section 2 for full evidence.
- **C-01 (CRLF injection / smuggling)** is fixed (62/62), **H-05 (`Math.random`
  entropy downgrade)** is remediated fail-closed in `browser/croak/full-wasm.ts`
  (8/8), and **L-05 (WS frame masking)** is fixed (11/11); see
  [PLAN.md](../PLAN.md) and [REPORT.md](../../security-audit/REPORT.md).
  Validate with `node security-audit/checks.mjs` (12/12) and regression suites.
- **External third-party audit pending:** required before describing Croak as
  "independently audited" ([SECURITY.md](../SECURITY.md) section 7). Passing
  static gates (12/12), this 7/7 WASM verification harness, TLS 1.2/1.3 checks,
  acceptance gates (11/11, 88/88, 44/44), conformance (578/578 vectors /
  9,316 checks / 1 documented gap), and 100,000 fuzz iterations / 0 crashes are
  engineering checks, not adversarial security assurance.
