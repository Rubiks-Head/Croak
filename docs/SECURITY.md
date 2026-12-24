# Croak, Security Policy

**Applies to:** Croak v0.50.0-alpha and subsequent lines
**Policy date:** 2026-12-24
**See also:** [LTS.md](./LTS.md) for supported lines and backport windows,
[RELEASES.md](./RELEASES.md) for known limitations,
[E2E_TLS_CONTRACT.md](./e2e/E2E_TLS_CONTRACT.md) for the wire contract, and
[E2E_TLS_SECURITY.md](./e2e/E2E_TLS_SECURITY.md) for the E2E TLS trust boundary.

## 1. Supported versions

| Version | Supported | Notes |
| --- | --- | --- |
| `0.50.x` (alpha) | Active development / current line | Security fixes on the current line only; pre-1.0, no LTS guarantee |
| `< 0.50` | No | Superseded development lines |
| `1.0.x` (planned) | Not yet released | Intended LTS line: 12 months from GA or 6 months after successor GA, whichever is longer |

Only the current active line receives security fixes during the pre-1.0 phase.
Once 1.0.0 ships, Critical/High fixes are backported across supported lines
with a 90-day overlap after a successor GA (see `LTS.md` section 3 - 4).

## 2. Responsible disclosure process

1. **Report privately.** Open a **private GitHub Security Advisory** on the
   repository hosting Croak, or contact the Scramjet/Cloud maintainers through
   the project's private maintainer channel. **Do not** file a public issue,
   pull request, or discussion containing vulnerability details, exploit code,
   or proof-of-concept payloads.
2. **Acknowledge.** Maintainers confirm receipt and assign a tracking ID within
   the acknowledgement SLA (section 5).
3. **Triage.** Reproduce, assign severity and CWE/CVSS, identify affected
   commits and dependency pins, and determine whether the issue is in Croak
   code or in an upstream pinned dependency.
4. **Fix & verify.** Develop a minimal fix (or a pinned upstream dependency
   update), run the full acceptance gate from `LTS.md` section 8, and prepare a
   patched release and advisory.
5. **Coordinate disclosure.** Agree a publication date with the reporter
   (target 90 days from acknowledgement, earlier when a fix is ready or an
   exploit is public). Publish the advisory, CVE attribution (section 6), and
   `RELEASES.md` `Security` entry together.
6. **Postmortem.** Add a regression test to the relevant suite and, where
   applicable, to `fuzz/` or `conformance/`.

**What to include in a report:**

- Affected version / commit and `boringssl.json` + `vendor.json` pins
- Component (core TLS/QUIC/H3/H2/HTTP1, WASM core/full, relay, WebTransport, CGT/1, codecs)
- Build platform and toolchain versions
- Step-by-step reproduction, minimal input/payload, and observed vs. expected behavior
- Assessment of impact (confidentiality, integrity, availability) and any suggested mitigation
- Whether you want public credit in the advisory

Please give maintainers a reasonable window to fix the issue before any public
disclosure. Reports that are duplicate, theoretical without a concrete impact,
or concern documented non-goals (section 3) may be closed without a CVE.

## 3. Scope

**In scope:**

- Memory safety and parsing of HTTP/1.1, HTTP/2 + HPACK, HTTP/3 + QPACK,
  RFC 7541 Huffman, RFC 9000/9001/9002 QUIC packets/frames, RFC 6455
  WebSocket, and CGT/1 framing in native C++ and WASM builds
- Browser-terminated E2E TLS in `croak-full.wasm`: TLS 1.2/1.3 handshake
  behavior, `dist/cacert.bin` WebPKI DER anchor loading, certificate/hostname
  validation (`SSL_VERIFY_PEER` + `SSL_set1_host`), SPKI pinning, TLS session
  cache, WebCrypto `random_get` CSPRNG, and ALPN / WebTransport SETTINGS
- Wisp v2 raw-TCP tunnel isolation, Wisp server egress policy
  (SSRF/rebinding), byte-credit flow control, and cookie/redirect/auth handling
- Dependency pin integrity (SHA-256 verification, absence of forks/patches)
- WASM ABI boundary, allocator behavior, and export surface in
  `croak.wasm` / `croak-full.wasm` (35 exported functions, 20 MiB heap)

### 3.1 E2E TLS boundary and ciphertext-only Wisp guarantee

TLS terminates inside the browser in upstream BoringSSL compiled to
`dist/croak-full.wasm`, not at the Wisp server. `dist/croak.wasm.js` inlines
the WASM and 113 WebPKI DER roots, pins their sha256, verifies peer chain and
hostname by default (`SSL_VERIFY_PEER` + `SSL_set1_host`, opt-in disable only),
and exposes peer DER SPKI for optional pinning. WASI `random_get` uses WebCrypto
CSPRNG with no `Math.random` fallback (H-05 remediated).

Croak speaks Wisp v2 over WebSocket to any standard Wisp server. The Wisp
server opens plain TCP to the target `host:port` and forwards DATA packets
verbatim. **The Wisp server never calls `SSL_*`, never parses HTTP, and never
sees plaintext, headers, cookies, URLs, or response bodies**, only TLS record
bytes (`0x16` handshake prefix, then encrypted application data) plus the TCP
`host:port` from CONNECT. Tampering with ciphertext breaks BoringSSL record
integrity; the Wisp WebSocket must therefore be WSS/TLS or trusted loopback.

Browser-side certificate verification does **not** prevent SSRF: the Wisp
server opens TCP before any TLS handshake, so Wisp-side IP/port allowlisting
and DNS-rebinding TOCTOU pinning remain mandatory for untrusted guests. Full
threat model and trust-asset table:
[E2E_TLS_SECURITY.md](./e2e/E2E_TLS_SECURITY.md).

**Out of scope:**

- TLS fingerprint forgery, bot-challenge or origin-attestation solving, and
  anti-automation evasion (explicit non-goals; see `RELEASES.md`)
- Deployment prerequisites outside Croak's control, including Chrome Root
  Store CA trust for live Chrome WebTransport (`QUIC_TLS_CERTIFICATE_UNKNOWN`
  with untrusted/self-signed CAs)
- Non-HTTP curl schemes (`ftp://`, `file://`, `scp://`, etc.) that Croak does
  not implement
- Unpatched vulnerabilities in upstream BoringSSL/Brotli/Zstd until a pin
  update is published; report upstream bugs to the respective project as well
  so Croak can update its pin
- Default resource limits of a proxy (bandwidth/concurrency exhaustion by an
  authorized operator's own traffic), unless a specific memory-safety or
  cross-session isolation failure is demonstrated

## 4. Severity classification

Severity is assigned using impact and exploitability, with CVSS 3.1/4.0 as a
supporting metric. Pre-1.0 status does not downgrade a security impact.

| Severity | Criteria | Examples |
| --- | --- | --- |
| **Critical** | Remote code execution, memory corruption with controlled impact, authentication/TLS certificate-validation bypass, or large-scale credential/plaintext exposure without user interaction | Heap overflow in QUIC/H3/QPACK frame parsing; certificate verification bypass enabling MITM; WASM linear-memory escape |
| **High** | Significant confidentiality/integrity loss, or reliable remote denial of service affecting many connections | Request smuggling across relay sessions, SPKI pin bypass, cookie leakage across origins, crash-loop on a single unauthenticated packet |
| **Medium** | Limited information disclosure or per-connection/per-session DoS under constrained conditions | Header/HPACK/QPACK table corruption affecting one stream, bounded decompression amplification, incorrect redirect credential scoping |
| **Low** | Minor crash on local/crafted input, non-sensitive metadata leak, or security hygiene defect | Debug leak of internal buffer sizes, assertion failure in non-networked test path, weak default timeout |

Severity may be raised if a chain of lower-severity issues yields a higher
impact, or lowered when deployment preconditions make exploitation impractical.
Each advisory records CWE, CVSS vector/score, affected commit/pin range, and
the fixed release.

## 5. Response SLA targets

These are **targets**, not contractual guarantees, during the pre-1.0 phase:

| Severity | Acknowledge | Triage & severity | Mitigation / advisory | Fixed release target |
| --- | --- | --- | --- | --- |
| Critical | 24 hours | 48 hours | 48 hours (workaround or emergency advisory) | 7 days |
| High | 48 hours | 72 hours | 7 days | 14 days |
| Medium | 48 hours | 5 business days | 14 days | 30 days |
| Low | 5 business days | 10 business days | 30 days | 60 days (or next scheduled release) |

If a fix within the target is not feasible, maintainers will publish an
interim status update with the reason and a revised date. Upstream dependency
CVEs follow the BoringSSL update SLA in `LTS.md` section 5.1 (7 days for High/Critical
advisories once an upstream fix exists). Security releases bypass normal
cadence and do not wait for unrelated features.

## 6. CVE attribution and advisories

- Croak vulnerabilities are published via GitHub Security Advisories with a
  CVE request where the issue meets the CVE Program's eligibility criteria;
  the advisory includes CWE, CVSS, affected/fixed versions, pins, and
  reporter credit (opt-in).
- Multiple reports with the same root cause may be grouped under one CVE;
  independent root causes receive separate CVEs.
- Vulnerabilities in **upstream pinned dependencies** retain their upstream
  CVE identifiers and attribution (e.g. a BoringSSL or Brotli CVE). Croak
  publishes a corresponding advisory stating the affected `boringssl.json` /
  `vendor.json` ref and the updated pin, rather than claiming the upstream CVE
  as a Croak-authored vulnerability.
- `RELEASES.md` links each advisory under the `Security` section of the
  release notes.

## 7. Independent security audit status (honest disclosure)

**An independent third-party security audit is planned, not completed.**
No external audit sign-off exists for v0.50.0-alpha, and Croak must not be
described as "independently audited" or "audit-certified". The internal audit
artifact ([security-audit/REPORT.md](../security-audit/REPORT.md)) is complete:
**25 findings** (1 Critical, 6 High, 10 Medium, 5 Low, 3 Info), with
**C-01 (CRLF injection / request smuggling)** and **H-05 (`Math.random` CSPRNG
downgrade)** remediated and verified (62/62 and 8/8), and 12/12 static
invariant checks green. Remaining open items include H-01 (relay SSRF /
DNS-rebinding at `RawOpen` TCP connect), H-02 (authenticated DoH bootstrap),
H-03 (Winsock `FD_SET` guard), H-04 (raw-tunnel credit/body caps), H-06
(WebTransport local CA/key lifecycle), M-01..M-10, and L-01..L-05; see
[REPORT.md](../security-audit/REPORT.md) section 2 and
[E2E_TLS_SECURITY.md](./e2e/E2E_TLS_SECURITY.md) section 4. External third-party
sign-off remains a process milestone targeted before the `1.0.0` stable/LTS
release (tracked in [PLAN.md](./PLAN.md)).

Accordingly: v0.50.0-alpha is a pre-1.0 development release. Automated test
suites are green as of 2026-12-24, `acceptance/check.mjs` **11/11**,
`acceptance/v050.mjs` **88/88**, `tools/verify-all.mjs` **44/44**, conformance
**578/578 RFC wire vectors / 9,316 checks / 1 documented gap**
([PROTOCOL_GAPS.md](./gaps/PROTOCOL_GAPS.md)), **100,000 fuzz iterations / 0
crashes**, and the 7/7 E2E TLS certificate/SPKI verification harness
(`tests/tls-verify.mjs`), but they are not a substitute for adversarial review
or third-party audit. High-assurance production deployments should wait for the
completed external audit and stable line, or apply independent review of their
own.
