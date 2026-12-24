# Croak documentation index

Start with the root [`README.md`](../README.md) for current architecture,
build/verify commands, measured results, and honest limitations; use
[`STRUCTURE.md`](../STRUCTURE.md) for the exclusive file-responsibility index
and [`CONTRIBUTING.md`](../CONTRIBUTING.md) for standards and test hygiene.

| Document | What it answers |
| --- | --- |
| [`e2e/E2E_TLS_CONTRACT.md`](./e2e/E2E_TLS_CONTRACT.md) | Wisp v2 wire contract, WASM BoringSSL TLS ABI, `Croak` behavior, verification criteria |
| [`e2e/E2E_TLS_SECURITY.md`](./e2e/E2E_TLS_SECURITY.md) | Browser/Wisp trust boundary, E2E TLS + ciphertext-only Wisp guarantee, SSRF controls, SPKI pinning, WebPKI `cacert.bin`/`cacert.pem` pin/refresh, 7/7 TLS check harness, remaining audit items |
| [`gaps/PROTOCOL_GAPS.md`](./gaps/PROTOCOL_GAPS.md) | Disposition of all 6 original protocol gaps: 5 resolved (4 code fixes + QUIC Initial PTO reclassified NOT A GAP at 999000 us per RFC 9002), 1 documented external-interop limit (`GAP-EXTERNAL-INTEROP`) |
| [`protocol.md`](./protocol.md) | Wisp v2 browser transport notes and native C++ engine protocol reference |
| [`SECURITY.md`](./SECURITY.md) | Supported versions, responsible disclosure, severity/SLA, section 3.1 E2E TLS boundary, section 7 internal audit status (25 findings, C-01/H-05 fixed) and pending third-party audit |
| [`RELEASES.md`](./RELEASES.md) | Changelog, current v0.50.0-alpha known limitations (browser-terminated E2E TLS), verification gates, and "Final optimization results" |
| [`PLAN.md`](./PLAN.md) | Current work plan |
| [`LTS.md`](./LTS.md) | Pre-1.0 versioning and long-term support rules |

## Related evidence

- [`../bench/FINAL_OPTIMIZATION.md`](../bench/FINAL_OPTIMIZATION.md), measured size, latency, throughput, stability and conformance results (`bench/final-optimization.json` machine-readable).
- [`../security-audit/REPORT.md`](../security-audit/REPORT.md), internal audit findings and remediation status (not a third-party sign-off).
- [`../evidence/`](../evidence/), saved live Chrome CDP acceptance evidence.
- [`../acceptance/check.mjs`](../acceptance/check.mjs), [`../conformance/run.mjs`](../conformance/run.mjs), [`../tests/tls/tls-versions.mjs`](../tests/tls/tls-versions.mjs), executable gates cited by the docs.
