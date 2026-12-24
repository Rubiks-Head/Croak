# Croak, Long-Term Support & Release Policy

**Applies to:** Croak v0.50.0-alpha (pre-1.0 development line)
**Policy date:** 2026-12-23
**Status:** Draft policy for the 0.50.0-alpha line; no LTS release line exists yet.

Croak is a from-scratch C++17 TLS/QUIC/HTTP engine for Scramjet. It is not a
libcurl fork: no curl/MbedTLS source, no Bare protocol dependency, and upstream
BoringSSL pinned by immutable commit SHA plus tarball SHA-256 without a vendored
fork or local patches. TLS terminates in the browser inside
`dist/croak-full.wasm` (670,588 B, 35 exported functions, 20 MiB heap) using
`dist/cacert.bin` (120,438 B DER, 113 WebPKI roots). Wisp v2 is the only browser
server path, and needs no custom Croak server. The `server/`, `modules/` and
`src/` trees hold the native C++ engine and its independent tests. This policy
defines versioning, cadence, supported lines, backports, dependency pins,
toolchains, deprecation, and the mandatory release gate.

## 1. Versioning

Croak follows [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html)
with the standard **pre-1.0 rules**:

- Format `MAJOR.MINOR.PATCH[-prerelease][+build]`; current version is
  `0.50.0-alpha` (`MAJOR = 0`, so the API is explicitly unstable).
- While `MAJOR = 0`, a **MINOR** bump may introduce breaking changes to the C++
  ABI, WASM export ABI, Wisp v2 client contract, or TypeScript transport classes.
  Breaking changes must still be called out in `RELEASES.md` under `Changed` /
  `Removed` with migration notes.
- **PATCH** bumps within a `0.y.z` line are reserved for backwards-compatible
  fixes and security backports; no wire or ABI breakage.
- Prerelease identifiers follow increasing precedence: `alpha.N < beta.N <
  rc.N < final`. An `alpha` tag may skip to `beta` without a final `0.50.0`
  release if the acceptance gate or planned production-readiness work is
  incomplete.
- After `1.0.0`, normal SemVer applies: MAJOR = incompatible change, MINOR =
  backwards-compatible feature, PATCH = backwards-compatible fix.
- The Wisp v2 client contract and the WASM export surface are versioned alongside
  the Croak release; a change to either requires a MINOR (pre-1.0) or MAJOR
  (post-1.0) bump.
- Every release records its exact `boringssl.json` commit/ref and SHA-256, and
  its `modules/client/extra/vendor.json` codec pins, in the release notes.
  Dependency pin changes alone are not a public API version bump, but they do
  require a new release artifact with a fresh checksum.

## 2. Release cadence

- **Alpha / beta milestones (current phase, `0.50.x`):** tag on demand, only
  when the full acceptance gate in section 8 is green. No time-based release is made
  to hit a date; a failed gate blocks the tag.
- **Release candidates:** feature freeze; only fixes, pin updates, and
  documentation changes are allowed. At least one full clean-build verification
  pass is required before `rc.1`.
- **Post-1.0 cadence:** minor feature release approximately quarterly; patch
  and security releases issued as needed with no fixed waiting period.
- **Security releases** are out-of-band and take precedence over scheduled
  work (see section 4 and `SECURITY.md`).
- Each release is cut from a clean checkout: rebuild BoringSSL and codecs from
  pinned tarballs, run `tools/build.mjs`, `tools/verify-all.mjs`, and
  `acceptance/check.mjs`, then publish artifacts with SHA-256 checksums and
  the release notes from `RELEASES.md`.

## 3. Supported release lines

| Line | Phase | Status | Security support |
| --- | --- | --- | --- |
| `0.50.x` | Alpha / active development | Current (v0.50.0-alpha) | Fixes on the current active line; no backports to superseded alpha builds |
| `0.49.x` and earlier pre-1.0 lines | Superseded | Unsupported | None |
| `1.0.x` | Planned first stable / LTS line | Not yet released | 12 months from GA, or 6 months after a successor GA, whichever is longer (6 months active maintenance, remainder security-only) |
| `1.y.x` (y > 0) | Planned | Not yet released | Same rolling window as `1.0.x` |

Notes:

- **Pre-1.0 lines are development lines, not LTS lines.** There is no
  long-term-support guarantee for `0.50.0-alpha`; consumers should expect
  breaking changes between minor versions and upgrade to the newest line.
- Supported lines are always the active development line plus, once 1.0.0
  ships, the immediately preceding stable line during the overlap window.
- Support for a line ends when its security window expires or when a critical
  upstream dependency can no longer be pinned safely; EOL is announced in
  `RELEASES.md` at least 30 days in advance where practical.

## 4. Security-fix backport window

- **Critical / High:** backported to every supported stable line (and the
  current active development line). Security fixes are released out-of-band,
  targeting the SLA in `SECURITY.md`.
- **Medium:** backported to the current line and the immediately preceding
  supported line.
- **Low:** fixed on the current line only unless a maintainer explicitly
  schedules a backport.
- **Overlap:** a successor line's GA starts a 90-day backport overlap for
  Critical/High fixes on the prior supported line.
- A backport is only accepted if it passes the section 8 gate on that line. If an
  upstream dependency fix (e.g. a BoringSSL CVE) cannot be cleanly backported
  without forking the dependency, the line is moved to EOL rather than patched
  locally, Croak does not carry out-of-tree BoringSSL patches.
- Fixes for vulnerabilities that depend on an explicitly documented
  non-goal (see `RELEASES.md` known limitations) are handled as feature work,
  not security backports.

## 5. Dependency support policy

### 5.1 BoringSSL

- Pinned in `boringssl.json` by immutable upstream commit `ref` and tarball
  `sha256` (no fork, no patches, no vendored source tree). As of v0.50.0-alpha:
  `887a56d68bdec6e6b5c7e50d8039aa0a6b958a68` /
  `f5954559b3af33f9e570d747b2403de1e76e5c3016723ab71db923c6786cf810`.
- **Check cadence:** run `node tools/update-boringssl.mjs --check` at least
  weekly, and on every security advisory affecting TLS, QUIC, or crypto.
- **Update cadence:** refresh the pin at least monthly during active
  development; for a High/Critical upstream BoringSSL advisory, prepare and
  verify a pin update within **7 days** of an upstream fix.
- **Update procedure:** set `ref` to the new upstream commit and `sha256` to
  its tarball digest in `boringssl.json`, then run `tools/build.mjs` and
  `tools/build-wasm-full.mjs`. The build scripts verify SHA-256, detect the
  changed pin, clear stale CMake caches, and rebuild native + WASM libraries.
  Ship only after the full section 8 gate passes; record both old and new refs in the
  release notes.

### 5.2 Codecs and other third-party dependencies

- Brotli `v1.1.0` and Zstd `v1.5.7` are pinned by upstream tarball SHA-256 in
  `modules/client/extra/vendor.json`, with no vendored fork or patches.
- **Check cadence:** review upstream releases and advisories monthly.
- **Update cadence:** apply security updates within **14 days**; feature or
  maintenance pin updates are batched with the next minor release.
- Every dependency update must pass the section 8 gate, including the WASM size bound
  and the `client_parity_test` / `curl_ext_test` codec suites.
- Toolchain upgrades (Zig, CMake, Ninja, `wasm-opt`) follow the same rule:
  upgrade only with a full clean rebuild and green gate.

## 6. Minimum toolchains

| Component | Minimum / baseline | Notes |
| --- | --- | --- |
| C++ standard | **C++17** (`CMAKE_CXX_STANDARD 17`, required, extensions off) | Set in `CMakeLists.txt`; CMake >= 3.20 |
| Compiler | GCC 13.2 (or equivalent clang/Zig clang 22) | Verified on Windows with GCC 13.2 / Zig clang 22, 2026-12-23 |
| Node.js | **>= 22** | Required for ESM tooling and `node --experimental-strip-types --test` TypeScript suites |
| Zig | **0.17** | Required for core and freestanding BoringSSL-in-WASM builds (`zig env`, `wasm-full/zig-wasi.cmake`) |
| Build tools | **CMake >= 3.20 + Ninja** | Native core, modules, BoringSSL, and codec builds use `-G Ninja` |
| WASM optimizer | `wasm-opt` (version 112 verified) | Used with `-Oz`; required to reproduce release WASM sizes; build degrades gracefully if absent, but release tags require it |
| Platform libs | `pthread`; `ws2_32`, `crypt32` on Windows | Linked by `croak_core` on WIN32 |

Minimum versions may be raised in a MINOR (pre-1.0) or MAJOR (post-1.0)
release with a migration note. Unsupported toolchains are not tested and are
not eligible for security backports.

## 7. Deprecation process

Deprecation applies to public C++ headers, WASM exports, TypeScript transport
classes, Wisp v2 client options, and configuration flags.

1. **Announce:** document the deprecated item, replacement, reason, and
   removal target in `RELEASES.md` (`Deprecated`) and in an inline
   deprecation comment where practical.
2. **Warning period:** keep the item functional and emitting a warning for at
   least **one MINOR release or 90 days** before removal in pre-1.0; after
   1.0.0, at least **6 months / one stable release cycle**.
3. **Remove:** only in a breaking release (0.x MINOR or post-1.0 MAJOR), with
   a `Removed` entry and migration instructions.
4. **Exceptions:** insecure defaults, unsafe APIs, or a deprecated dependency
   with an unpatched Critical CVE may be removed immediately, accompanied by a
   security advisory rather than the standard warning period.
5. **Criteria:** superseded by a safer/generic mechanism, carries unfixable
   security risk, unmaintained upstream dependency, or dead code with no
   callers.

## 8. Acceptance gate (mandatory before any release)

A release tag is permitted **only** when every item below passes on a clean
build from pinned sources. Evidence is captured in `acceptance/verdict.json`,
`../evidence/`, and the release notes.

1. **Dependency integrity:** `boringssl.json` and
   `modules/client/extra/vendor.json` pins verified by SHA-256; no fork or
   local patches; `node tools/update-boringssl.mjs --check` run and recorded.
2. **Clean build:** `node tools/build.mjs` (BoringSSL pin + core + WASM) and
   `node tools/build-wasm-full.mjs` succeed from scratch.
3. **Full verification gate:** `node tools/verify-all.mjs` green (44/44 suites
   at v0.50.0-alpha, including all module tests, WASM smoke + extended ABI /
   allocator stress, E2E TLS verification, and Wisp v2 TypeScript suites).
4. **Machine-readable acceptance gate:** `node acceptance/check.mjs` reports
   **11/11** (`claimable: true`), covering C++17/no curl code/pin integrity
   (C1), full verify gate (C2), QUIC v1 + TLS 1.3 + H3 over UDP (C3), RFC
   9001/9002 packet protection and recovery (C4), H2+HPACK and H3+QPACK (C5),
   curl-grade features (C6), native C++ relay self-test (C7), WASM lightness with
   real BoringSSL (C8), Scramjet ProxyTransport tests + live browser evidence
   (C9), repo standards `<500` lines/file and `≤5` files/folder (C10), and Wisp
   v2 E2E tunnel plus separate TLS 1.2/1.3 verification (C11).
5. **Protocol conformance:** `conformance/` suite green for the protocols
   claimed in the release notes (RFC 9000/9001/9002, 9114, 9204, 7540/7541,
   6455, HTTP/1.1, RFC 6265). *Status for v0.50.0-alpha: **578/578 RFC wire
   vectors, 9,316 checks, 1 documented external-interop gap** (`GAP-EXTERNAL-INTEROP`);
   4 code fixes plus QUIC Initial PTO reclassified as NOT A GAP at 999000 us per
   RFC 9002 section 6.2.1. See [PROTOCOL_GAPS.md](./gaps/PROTOCOL_GAPS.md) and
   [PLAN.md](./PLAN.md).*
6. **Fuzz testing:** `fuzz/` corpus/campaign clean for parsers
   (QPACK/HPACK/H3/H2/HTTP1/CGT/1 native frames) with no crashes, sanitizer findings,
   or memory leaks. *Status for v0.50.0-alpha: **100,000 iterations / 8 targets,
   0 crashes** (`fuzz/report.json`); ASan/UBSan campaign remains recommended
   before `1.0.0`.*
7. **Benchmarks:** `bench/` comparative against libcurl.js recorded; release
   WASM artifacts must stay below the libcurl.js reference size of
   `2,065,318` bytes (v0.50.0-alpha: `croak.wasm` 383,615 B,
   `croak-full.wasm` 670,448 B with 35 exported functions, plus `dist/cacert.bin`
   120,438 B). Final E2E results in [FINAL_OPTIMIZATION.md](../bench/FINAL_OPTIMIZATION.md):
   CA load 1.52 ms, cold init 3.51 ms, warm 0.55 ms, browser E2E A/B
   95.17 ms / 173 p95 vs libcurl.js 128.55 / 296, total dist 1,040,880 B vs
   5,777,083 B; TLS 1.2 and 1.3 verified separately.
8. **Live browser evidence:** saved `../evidence/croak-accept-*.json` from
   headless Chrome against Scramjet with zero legacy assets; browser-terminated
   E2E TLS and ciphertext-only Wisp v2 tunnel verified, including the Croak
   ProxyTransport host Google sign-in identifier stage. Separate TLS 1.2/1.3
   verification is recorded in `../evidence/croak-tls-versions*.json`.
9. **Documentation and standards:** `README.md`, `SECURITY.md`, `RELEASES.md`,
   and this file updated; all source files `<500` lines and `≤5` files per
   folder; no commits containing build artifacts (gitignored `build/`).

For `0.50.x` alpha tags, items 5 - 7 are tracked as release-blocking for `1.0.0`
and their current status must be stated explicitly in the release notes; items
1 - 4, 8, and 9 are blocking for **every** release including alphas.

## 9. Policy changes

Changes to this policy are made in the same release as the version or line they
govern and recorded in `RELEASES.md`. Security SLA and supported-line changes
are never applied retroactively to reduce commitments already made for a
supported line without a 30-day EOL notice.
