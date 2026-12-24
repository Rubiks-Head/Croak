# Croak v0.50.0-alpha vs libcurl.js 0.7.5, comparative benchmarks

> **Current final results (2026-12-24, browser-terminated E2E TLS):** see
> [FINAL_OPTIMIZATION.md](./FINAL_OPTIMIZATION.md) and `bench/final-optimization.json`.
> `dist/croak-full.wasm` is now **670,448 B / 35 exported functions / 20 MiB
> heap** with `dist/cacert.bin` (**120,438 B**, 113 DER roots, CA load 1.52 ms vs
> 412 ms PEM); `dist/croak.wasm` is **383,615 B**. Cold init 3.51 ms, warm
> 0.55 ms; browser E2E A/B Croak **95.17 ms mean / 173 ms p95** vs libcurl.js
> 128.55 / 296; total dist **1,040,880 B** raw vs libcurl.js 5,777,083 B;
> TLS 1.2 and 1.3 verified separately (`tests/tls/tls-versions.mjs`).
> The historical measurements below are from the pre-E2E build (2026-12-23)
> and are retained for provenance only; the 648,714 B / 22-export /
> 4 MiB-heap figures do **not** describe the final binary.

Run `node Croak/bench/bench.mjs` (from the `croak/` directory: `node bench/bench.mjs`). Raw per-iteration data and exact machine-readable results are in `bench/report.json`. `bench/vendor/` holds the fetched npm tarball and extracted `libcurl.js` 0.7.5 files; it is gitignored by `Archive/.gitignore` (`vendor/`). No libcurl code is linked into Croak sources, this is an external size/latency comparison only.

## Reliability-hardened commands (run from `Croak`)

```powershell
node bench/lib/ab-final.mjs --rounds=40 --warmup=3
node bench/lib/ab-final.mjs --rounds=10 --warmup=2 --require-quiet
node bench/lib/final-optimization.mjs
node bench/bench.mjs
node stability/soak.mjs --profile short
```

`ab-final.mjs` writes `%TEMP%\opencode\bench-study\ab-final.json`; `final-optimization.mjs` writes `bench/final-optimization.json` (never edits `FINAL_OPTIMIZATION.md`); `bench.mjs` writes `bench/report.json`; `soak.mjs` writes `stability/report.json`.

### Preflight and warmup / round policy

Shared hygiene lives in `bench/lib/hygiene.mjs`: preflight asset checks, CPU-quiet check, warmup exclusion, `stats()` (mean/p50/p90/p95/p99/min/max/stddev/`ci95`), and explicit run metadata (`at`, `rounds`, `warmup`, `excludedWarmup`, `failures`, `excludedCaptcha`, `cpuQuiet`, `flags`).

- Before launching Chrome, `ab-final.mjs` checks that the Croak arm (`http://127.0.0.1:8095/`) serves `/scramjet`, `/controller`, `/global`, `/dist` (plus `/app.js`, `/sw.js`) and the libcurl arm (`http://127.0.0.1:8090/`) serves `/global`, `/scram`, `/baremux`, `/libcurl` (plus `/index.js`, `/sw.js`). Every asset must return HTTP 200 with a non-empty body and no `/sorry/index` CAPTCHA page. Missing assets abort immediately with the exact arm, path, and status, no measurements are taken. Preflight repeats every 10 rounds and at the end so a mid-run purge aborts instead of producing a bogus 100%-failure result.
- `checkCpuQuiet()` samples aggregate CPU utilization of all cores and event-loop lag (~450 ms). Add `--require-quiet` to abort when CPU > 40% (`--quiet-cpu-max`) or lag > 30 ms (`--quiet-lag-max`); without the flag, the sample is still recorded in `cpuQuiet` and `runHealth`.
- `--rounds=N` (default 40) measured rounds per target per arm; `--warmup=N` (default 3) warmup rounds per target, excluded from stats and preserved in `warmupSamples`. Arm order alternates each round to spread drift. Every round is recorded in `samples`.
- `final-optimization.mjs` is event-driven (no interval polling) and warms up 3 handshakes + 1 stream by default (`--warmup=N`, `--handshake-warmup=N`, `--stream-warmup=N`), excluded from stats and reported as `metadata.excludedWarmup`. All sockets, WASM connections, timers, and the TLS server are closed so the process exits cleanly.

### Known variance sources

- **Competing CPU work**: background builds, browser runs, or other harnesses during measurement. In this workspace a verification run saw CPU 100% and high wall CV (0.80 - 1.66) on both arms; quiet runs are required for any performance claim.
- **External temp cleaner purging `sj-demo/public`**: `/scramjet` and `/controller` (and potentially `/global`, `/dist`) can disappear mid-run, causing Croak-only 100% navigation failure while libcurl continues. Preflight aborts on this; restore the demo assets before rerunning.
- **Google shared egress CAPTCHA (`172.8.92.61`)**: intermittent `/sorry/index` pages distort per-round latency. Detected via `looksLikeCaptcha()` and excluded as `excludedCaptcha`, flagged in `runHealth`; repeated CAPTCHAs mean the run is not comparable.
- **Polling overhead**: the old 5 ms `setInterval` stream completion check inflated 2 MiB stream numbers; event-driven `data`/`close` completion is now used.
- **Single-run point estimates**: no warmup, no variance, no confidence interval; GC/scheduler spikes and upstream network jitter make one run unreliable.

### Interpreting results honestly

1. Check `runHealth.status` first: `ok`, `warn` (failures, CAPTCHA, high wall CV > 0.35, or non-quiet CPU), `bad` (an arm has `zeroStats: true`), or `aborted` (preflight failed). A `warn`/`bad`/`aborted` run is not evidence for a transport speed claim.
2. Check `metadata.failures`, `metadata.excludedCaptcha`, and `cpuQuiet.ok`. Never treat `wall: null` or `zeroStats: true` as a zero latency or extrapolate from it.
3. Use `stats` (`mean`, `p50`, `p95`, `p99`, `stddev`, `ci95`) and `wallCv`, not a single mean. Overlapping 95% CIs, or `highVariance: true`, mean the difference is not resolved, rerun under `--require-quiet`.
4. Treat historical tables below as prior point estimates from single runs without confidence bounds, not as controlled comparisons. Report at least 3 quiet runs with median and spread before claiming a regression or improvement.

## Environment (run at 2026-12-23T18:57:07.418Z)

| Field | Value |
| --- | --- |
| Node | v26.7.0 (`performance.now()` monotonic clock) |
| OS / arch | win32 x64, Windows release `10.0.26300` |
| CPU / cores | Intel(R) Core(TM) 7 350, 6 logical cores |
| RAM | 15.64 GiB |
| Croak root | `Croak` |
| Vendor tarball | `libcurl.js-0.7.5.tgz`, SHA-256 `6c3b43241ef36571cee908d31992d5eca4e44663628d4e8437680725399e23bc` |
| Total harness time | 81,370 ms |

## Methodology

1. **Artifact sizes**: exact file bytes from `dist/`, `bench/vendor/package/`, and the local Scramjet demo (`%TEMP%\opencode\sj-demo`). `gzipBytes` = Node `zlib.gzipSync()` level 6; `brotliBytes` = `zlib.brotliCompressSync()` default quality 11. SHA-256 recorded in `report.json`.
2. **WASM instantiate + ClientHello (historical pre-E2E build)**: `dist/croak-full.wasm` (22 exports then; final E2E build: 35 exported functions, 2 WASI imports `random_get`/`clock_time_get`). 100 iterations of `WebAssembly.instantiate(bytes, imports)` (compile+instantiate), 100 iterations of `new WebAssembly.Instance(compiled, imports)` (instantiate-only), and 100 iterations of `croak_tls_ctx_new` + `croak_tls_client_hello(SNI=example.com, ALPN=h2,http/1.1, 8192 B output)` + `croak_tls_ctx_free` on one instance, after 10 warm-up calls. Percentiles use linear interpolation on sorted samples; `mean`/`p50`/`p95` in ms include occasional GC/scheduler spikes on this VM.
3. **Native C++ engine throughput**: 3 completed runs of `server/build/croak_relay_test.exe`, parsing its built-in check #11 (`40 sequential HTTPS/ALPN h2 GETs over one WebSocket to a local BoringSSL TLS 1.3 loopback upstream`). Attempts are recorded verbatim including failed checks. This is Croak-only server-side throughput; there is no native libcurl.js counterpart.
4. **Allocator stability**: 200 cycles of the same TLS ctx / ClientHello / free sequence in one `croak-full.wasm` instance. `croak_alloc_stats` sampled at cycles 0, 1, 9, 49, 99, 199 plus final; verifies `used + free == brk`, 4 MiB capacity (historical; final 20 MiB reserved heap), bounded high-water mark, and free-list reclamation.

## 1. Artifact sizes (bytes)

| Artifact | Raw | gzip (6) | brotli (11) |
| --- | ---: | ---: | ---: |
| `croak.wasm` (core, 8 exports; final: 383,615 B) | 383,826 | 93,900 | 76,038 |
| `croak-full.wasm` (BoringSSL, 22 exports then / 35 final; final: 670,448 B, 231,833 B brotli) | 648,714 | 273,255 | 224,442 |
| `libcurl_full.js` 0.7.5 (bundled JS + embedded WASM) | 2,065,318 | 858,051 | 714,221 |
| `libcurl.wasm` 0.7.5 (standalone WASM) | 1,407,988 | 641,264 | 527,607 |
| `libcurl.js` 0.7.5 (unbundled ESM loader) | 186,115 | 48,965 | 42,155 |
| `croak-transport.mjs` (Scramjet bundle) | 28,124 | 6,906 | 6,126 |
| `croak-quic.mjs` (Scramjet WebTransport bundle) | 55,397 | 11,851 | 10,385 |
| `@mercuryworkshop/libcurl-transport/dist/index.mjs` | 2,117,662 | 868,109 | 723,586 |

**Browser transport stack** (`croak-transport.mjs` + `croak.wasm` vs self-contained `libcurl-transport/dist/index.mjs`, which already embeds libcurl.js 0.7.4 WASM, `libcurl_full.js` is deliberately *not* added to it to avoid double-counting):

| | Croak | libcurl stack | Croak % of libcurl | Saved |
| --- | ---: | ---: | ---: | ---: |
| Raw | 411,950 B | 2,117,662 B | 19.45% | 1,705,712 B |
| gzip | 100,806 B | 868,109 B | 11.61% | 767,303 B |
| brotli | 82,164 B | 723,586 B | 11.36% | 641,422 B |

**TLS/WASM engine** (`croak-full.wasm` vs `libcurl_full.js` 0.7.5):

| | Croak | libcurl.js 0.7.5 | Croak % of libcurl | Saved |
| --- | ---: | ---: | ---: | ---: |
| Raw | 648,714 B | 2,065,318 B | 31.41% | 1,416,604 B |
| gzip | 273,255 B | 858,051 B | 31.85% | 584,796 B |
| brotli | 224,442 B | 714,221 B | 31.42% | 489,779 B |

Caveat: the Scramjet `libcurl-transport` bundle in the demo embeds libcurl.js **0.7.4**, whereas `libcurl_full.js` fetched from npm is **0.7.5**. These are two distinct comparisons, not a single apples-to-apples transitive dependency graph.

## 2. `croak-full.wasm` instantiate + TLS ClientHello latency (100 iterations each)

| Operation | mean (ms) | p50 (ms) | p95 (ms) | min / max (ms) |
| --- | ---: | ---: | ---: | ---: |
| `WebAssembly.instantiate(bytes, wasi)` | 2.743 | 2.408 | 4.354 | 1.597 / 7.394 |
| `new WebAssembly.Instance(compiled, wasi)` | 0.633 | 0.327 | 2.592 | 0.109 / 4.691 |
| `croak_tls_ctx_new` + `croak_tls_client_hello` + `croak_tls_ctx_free` | 0.346 | 0.315 | 0.537 | 0.240 / 0.806 |

Generated ClientHello: 1,443 bytes (TLS record `0x16 0x03 0x01`, SNI `example.com`, ALPN `h2,http/1.1`). No libcurl.js timing counterpart was collected; these numbers characterize Croak only.

## 3. Native C++ relay throughput (Croak only)

| Attempt | 40 H2 GETs (s) | req/s | Test suite result |
| ---: | ---: | ---: | --- |
| 1 | 1.477 | 27.077 | 22/22 |
| 2 | 1.487 | 26.893 | 22/22 |
| 3 | 1.528 | 26.175 | 22/22 |
| **Mean / median** | **1.497** | **26.715 / 26.893** | **22/22 ×3** |

After thread reaping, `TCP_NODELAY`, and `ByteQueue` wakeup fixes, the `> 20 req/s` gate passes consistently even under competing build load; idle runs reach 235 - 440 req/s and the 2400-request soak reaches 644.32 req/s. This is a sequential 40-request loopback workload through a local TLS 1.3 / H2 test server, not a saturated production relay benchmark.

## 4. Allocator stability (200 cycles)

`passed: true`, all seven checks green (`accountingConsistent`, `brkBoundedDuring`, `freeListNonEmpty`, `usedBoundedDuring`, `capacity4MiB`, `finalBrkUnder256KiB`, `finalUsedUnder128KiB`).

| Sampled cycle | used (B) | free (B) | brk (B) | capacity (B) |
| ---: | ---: | ---: | ---: | ---: |
| 0 | 624 | 27,200 | 27,824 | 4,194,304 |
| 1 | 624 | 27,200 | 27,824 | 4,194,304 |
| 9 | 624 | 27,200 | 27,824 | 4,194,304 |
| 49 | 624 | 27,200 | 27,824 | 4,194,304 |
| 99 | 624 | 27,200 | 27,824 | 4,194,304 |
| 199 (final) | 624 | 27,200 | 27,824 | 4,194,304 |

Zero net growth from cycle 0 to 199: the free list fully reclaims each BoringSSL TLS context and ClientHello allocation. No equivalent measurement was run for libcurl.js.

## What was NOT measured

- **No browser TLS throughput parity claim in this historical report.** libcurl.js was **not executed in Chrome or Node** here; only static artifact sizes are compared across engines. The subsequent browser E2E A/B against libcurl.js (an older Scramjet host vs 2.1.0 + Croak E2E) is reported separately in [FINAL_OPTIMIZATION.md](./FINAL_OPTIMIZATION.md).
- **No head-to-head ClientHello/instantiation latency comparison.** The 100-iteration latency numbers are Croak `croak-full.wasm` only; libcurl.js's WASM/MbedTLS was not instantiated or timed.
- **No libcurl.js allocator stability measurement.** Only `croak-full.wasm` `croak_alloc_stats` was instrumented.
- **No native relay equivalent for libcurl.js.** libcurl.js is a browser transport; Croak's `croak_relay_test.exe` throughput is server-side C++ on loopback and cannot be compared to it.
- **No live network / browser acceptance runs** (such as `harness/croak-accept.mjs` or Scramjet demo form submissions) in this benchmark; see `harness/` and `../evidence/` for that separate evidence.
- **No runtime memory, connection pooling, cache, or real-user measurement**; transfer-size comparisons assume each artifact is fetched once, without HTTP compression headers or browser caching.
