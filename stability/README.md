# Croak v0.50.0-alpha, Production Stability / Soak Harness

`soak.mjs` drives the native C++ CGT/1 relay (`server/build/croak_relay_test.exe --serve --port <free>`)
against a loopback HTTP/1.1 upstream with many concurrent minimal CGT/1 WebSocket clients,
random aborts, credit delays, and reconnects. It writes `stability/report.json`.

## Files

- `soak.mjs`, profile runner, chaos scheduler, metrics, report writer.
- `report.json`, result of the most recent run.
- `lib/ws.mjs`, minimal RFC 6455 client over `node:net` (masked client frames, ping/pong, close).
- `lib/cgt.mjs`, CGT/1 codec matching `src/frame.ts` semantics (`Op`, 5-byte big-endian header, credits).
- `lib/client.mjs`, CGT/1 connection + stream state machine (C->S credit gating, S->C credit grants, abort).
- `lib/upstream.mjs`, tiny Node HTTP upstream: `/get`, `/large`, `/post` (body echo), `/slow`, `/status/<code>`.

The upstream process opens one loopback listener per client (one `http.Server` per origin).
The relay's `H1Session::exchange` holds a per-origin mutex, so distinct loopback origins are
needed to exercise concurrent egress sessions instead of measuring a single serialized socket.
Every client is pinned to its own origin; a small CPU/request mix runs over all of them.

## Running

```powershell
node stability/soak.mjs --profile short
node stability/soak.mjs --profile long
```

| Profile | Requests | Clients | In-flight/client | Abort rate | Credit delay | Reconnect | Deadline |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `short` | 2400 | 16 | 4 | 0.06 | 14% × 1 - 8 ms | every 15 s | 85 s |
| `long` | 12000 | 16 | 4 | 0.08 | 18% × 1 - 12 ms | every 15 s | 300 s |

CLI overrides (all optional):
`--requests N --clients N --max-in-flight N --duration-ms MS --abort-rate R
--credit-delay-rate R --credit-delay-max-ms MS --reconnect-every-ms MS
--seed S --exe PATH --out PATH --help`

Examples:
```powershell
node stability/soak.mjs --requests 200 --clients 8 --duration-ms 45000
node stability/soak.mjs --profile long --seed 42 --out stability/long-report.json
```

Requires Node >= 22 and the prebuilt `croak_relay_test` binary at
`server/build/croak_relay_test.exe` (override with `--exe`). No npm packages are used.

## What is injected

- **Aborts**: `Op::Abort` on random in-flight streams (85% biased to `/slow` and `/large`).
  The harness confirms the upstream observes the cancellation. Aborted streams are counted
  separately (`intentionalAborts`) and excluded from the success-rate denominator.
- **Credit delays**: random 1 - 8 ms (short) / 1 - 12 ms (long) delay before sending `Op::Credit`
  after `HTTPHead` and each `Data` frame, exercising S->C backpressure. C->S body credits from
  the relay are honored with `MAX_CHUNK`-bounded `Data` frames before `End`.
- **Reconnects**: periodic graceful RFC 6455 close + reconnect per client. In-flight streams on
  that socket fail with `TransportError` and are retried once (`retries`), as a real client would.
- **Integrity checks**: every successful response is validated for HTTP 200, `x-body-len` /
  `x-echo-len` match, and exact POST echo bytes.

## Interpreting `report.json`

- `status`: `PASS` when all six `criteria` hold:
  1. `noRelayCrash`, relay process did not exit before soak shutdown;
  2. `noUnexpectedCloses`, zero WebSockets closed without a harness-initiated close;
  3. `noProtocolErrors`, zero CGT/1 frame decode errors;
  4. `successRateAtLeast98Pct`, `succeeded / (succeeded + failed) >= 0.98` (intentional aborts excluded);
  5. `rssPeakGrowthUnder64MiB`, peak relay RSS growth over the first sample < 64 MiB;
  6. `completedRequestedVolume`, all requested streams were issued before the deadline.
- `summary`: elapsed time, `issued`, `succeeded`, `failed`, `intentionalAborts`, `retries`,
  `reconnects`, `unexpectedCloses`, `protocolErrors`, `timeouts` (first-attempt 8 s timeouts,
  before retry), `successRate`, `requestsPerSecond`, `deadlineReached`.
- `latencyMs`: p50/p95/p99/mean/max over successful non-aborted requests (ms).
- `memory`: RSS samples of the relay process (`firstBytes`, `lastBytes`, `minBytes`, `maxBytes`,
  `growthBytes`, `peakGrowthBytes`) plus raw `rssSamples` `[{ tMs, rssBytes }]`. On Windows
  sampled via `tasklist /FO CSV`; on POSIX via `/proc/<pid>/status` `VmRSS`.
- `process`: `relayPid`, `relayCrashedDuringSoak`, final `relayExitCode`, stdout/stderr tails.
- `upstream`: request count, observed aborts, bytes sent.
- `errorCounts`: grouped first-attempt errors (e.g. `TimeoutError`, `TransportError:client closing`).

A rising `memory.peakGrowthBytes` across successive long runs, any `unexpectedCloses`, any
`protocolErrors`, or `relayCrashedDuringSoak: true` indicates a relay-side stability regression.
`retries` above a few percent of volume or a high `timeouts` count indicates egress saturation
or tail-latency problems even when post-retry `successRate` stays at 1.0.

## Baseline: bounded short profile (this workspace)

`node stability/soak.mjs --profile short` (seed `0x50a0`, 2400 requests, 16 clients, 85 s deadline):

| Metric | Value |
| --- | ---: |
| Status | PASS |
| Elapsed | 60.355 s (deadline not reached) |
| Issued / succeeded / failed | 2400 / 2329 / 0 |
| Success rate (aborts excluded) | 1.000000 |
| Intentional aborts / upstream-observed aborts | 71 / 11 |
| Retries / reconnects / unexpected closes / protocol errors | 58 / 3 / 0 / 0 |
| First-attempt timeouts (8 s, all recovered by retry) | 46 |
| Throughput (successful) | 38.59 req/s |
| Latency p50 / p95 / p99 / max | 1095 / 4112 / 6695 / 7996 ms |
| Relay RSS first / last / peak / peak growth | 18.5 / 27.4 / 31.3 / 12.7 MB (18 samples) |
| Relay crash during soak | false |

Observations on the native relay (measured, not changed by this harness): HTTP/1.1 egress
sessions serialize per origin; loopback round-trips show ~100 - 200 ms Nagle/delayed-ACK tails
(no `TCP_NODELAY`); `RelayConnection::threads_` retains one `std::thread` per request until the
WebSocket closes, so RSS/handle count grows with sustained volume; `cancelOrigin` on abort
provokes occasional transient errors on other streams sharing that origin, which the client's
single retry absorbs.
