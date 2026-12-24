# AI guide for Croak

Start here when working in this repo.

## Read in this order

1. README.md: what Croak is, Wisp v2 as the only browser server path, single file croak.wasm.js, and how to wire it into a proxy
2. AGENTS.md: rules for code changes
3. docs/e2e/E2E_TLS_CONTRACT.md: browser TLS ABI and Wisp v2 wire contract
4. docs/e2e/E2E_TLS_SECURITY.md: trust boundary
5. STRUCTURE.md: who owns each folder
6. docs/gaps/PROTOCOL_GAPS.md: protocol fix history

## Main paths

- wasm-full/wasm_full.cpp and wasm-full/detail/: browser TLS exports, CA bundle loader, session cache
- browser/croak-e2e/: browser ProxyTransport, HTTP/1.1 parser, WS framing, Wisp v2 tunnel, CA pin
- tools/build/build-single-file.mjs: builds dist/croak.wasm.js with inline WASM and roots
- server/, modules/, src/: native C++ engine and its independent tests. Not used by browser Croak.
- modules/: HTTP/2, HTTP/3, QUIC, PQ TLS, WS, cookies, client parity

## Build and test

```powershell
node tools/build.mjs
node tools/verify-all.mjs
node acceptance/check.mjs
node acceptance/v050.mjs
node conformance/run.mjs
node tools/lint-repo.mjs --all
node tests/tls-verify.mjs
node tests/tls/tls-versions.mjs
```

## Common mistakes

- Do not move TLS to the server. The Wisp v2 server must stay a byte tunnel.
- Do not add a custom Croak server path. Wisp v2 is the only browser server path.
- Do not use a fixed WASM scratch address. Use croak_scratch_alloc and croak_scratch_free.
- Do not add Math.random as a fallback for random_get.
- Do not trust CA bundle header lengths. Check every length before memcpy.
- Do not hold a lock across a blocking socket call or a callback into another module.
- Do not claim a benchmark win if runHealth is warn or the CPU was not quiet.
- Do not describe the tests as built for one Scramjet version. They test the general transport contract.

## Commit style

- Keep commits small and plain.
- Include the test command and result in your final message.
- Do not push without being asked.
