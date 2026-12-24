# Croak agent rules

Keep changes small and simple.

## Code rules

- C++17 and TypeScript only.
- No source comments.
- Under 500 lines per code file.
- At most 5 files per folder. Subfolders do not count.
- No dead code, scratch files or debug prints.
- Run node tools/lint-repo.mjs --all before finishing. It must report 0 violations.

## Trust rules

- TLS must stay in the browser WASM build. Do not terminate TLS on the Wisp server.
- Wisp v2 is the only browser server path. No custom Croak server is needed.
- server/, modules/ and src/ hold the native C++ engine and its independent tests.
- The server must never log or parse HTTP headers, cookies or bodies.
- Keep SSL_VERIFY_PEER and hostname checks on by default.
- Keep the 2 WASI import allowlist and WebCrypto CSPRNG. No Math.random fallback.
- Do not add TLS fingerprint forgery or bot challenge solving.
- Do not weaken the Wisp egress SSRF rules. Port 443 is the only default port.

## Test rules

- Add a test for each fix.
- Do not skip tests or accept silent passes.
- Run node tools/verify-all.mjs, node acceptance/check.mjs and node conformance/run.mjs after code changes.
- Benchmarks must use bench/lib/hygiene.mjs. Report high variance instead of hiding it.

## Upstream rules

- BoringSSL is upstream and pinned in boringssl.json. Do not fork or patch it locally.
- Update by changing the pin with tools/update-boringssl.mjs and rebuilding.
