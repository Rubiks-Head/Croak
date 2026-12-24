# @croak/sdk, TypeScript declarations (0.50.0-alpha)

Declarations-only public SDK for **Croak** v0.50.0-alpha: stable TypeScript
definitions and package metadata for the CGT/1 + Scramjet transport layer and
the two freestanding WebAssembly modules built from this tree.

| File | Owns |
| --- | --- |
| `index.d.ts` | Public SDK surface: `CroakCore`, `CroakFullCore`, `CroakTransport`, `CroakQuicTransport`, `croakFetch` options, CGT/1 and WASM loader types, `SDK_VERSION = "0.50.0-alpha"`. |
| `croak-wasm.d.ts` | Complete C ABI declarations: 35 `dist/croak-full.wasm` function exports, 8 `dist/croak.wasm` function exports, buffer layout types, `wasi_snapshot_preview1` import interface. |
| `package.json` | Version, `types`, `exports`, `croak` metadata (ABI version, wasm paths, export counts), verification scripts. |
| `sdk.test.ts` | Compile-time type-shape assertions plus runtime ABI/layout checks; runnable with `tsc --noEmit` or `node --experimental-strip-types`. |
| `scripts/verify-exports.mjs` | Export-parity gate: parses the `.d.ts` interfaces and compares them with `WebAssembly.Module.exports` / `imports` of the actual `.wasm` binaries. |

`package.json` is declarations-only, it ships `.d.ts` files, no JavaScript
implementation. Runtime implementations live in `../../browser/croak/`,
`../../browser/croak-transport.ts` and `../../dist/*.wasm`.

## Versioning: package version vs WASM ABI version

- **Package/SDK version:** `0.50.0-alpha` (`SDK_VERSION`, `package.json`).
- **WASM ABI version:** `0x00010000`, returned by `croak_version()` in both
  `croak.wasm` and `croak-full.wasm` (`CROAK_VERSION`, `CroakAbiVersion`).
  `CroakCore` rejects any other value at construction. The ABI version is an
  independent integer and does **not** track npm prerelease identifiers.

## Frozen stability guarantees (ABI `0x00010000`)

1. **Export names, arities and order.** `CroakFullExports` declares all 35
   functions plus `memory`; `CroakCoreExports` declares all 8 functions plus
   `memory`. The 8 core exports are a strict subset of the 35 full exports.
   No export may be renamed, removed or reordered without a major version bump
   and an ABI version word change.
2. **WASM scalar types.** C `i32`/`u32`/`int32_t` map to `number`, C
   `i64`/`u64`/`uint64_t` map to `bigint`, `void` maps to `void`. Specifically:
   `croak_quic_varint(value: bigint, ...)`, `croak_h3_frame(type: bigint, ...)`,
   `croak_quic_build_header(..., pn: bigint, ...)`,
   `croak_quic_seal(..., pn: bigint, ...)`, `croak_quic_open(..., largestAcked: bigint, ...)`,
   `croak_mux_open(): bigint`, `croak_mux_close(id: bigint)`,
   `croak_mux_take_credit(id: bigint, want: bigint): bigint`,
   `croak_mux_grant_credit(id: bigint, bytes: bigint)`.
3. **Buffer layouts** (all multi-byte integers little-endian):
   - `croak_quic_initial_keys`, **88 bytes**: `[client_key:16][client_iv:12][client_hp:16][server_key:16][server_iv:12][server_hp:16]`; requires `cap >= 88`, returns `88 | 0`.
   - `croak_quic_open` `info`, **56 bytes**: `pn:u64 @0`, `pnLen:u8 @8`, `headerLen:u32 @9`, `type:u8 @13`, `dcidLen:u8 @14`, `scidLen:u8 @15`, `dcid[20] @16`, `scid[20] @36`; requires `infoCap >= 56`.
   - `croak_tls_client_hello_with_sni` `info`, **`u32[16]`** (64 bytes): `[0]=totalLen`, `[1]=sniOffset`, `[2]=sniLen`, `[3]=alpnCount (<=6)`, `[4..15]=6 (offset, length) pairs`; offsets index into the ClientHello `out`, requires `infoCap >= 16` slots.
   - `croak_alloc_stats` `out`, **`u32[4]`**: `[0]=used`, `[1]=free`, `[2]=brk`, `[3]=capacity` (20 MiB static heap); returns `used`, with `used + free === brk`.
   - `croak_qpack_decode` `out`, NUL-terminated `name\0value\0` pairs (`handle = 0` selects the static-only decoder); returns byte length or `0` on error.
4. **Host imports.** `croak-full.wasm` imports exactly two WASI preview1
   functions, declared in `CroakWasiImports`: `random_get(ptr, len) -> u32 errno`
   (must be fed by a CSPRNG such as WebCrypto `getRandomValues` /
   `crypto.randomFillSync`) and `clock_time_get(clockId, precision: bigint, outPtr) -> u32 errno`
   (`clockId = 0` realtime, writes `u64` LE nanoseconds). `croak.wasm` has zero
   imports. Both return `0` on success.
5. **Public TS transport surface.** `CroakCore`, `CroakFullCore`,
   `CroakTransport`, `CroakQuicTransport`, their option types, `ProxyTransport`,
   `RawHeaders`, `TransferrableResponse` and `CroakFetchOptions` keep their
   public property and method names across patch and additive minor releases.

### Explicitly not guaranteed

- Internal C++ structs, static heap scratch offsets (`SCRATCH_BASE`,
  `TLS_SCRATCH`), and BoringSSL/Brotli/Zstd pin revisions (`boringssl.json`).
  Hosts must not assume scratch addresses; use `croak_alloc_stats` to inspect
  the 20 MiB static heap.
- Exact BoringSSL error strings from `croak_tls_last_error` and cryptographic
  byte outputs across BoringSSL pin updates (RFC 9001 A.1 vectors are fixed).
- `0.50.0-alpha` is a **prerelease**: the whole package may still receive
  breaking changes between alpha minor bumps, but never silently, every such
  change must update `SDK_VERSION`, the parity gate, and this document.

## Semver policy

`@croak/sdk` follows semantic versioning with a `0.x` / `-alpha` prerelease
contract:

| Change | Version bump | Rule |
| --- | --- | --- |
| Documentation, comments, stricter types that reject no valid consumer code, `README.md` / metadata fixes | **patch** (`0.50.0-alpha.1`) | No ABI or export-name changes; parity gate stays green. |
| New optional field, new exported type, additive helper declaration, new WASM function appended (never replacing an existing slot) | **minor** (`0.51.0-alpha`) | Old consumers continue to compile and link unchanged; `CroakCoreExports`/`CroakFullExports` gain keys only. |
| Renamed/removed export, changed parameter count or i32/i64 type, changed buffer layout or result encoding, breaking transport option change | **major** (`1.0.0` or new `0.x` with explicit note) | Must also increment the WASM ABI version word (`croak_version()`) and update `scripts/verify-exports.mjs` expectations in the same change. |

Because `0.50.0-alpha < 1.0.0`, semver permits breaking changes in minor
releases; the SDK treats any such change as a **major-contract event** and
requires an explicit changelog entry plus an ABI version increment. No release
may ship with a failing export-parity check.

## Verification

Run from `croak/sdk/types/`:

```powershell
node scripts/verify-exports.mjs
node --experimental-strip-types sdk.test.ts
npm run verify # both, when npm scripts are available
# If TypeScript is installed: npx tsc --noEmit --strict --lib es2022,dom \
# --module nodenext --moduleResolution nodenext sdk.test.ts
```

Expected `scripts/verify-exports.mjs` output (verified against the shipped
`dist/croak-full.wasm` and `dist/croak.wasm`):

```
Croak SDK export parity check (0.50.0-alpha, ABI 0x00010000)
  croak-full.wasm: 35 functions + 1 memory | declared 35 + 1 | 670554 B | OK
  croak.wasm: 8 functions + 1 memory | declared 8 + 1 | 383615 B | OK
  core ⊂ full: OK (8 shared exports)
  heap: 20971520 B (20 MiB), memory=37945344 B | OK
  DER CA bundle: 120438 B | OK
  WASI imports: full=[wasi_snapshot_preview1.clock_time_get, wasi_snapshot_preview1.random_get] core=[] declared=[clock_time_get, random_get] | OK
  package version: 0.50.0-alpha | types: ./index.d.ts | ABI: 0x00010000 | OK
PASS: all declared exports, WASI imports and metadata match the wasm binaries
```

`sdk.test.ts` prints that report followed by:

```
croak_sdk_types: OK (0.50.0-alpha, ABI 0x00010000, 35 full + 8 core exports, 2 WASI imports, 20 MiB heap, 120438 B DER bundle)
```

Recommended `tsconfig.json` for consumers: `"strict": true`, `"lib": ["ES2022", "DOM"]`,
`"module": "NodeNext"`, `"moduleResolution": "NodeNext"` (or `"bundler"`).
