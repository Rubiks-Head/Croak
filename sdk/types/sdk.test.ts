
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { randomFillSync } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type {
  CroakAllocStats,
  CroakClientHelloInfo,
  CroakCoreExports,
  CroakFullExports,
  CroakQpackHeaderField,
  CroakQuicInitialKeys,
  CroakQuicOpenInfo,
  CroakWasiImports,
} from "./croak-wasm.js";
import type {
  CroakFetchOptions,
  CroakH3Request,
  CroakLoadOptions,
  CroakQuicTransportOptions,
  CroakStats,
  CroakTransportOptions,
  SDK_VERSION,
} from "./index.js";

type Equal<A, B> = (<T>() => T extends A ? 1 : 2) extends (<T>() => T extends B ? 1 : 2) ? true : false;
type Expect<T extends true> = T;

const CORE_EXPORT_NAMES = [
  "croak_version", "croak_quic_varint", "croak_h3_frame", "croak_qpack_request",
  "croak_mux_open", "croak_mux_close", "croak_mux_take_credit", "croak_mux_grant_credit",
] as const satisfies readonly (keyof CroakCoreExports)[];

const FULL_EXPORT_NAMES = [
  "croak_alloc_stats", "croak_version", "croak_tls_ctx_new", "croak_tls_ctx_free",
  "croak_tls_client_hello", "croak_tls_client_hello_with_sni", "croak_tls_last_error",
  "croak_tls_ctx_set_ca", "croak_tls_ctx_set_verify",
  "croak_tls_conn_new", "croak_tls_conn_free", "croak_tls_conn_in", "croak_tls_conn_out",
  "croak_tls_conn_step", "croak_tls_conn_write", "croak_tls_conn_read",
  "croak_tls_conn_error", "croak_tls_conn_peer_spki",
  "croak_scratch_alloc", "croak_scratch_free",
  "croak_quic_initial_keys", "croak_quic_build_header", "croak_quic_seal", "croak_quic_open",
  "croak_qpack_decoder_new", "croak_qpack_decoder_free", "croak_qpack_encoder_stream",
  "croak_qpack_decode", "croak_quic_varint", "croak_h3_frame", "croak_qpack_request",
  "croak_mux_open", "croak_mux_close", "croak_mux_take_credit", "croak_mux_grant_credit",
] as const satisfies readonly (keyof CroakFullExports)[];

type _CoreKeys = Expect<Equal<Exclude<keyof CroakCoreExports, "memory">, (typeof CORE_EXPORT_NAMES)[number]>>;
type _FullKeys = Expect<Equal<Exclude<keyof CroakFullExports, "memory">, (typeof FULL_EXPORT_NAMES)[number]>>;
type _Version = Expect<Equal<typeof SDK_VERSION, "0.50.0-alpha">>;

type _VarintI64 = Expect<Equal<Parameters<CroakCoreExports["croak_quic_varint"]>[0], bigint>>;
type _H3FrameI64 = Expect<Equal<Parameters<CroakCoreExports["croak_h3_frame"]>[0], bigint>>;
type _BuildHeaderPn = Expect<Equal<Parameters<CroakFullExports["croak_quic_build_header"]>[7], bigint>>;
type _SealPn = Expect<Equal<Parameters<CroakFullExports["croak_quic_seal"]>[8], bigint>>;
type _OpenLargestAcked = Expect<Equal<Parameters<CroakFullExports["croak_quic_open"]>[6], bigint>>;
type _ClockPrecision = Expect<Equal<Parameters<CroakWasiImports["wasi_snapshot_preview1"]["clock_time_get"]>[1], bigint>>;
type _MuxOpenI64 = Expect<Equal<ReturnType<CroakCoreExports["croak_mux_open"]>, bigint>>;
type _MuxTakeI64 = Expect<Equal<ReturnType<CroakCoreExports["croak_mux_take_credit"]>, bigint>>;

const _transportOpts = {
  endpoint: "ws://127.0.0.1:9100/gtp",
  wasmBytes: new Uint8Array(),
} satisfies CroakTransportOptions;
const _quicOpts = {
  endpoint: "https://127.0.0.1:4433/gtp",
  requireWebTransport: false,
  connectTimeoutMs: 5000,
  datagramCredits: true,
} satisfies CroakQuicTransportOptions;
const _fetchOpts = {
  endpoint: "https://127.0.0.1:4433/gtp",
  method: "GET",
  headers: { accept: "*/*" },
  redirect: "follow",
} satisfies CroakFetchOptions;
const _loadOpts = { wasmURL: "./croak.wasm" } satisfies CroakLoadOptions;
const _h3Req = { method: "GET", scheme: "https", authority: "example.com", path: "/" } satisfies CroakH3Request;
const _stats = { version: 0x00010000, h3Frames: 1, qpackBlocks: 1, varints: 1,
  muxOpened: 1, muxClosed: 0, creditsTaken: 0, creditsGranted: 0,
  lastQpackBlock: null, lastH3Frame: null, creditWindowVarint: null } satisfies CroakStats;
void [_transportOpts, _quicOpts, _fetchOpts, _loadOpts, _h3Req, _stats];

const here = dirname(fileURLToPath(import.meta.url));
const croakDir = resolve(here, "../..");
const parity = execFileSync(process.execPath, [resolve(here, "scripts/verify-exports.mjs")], { encoding: "utf8" });
process.stdout.write(parity);
assert.match(parity, /^PASS: all declared exports/m);

const coreBytes = readFileSync(resolve(croakDir, "dist/croak.wasm"));
const fullBytes = readFileSync(resolve(croakDir, "dist/croak-full.wasm"));
const coreExports = WebAssembly.Module.exports(new WebAssembly.Module(coreBytes));
const fullExports = WebAssembly.Module.exports(new WebAssembly.Module(fullBytes));
const fullImports = WebAssembly.Module.imports(new WebAssembly.Module(fullBytes));
assert.deepEqual(coreExports.filter((x) => x.kind === "function").map((x) => x.name).sort(),
  [...CORE_EXPORT_NAMES].sort(), "core wasm must expose exactly the 8 declared functions");
assert.deepEqual(fullExports.filter((x) => x.kind === "function").map((x) => x.name).sort(),
  [...FULL_EXPORT_NAMES].sort(), "full wasm must expose exactly the 35 declared functions");
assert.equal(WebAssembly.Module.imports(new WebAssembly.Module(coreBytes)).length, 0,
  "core wasm must have no imports");
assert.deepEqual(fullImports.map((i) => `${i.module}.${i.name}`).sort(),
  ["wasi_snapshot_preview1.clock_time_get", "wasi_snapshot_preview1.random_get"],
  "full wasm must have exactly 2 WASI imports");
const core = (await WebAssembly.instantiate(coreBytes, {})).instance.exports as unknown as CroakCoreExports;
let fullInstance: WebAssembly.Instance | undefined;
const wasi: CroakWasiImports = {
  wasi_snapshot_preview1: {
    random_get(ptr: number, len: number): number {
      const mem = fullInstance!.exports.memory as WebAssembly.Memory;
      randomFillSync(new Uint8Array(mem.buffer, ptr, len));
      return 0;
    },
    clock_time_get(_clockId: number, _precision: bigint, outPtr: number): number {
      const mem = fullInstance!.exports.memory as WebAssembly.Memory;
      new DataView(mem.buffer).setBigUint64(outPtr, BigInt(Date.now()) * 1000000n, true);
      return 0;
    },
  },
};
fullInstance = (await WebAssembly.instantiate(fullBytes, {
  wasi_snapshot_preview1: wasi.wasi_snapshot_preview1,
})).instance;
const full = fullInstance.exports as unknown as CroakFullExports;

for (const name of CORE_EXPORT_NAMES) assert.equal(typeof core[name], "function", `core ${name}`);
for (const name of FULL_EXPORT_NAMES) assert.equal(typeof full[name], "function", `full ${name}`);
assert.ok(core.memory instanceof WebAssembly.Memory);
assert.ok(full.memory instanceof WebAssembly.Memory);
assert.equal(core.croak_version(), 0x00010000);
assert.equal(full.croak_version(), 0x00010000);

const wasiMem = full.memory;
const entropyPtr = 65536;
assert.equal(wasi.wasi_snapshot_preview1.random_get(entropyPtr, 32), 0);
assert.ok(new Uint8Array(wasiMem.buffer, entropyPtr, 32).some((b) => b !== 0));
assert.equal(wasi.wasi_snapshot_preview1.clock_time_get(0, 1000000n, entropyPtr), 0);
assert.ok(new DataView(wasiMem.buffer).getBigUint64(entropyPtr, true) > 0n);

const te = new TextEncoder();
let scratch = 131072;
function put(bytes: Uint8Array | number[]): number {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const ptr = scratch;
  new Uint8Array(wasiMem.buffer, ptr, b.byteLength).set(b);
  scratch += b.byteLength + 16;
  return ptr;
}
const dv = (): DataView => new DataView(wasiMem.buffer);
const slice = (ptr: number, len: number): Uint8Array =>
  new Uint8Array(wasiMem.buffer, ptr, len).slice();
const hex = (s: string): Uint8Array => Uint8Array.from(Buffer.from(s.replace(/\s+/g, ""), "hex"));

function readAllocStats(ptr: number): CroakAllocStats {
  const d = dv();
  return {
    used: d.getUint32(ptr, true), free: d.getUint32(ptr + 4, true),
    brk: d.getUint32(ptr + 8, true), capacity: d.getUint32(ptr + 12, true),
  };
}
const statsPtr = put(new Uint8Array(16));
assert.equal(full.croak_alloc_stats(statsPtr, 4), full.croak_alloc_stats(statsPtr, 4));
const alloc = readAllocStats(statsPtr);
assert.equal(alloc.capacity, 20 * 1024 * 1024);
assert.equal(alloc.used + alloc.free, alloc.brk);

const derBundle = readFileSync(resolve(croakDir, "dist/cacert.bin"));
assert.equal(derBundle.subarray(0, 4).toString("ascii"), "CRKD", "DER CA bundle magic");
const derCtx = full.croak_tls_ctx_new();
assert.ok(derCtx !== 0);
assert.equal(full.croak_tls_ctx_set_ca(derCtx, put(derBundle), derBundle.length), 1,
  "DER CA bundle must load");
assert.equal(full.croak_tls_ctx_set_verify(derCtx, 1), 1);
full.croak_tls_ctx_free(derCtx);
const truncatedCtx = full.croak_tls_ctx_new();
assert.equal(full.croak_tls_ctx_set_ca(truncatedCtx, put(derBundle.subarray(0, 40)), 40), 0,
  "truncated DER bundle must be rejected");
full.croak_tls_ctx_free(truncatedCtx);

function readClientHelloInfo(infoPtr: number, outPtr: number, helloLen: number): CroakClientHelloInfo {
  const d = dv();
  const u32 = (i: number): number => d.getUint32(infoPtr + i * 4, true);
  const alpn: [number, number][] = [];
  for (let i = 0; i < Number(u32(3)); i++) alpn.push([u32(4 + i * 2), u32(5 + i * 2)]);
  return {
    totalLen: u32(0), sniOffset: u32(1), sniLen: u32(2), alpnCount: u32(3), alpn,
  };
}
const ctx = full.croak_tls_ctx_new();
assert.ok(ctx !== 0);
const hostPtr = put(te.encode("example.com"));
const alpnPtr = put(te.encode("h2,http/1.1"));
const chPtr = put(new Uint8Array(8192));
const infoPtr = put(new Uint8Array(64));
const chLen = full.croak_tls_client_hello_with_sni(ctx, hostPtr, alpnPtr, chPtr, 8192, infoPtr, 16);
assert.ok(chLen > 50);
const chInfo = readClientHelloInfo(infoPtr, chPtr, chLen);
assert.equal(chInfo.totalLen, chLen);
assert.equal(Buffer.from(slice(chPtr + chInfo.sniOffset, chInfo.sniLen)).toString(), "example.com");
assert.equal(chInfo.alpnCount, 2);
assert.equal(chInfo.alpn.length, 2);
for (const [i, expected] of ["h2", "http/1.1"].entries()) {
  const [off, len] = chInfo.alpn[i];
  assert.equal(Buffer.from(slice(chPtr + off, len)).toString(), expected);
}
assert.equal(full.croak_tls_last_error(ctx, infoPtr, 64), 0);
assert.equal(full.croak_tls_client_hello(ctx, hostPtr, alpnPtr, chPtr, 16), 0);
assert.ok(full.croak_tls_last_error(ctx, infoPtr, 64) > 0);
full.croak_tls_ctx_free(ctx);

function readInitialKeys(ptr: number): CroakQuicInitialKeys {
  return {
    clientKey: slice(ptr, 16), clientIv: slice(ptr + 16, 12), clientHp: slice(ptr + 28, 16),
    serverKey: slice(ptr + 44, 16), serverIv: slice(ptr + 60, 12), serverHp: slice(ptr + 72, 16),
  };
}
const dcid = hex("8394c8f03e515708");
const dcidPtr = put(dcid);
const keysPtr = put(new Uint8Array(128));
assert.equal(full.croak_quic_initial_keys(dcidPtr, dcid.length, keysPtr, 128), 88);
assert.equal(full.croak_quic_initial_keys(dcidPtr, dcid.length, keysPtr, 87), 0);
const keys = readInitialKeys(keysPtr);
assert.equal(keys.clientKey.byteLength, 16);
assert.equal(keys.clientIv.byteLength, 12);
assert.equal(keys.clientHp.byteLength, 16);
assert.equal(keys.serverKey.byteLength, 16);
assert.equal(keys.serverIv.byteLength, 12);
assert.equal(keys.serverHp.byteLength, 16);
assert.equal(Buffer.from(slice(keysPtr, 88)).toString("hex"),
  "1f369613dd76d5467730efcbe3b1a22d" + "fa044b2f42a3fd3b46fb255c" +
  "9f50449e04a0e810283a1e9933adedd2" + "cf3a5331653c364c88f0f379b6067e37" +
  "0ac1493ca1905853b0bba03e" + "c206b8d9b9f0f37644430b490eeaa314");

function readQuicOpenInfo(ptr: number): CroakQuicOpenInfo {
  const d = dv();
  return {
    pn: d.getBigUint64(ptr, true), pnLen: d.getUint8(ptr + 8),
    headerLen: d.getUint32(ptr + 9, true), type: d.getUint8(ptr + 13),
    dcidLen: d.getUint8(ptr + 14), scidLen: d.getUint8(ptr + 15),
    dcid: slice(ptr + 16, 20), scid: slice(ptr + 36, 20),
  };
}
const plain = te.encode("QUIC-OK");
const plainPtr = put(plain);
const hdrPtr = put(new Uint8Array(256));
const pnOffPtr = put(new Uint8Array(8));
const hdrLen = full.croak_quic_build_header(0, dcidPtr, dcid.length, 0, 0, 0, 0, 2n, 1,
  plain.length, pnOffPtr, hdrPtr, 256);
assert.ok(hdrLen > 0);
const pnOff = dv().getUint32(pnOffPtr, true);
const sealedPtr = put(new Uint8Array(256));
const sealedLen = full.croak_quic_seal(0, keysPtr, keysPtr + 16, keysPtr + 28,
  hdrPtr, hdrLen, pnOff, 1, 2n, plainPtr, plain.length, sealedPtr, 256);
assert.equal(sealedLen, hdrLen + plain.length + 16);
const openInfoPtr = put(new Uint8Array(56));
const openedPtr = put(new Uint8Array(256));
const openedLen = full.croak_quic_open(0, keysPtr, keysPtr + 16, keysPtr + 28,
  sealedPtr, sealedLen, 0n, 0, openInfoPtr, 56, openedPtr, 256);
assert.equal(openedLen, plain.length);
assert.equal(Buffer.from(slice(openedPtr, openedLen)).toString(), "QUIC-OK");
const openInfo = readQuicOpenInfo(openInfoPtr);
assert.equal(openInfo.pn, 2n);
assert.equal(openInfo.pnLen, 1);
assert.equal(openInfo.headerLen, hdrLen);
assert.equal(openInfo.dcidLen, dcid.length);
assert.equal(Buffer.from(openInfo.dcid.subarray(0, dcid.length)).toString("hex"),
  Buffer.from(dcid).toString("hex"));

function readQpackPairs(bytes: Uint8Array): CroakQpackHeaderField[] {
  const fields: [string, string][] = [];
  let start = 0;
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] !== 0) continue;
    const name = new TextDecoder().decode(bytes.subarray(start, i));
    const valueEnd = bytes.indexOf(0, i + 1);
    assert.notEqual(valueEnd, -1, "unterminated value");
    fields.push([name, new TextDecoder().decode(bytes.subarray(i + 1, valueEnd))]);
    i = valueEnd;
    start = valueEnd + 1;
  }
  return fields;
}
const qpackOut = put(new Uint8Array(512));
const staticLen = full.croak_qpack_decode(0, put(hex("0000d1")), 3, qpackOut, 512);
assert.equal(staticLen, 12);
assert.deepEqual(readQpackPairs(slice(qpackOut, staticLen)), [[":method", "GET"]]);
const qdec = full.croak_qpack_decoder_new(4096);
assert.ok(qdec !== 0);
const authority = te.encode("example.com");
const encoderStream = new Uint8Array([0x3f, 0x61, 0xc0, authority.length, ...authority]);
assert.equal(full.croak_qpack_encoder_stream(qdec, put(encoderStream), encoderStream.length), 1);
const dynLen = full.croak_qpack_decode(qdec, put(hex("020080")), 3, qpackOut, 512);
assert.equal(dynLen, 23);
assert.deepEqual(readQpackPairs(slice(qpackOut, dynLen)), [[":authority", "example.com"]]);
full.croak_qpack_decoder_free(qdec);

assert.equal(full.croak_quic_varint(16384n, qpackOut, 8), 4);
assert.deepEqual([...slice(qpackOut, 4)], [0x80, 0x00, 0x40, 0x00]);
const h3Len = full.croak_h3_frame(0x01n, qpackOut, 5, qpackOut + 16, 64);
assert.ok(h3Len > 5);
assert.equal(dv().getUint8(qpackOut + 16), 0x01);
const qpLen = full.croak_qpack_request(
  put(te.encode("GET")), put(te.encode("https")),
  put(te.encode("example.com")), put(te.encode("/hello")), qpackOut + 256, 256);
assert.ok(qpLen > 5);
assert.equal(dv().getUint8(qpackOut + 256), 0x00);

const coreMem = core.memory;
let coreScratch = 4 * 1024 * 1024;
const corePut = (bytes: Uint8Array): number => {
  const ptr = coreScratch;
  new Uint8Array(coreMem.buffer, ptr, bytes.byteLength).set(bytes);
  coreScratch += bytes.byteLength + 16;
  return ptr;
};
assert.equal(core.croak_quic_varint(16384n, coreScratch, 8), 4);
assert.deepEqual([...new Uint8Array(coreMem.buffer, coreScratch, 4)], [0x80, 0x00, 0x40, 0x00]);
const coreH3 = core.croak_h3_frame(0x01n, coreScratch, 5, coreScratch + 16, 64);
assert.ok(coreH3 > 5);
assert.equal(new DataView(coreMem.buffer).getUint8(coreScratch + 16), 0x01);
const coreQp = core.croak_qpack_request(
  corePut(te.encode("GET")), corePut(te.encode("https")),
  corePut(te.encode("example.com")), corePut(te.encode("/hello")), coreScratch + 256, 256);
assert.ok(coreQp > 5);
const muxId = core.croak_mux_open();
assert.equal(typeof muxId, "bigint");
assert.equal(core.croak_mux_take_credit(muxId, 1000n), 1000n);
assert.equal(core.croak_mux_grant_credit(muxId, 500n), 1);
assert.equal(core.croak_mux_take_credit(muxId, 1500n), 1500n);
assert.equal(core.croak_mux_close(muxId), 1);

console.log(`croak_sdk_types: OK (0.50.0-alpha, ABI 0x00010000, ` +
  `${FULL_EXPORT_NAMES.length} full + ${CORE_EXPORT_NAMES.length} core exports, ` +
  `${fullImports.length} WASI imports, 20 MiB heap, ${derBundle.length} B DER bundle)`);
