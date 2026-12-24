
import { CroakCore, type CroakExports, type CroakLoadOptions } from "./wasm.ts";

export type CroakFullExports = CroakExports & {
  croak_tls_ctx_new: () => number;
  croak_tls_ctx_free: (ctx: number) => void;
  croak_tls_client_hello: (ctx: number, host: number, alpn: number, out: number, cap: number) => number;
  croak_tls_last_error: (ctx: number, out: number, cap: number) => number;
};

const TLS_SCRATCH = 8 * 1024 * 1024;
const TLS_OUT_CAP = 8192;
const WASI_EFAULT = 21;
const fullTE = new TextEncoder();
const fullTD = new TextDecoder();

const CSPRNG_ERROR =
  "CroakFull: secure entropy unavailable; globalThis.crypto.getRandomValues is required (no Math.random fallback)";

export class CroakFullCore extends CroakCore {
  readonly full: CroakFullExports;

  constructor(exports: CroakFullExports) {
    super(exports);
    this.full = exports;
  }

  tlsClientHello(host: string, alpn = "h3"): Uint8Array {
    const ctx = this.full.croak_tls_ctx_new();
    if (!ctx) throw new Error("CroakFull: croak_tls_ctx_new failed");
    try {
      const mem = new Uint8Array(this.full.memory.buffer);
      const hostBytes = fullTE.encode(host);
      const alpnBytes = fullTE.encode(alpn);
      if (TLS_SCRATCH + hostBytes.byteLength + alpnBytes.byteLength + 32 + TLS_OUT_CAP + 256 >
          this.full.memory.buffer.byteLength) {
        throw new Error("CroakFull: TLS scratch inputs exceed linear memory");
      }
      let ptr = TLS_SCRATCH;
      const pHost = ptr;
      mem.set(hostBytes, ptr);
      ptr += hostBytes.byteLength + 16;
      const pAlpn = ptr;
      mem.set(alpnBytes, ptr);
      ptr += alpnBytes.byteLength + 16;
      const pOut = ptr;
      const n = this.full.croak_tls_client_hello(ctx, pHost, pAlpn, pOut, TLS_OUT_CAP);
      if (n <= 0) {
        const errLen = this.full.croak_tls_last_error(ctx, ptr, 256);
        const msg = fullTD.decode(mem.subarray(ptr, ptr + errLen));
        throw new Error(`CroakFull: TLS ClientHello failed: ${msg || "unknown error"}`);
      }
      return mem.slice(pOut, pOut + n);
    } finally {
      this.full.croak_tls_ctx_free(ctx);
    }
  }
}

export async function loadCroakFullCore(opts: CroakLoadOptions = {}): Promise<CroakFullCore> {

  if (typeof globalThis.crypto?.getRandomValues !== "function") {
    throw new Error(CSPRNG_ERROR);
  }
  let bytes = opts.wasmBytes;
  if (!bytes) {
    const inNode = typeof process !== "undefined" && Boolean(process.versions?.node);
    if (opts.wasmURL || !inNode) {
      const url = opts.wasmURL ?? new URL("./croak-full.wasm", import.meta.url).href;
      const res = await fetch(url);
      if (!res.ok) throw new Error(`CroakFull: failed to fetch ${url} (${res.status})`);
      bytes = new Uint8Array(await res.arrayBuffer());
    } else {
      const { readFileSync } = await import("node:fs");
      const { dirname, resolve } = await import("node:path");
      const { fileURLToPath } = await import("node:url");
      bytes = readFileSync(resolve(dirname(fileURLToPath(import.meta.url)), "../../dist/croak-full.wasm"));
    }
  }
  let instance: WebAssembly.Instance;
  const wasi = {
    random_get(ptr: number, len: number): number {
      if (!Number.isInteger(ptr) || !Number.isInteger(len) || ptr < 0 || len < 0) {
        return WASI_EFAULT;
      }
      const memory = instance.exports.memory.buffer;
      if (ptr > memory.byteLength || len > memory.byteLength - ptr) return WASI_EFAULT;
      if (typeof globalThis.crypto?.getRandomValues !== "function") {
        throw new Error(CSPRNG_ERROR);
      }
      const buf = new Uint8Array(memory, ptr, len);
      for (let off = 0; off < len; off += 65536) {
        globalThis.crypto.getRandomValues(buf.subarray(off, Math.min(off + 65536, len)));
      }
      return 0;
    },
    clock_time_get(_id: number, _precision: number, outPtr: number): number {
      const memory = instance.exports.memory.buffer;
      if (!Number.isInteger(outPtr) || outPtr < 0 || outPtr > memory.byteLength - 8) {
        return WASI_EFAULT;
      }
      new DataView(memory).setBigUint64(outPtr, BigInt(Date.now()) * 1000000n, true);
      return 0;
    },
  };
  ({ instance } = await WebAssembly.instantiate(bytes as BufferSource, {
    wasi_snapshot_preview1: wasi,
  }));
  return new CroakFullCore(instance.exports as unknown as CroakFullExports);
}
