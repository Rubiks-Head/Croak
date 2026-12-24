
export const CROAK_VERSION = 0x00010000;
export const H3_FRAME_HEADERS = 0x01n;

export type CroakExports = {
  memory: WebAssembly.Memory;
  croak_version: () => number;
  croak_quic_varint: (value: bigint, out: number, cap: number) => number;
  croak_h3_frame: (type: bigint, payload: number, len: number, out: number, cap: number) => number;
  croak_qpack_request: (
    method: number,
    scheme: number,
    authority: number,
    path: number,
    out: number,
    cap: number,
  ) => number;
  croak_mux_open: () => bigint;
  croak_mux_close: (id: bigint) => number;
  croak_mux_take_credit: (id: bigint, want: bigint) => bigint;
  croak_mux_grant_credit: (id: bigint, bytes: bigint) => number;
};

export type CroakH3Request = {
  method: string;
  scheme: string;
  authority: string;
  path: string;
};

export type CroakRequestEncoding = {
  qpackBlock: Uint8Array;
  h3Frame: Uint8Array;
  windowVarint: Uint8Array;
};

export type CroakStats = {
  version: number;
  h3Frames: number;
  qpackBlocks: number;
  varints: number;
  muxOpened: number;
  muxClosed: number;
  creditsTaken: number;
  creditsGranted: number;
  lastQpackBlock: Uint8Array | null;
  lastH3Frame: Uint8Array | null;
  creditWindowVarint: Uint8Array | null;
};

export type CroakLoadOptions = {

  wasmURL?: string;

  wasmBytes?: Uint8Array;
};

const SCRATCH_BASE = 4 * 1024 * 1024;
const SCRATCH_SIZE = 64 * 1024;
const croakTE = new TextEncoder();

export class CroakCore {
  readonly version: number;
  private bump = 0;
  private readonly statsData: CroakStats;

  readonly exports: CroakExports;

  constructor(exports: CroakExports) {
    this.exports = exports;
    if (typeof exports.croak_version !== "function") {
      throw new Error("Croak: invalid WASM exports (missing croak_version)");
    }
    const version = exports.croak_version();
    if (version !== CROAK_VERSION) {
      throw new Error(`Croak: unsupported WASM version 0x${version.toString(16)}`);
    }
    this.version = version;
    this.statsData = {
      version,
      h3Frames: 0,
      qpackBlocks: 0,
      varints: 0,
      muxOpened: 0,
      muxClosed: 0,
      creditsTaken: 0,
      creditsGranted: 0,
      lastQpackBlock: null,
      lastH3Frame: null,
      creditWindowVarint: null,
    };
  }

  get stats(): CroakStats {
    return {
      ...this.statsData,
      lastQpackBlock: this.statsData.lastQpackBlock?.slice() ?? null,
      lastH3Frame: this.statsData.lastH3Frame?.slice() ?? null,
      creditWindowVarint: this.statsData.creditWindowVarint?.slice() ?? null,
    };
  }

  private resetScratch(): void {
    this.bump = 0;
  }

  private alloc(n: number): number {
    const ptr = (this.bump + 15) & ~15;
    const next = ptr + n;
    if (next > SCRATCH_SIZE) throw new Error("Croak: WASM scratch space exhausted");
    this.bump = next;
    return SCRATCH_BASE + ptr;
  }

  private putCString(s: string): number {
    if (s.includes("\0")) throw new Error("Croak: NUL byte in C string parameter");
    const bytes = croakTE.encode(s);
    const ptr = this.alloc(bytes.byteLength + 1);
    new Uint8Array(this.exports.memory.buffer, ptr, bytes.byteLength).set(bytes);
    new Uint8Array(this.exports.memory.buffer, ptr + bytes.byteLength, 1)[0] = 0;
    return ptr;
  }

  private copyFrom(ptr: number, len: number): Uint8Array {
    return new Uint8Array(this.exports.memory.buffer, ptr, len).slice();
  }

  encodeH3Request(req: CroakH3Request, windowBytes: number): CroakRequestEncoding {
    this.resetScratch();
    const pMethod = this.putCString(req.method.toUpperCase());
    const pScheme = this.putCString(req.scheme);
    const pAuthority = this.putCString(req.authority);
    const pPath = this.putCString(req.path || "/");

    const qpackCap = 8192;
    const pQpack = this.alloc(qpackCap);
    const qpackLen = this.exports.croak_qpack_request(
      pMethod,
      pScheme,
      pAuthority,
      pPath,
      pQpack,
      qpackCap,
    );
    if (qpackLen <= 1) throw new Error("Croak: croak_qpack_request failed");
    const qpackBlock = this.copyFrom(pQpack, qpackLen);
    if (qpackBlock[0] !== 0x00) throw new Error("Croak: invalid QPACK prefix");

    const h3Cap = 8192;
    const pH3 = this.alloc(h3Cap);
    const h3Len = this.exports.croak_h3_frame(H3_FRAME_HEADERS, pQpack, qpackLen, pH3, h3Cap);
    if (h3Len <= 0) throw new Error("Croak: croak_h3_frame failed");
    const h3Frame = this.copyFrom(pH3, h3Len);
    if (h3Frame[0] !== 0x01) throw new Error("Croak: invalid H3 HEADERS frame tag");

    const pVarint = this.alloc(16);
    const varintLen = this.exports.croak_quic_varint(BigInt(windowBytes), pVarint, 16);
    if (varintLen <= 0) throw new Error("Croak: croak_quic_varint failed");
    const windowVarint = this.copyFrom(pVarint, varintLen);

    this.statsData.qpackBlocks++;
    this.statsData.h3Frames++;
    this.statsData.varints++;
    this.statsData.lastQpackBlock = qpackBlock;
    this.statsData.lastH3Frame = h3Frame;
    this.statsData.creditWindowVarint = windowVarint;
    return { qpackBlock, h3Frame, windowVarint };
  }

  openMuxStream(): bigint {
    const id = this.exports.croak_mux_open();
    this.statsData.muxOpened++;
    return id;
  }

  takeMuxCredit(id: bigint, want: number): number {
    const wantN = Math.max(0, Math.floor(want));
    if (wantN === 0) return 0;
    const n = Number(this.exports.croak_mux_take_credit(id, BigInt(wantN)));
    if (n > 0) this.statsData.creditsTaken++;
    return n;
  }

  grantMuxCredit(id: bigint, bytes: number): boolean {
    const ok = this.exports.croak_mux_grant_credit(id, BigInt(Math.max(0, Math.floor(bytes)))) === 1;
    if (ok) this.statsData.creditsGranted++;
    return ok;
  }

  closeMuxStream(id: bigint): boolean {
    const ok = this.exports.croak_mux_close(id) === 1;
    if (ok) this.statsData.muxClosed++;
    return ok;
  }
}

export async function loadCroakCore(opts: CroakLoadOptions = {}): Promise<CroakCore> {
  let bytes = opts.wasmBytes;
  if (!bytes) {
    const inNode = typeof process !== "undefined" && Boolean(process.versions?.node);
    if (opts.wasmURL || !inNode) {
      const url = opts.wasmURL ?? new URL("./croak.wasm", import.meta.url).href;
      const res = await fetch(url);
      if (!res.ok) throw new Error(`Croak: failed to fetch ${url} (${res.status})`);
      bytes = new Uint8Array(await res.arrayBuffer());
    } else {
      const { readFileSync } = await import("node:fs");
      const { dirname, resolve } = await import("node:path");
      const { fileURLToPath } = await import("node:url");
      const here = dirname(fileURLToPath(import.meta.url));
      bytes = readFileSync(resolve(here, "../../dist/croak.wasm"));
    }
  }
  const { instance } = await WebAssembly.instantiate(bytes as BufferSource, {});
  return new CroakCore(instance.exports as unknown as CroakExports);
}
