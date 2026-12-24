
import { MAX_CHUNK } from "../frame.ts";
import { encodeWSFrame } from "./http.ts";

export const CACERT_SHA256 = "5b5269f4a47f06c55c6b6517c8b029dc75bc0ac78a8cb7c1897a37193e947dff";
export const CACERT_SIZE = 120438;
export const TLS_IO_CAP = 16384;

export type E2ETLSExports = {
  memory: WebAssembly.Memory;
  croak_tls_ctx_new: () => number;
  croak_tls_ctx_set_ca: (ctx: number, ptr: number, len: number) => number;
  croak_tls_ctx_set_verify: (ctx: number, mode: number) => number;
  croak_tls_ctx_free: (ctx: number) => void;
  croak_tls_conn_new: (ctx: number, hostPtr: number, hostLen: number, alpnPtr: number, alpnLen: number) => number;
  croak_tls_conn_free: (conn: number) => void;
  croak_tls_conn_in: (conn: number, ptr: number, len: number) => number;
  croak_tls_conn_out: (conn: number, outPtr: number, cap: number) => number;
  croak_tls_conn_step: (conn: number) => number;
  croak_tls_conn_write: (conn: number, ptr: number, len: number) => number;
  croak_tls_conn_read: (conn: number, outPtr: number, cap: number) => number;
  croak_tls_conn_error: (conn: number, outPtr: number, cap: number) => number;
  croak_tls_conn_peer_spki: (conn: number, outPtr: number, cap: number) => number;
  croak_scratch_alloc: (n: number) => number;
  croak_scratch_free: (ptr: number) => void;
};

const e2eTE = new TextEncoder();
const e2eTD = new TextDecoder();
const TLS_ERR_CAP = 4096;
const align16 = (n: number): number => (n + 15) & ~15;

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function sha256JS(data: Uint8Array): string {
  const h = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);
  const padded = new Uint8Array(((data.byteLength + 9 + 63) >> 6) << 6);
  padded.set(data);
  padded[data.byteLength] = 0x80;
  const dv = new DataView(padded.buffer);
  const bits = data.byteLength * 8;
  dv.setUint32(padded.byteLength - 8, Math.floor(bits / 0x100000000), false);
  dv.setUint32(padded.byteLength - 4, bits >>> 0, false);
  const w = new Uint32Array(64);
  for (let off = 0; off < padded.byteLength; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const x = w[i - 15], y = w[i - 2];
      w[i] = (w[i - 16]
        + (((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3))
        + w[i - 7]
        + (((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10))) >>> 0;
    }
    let [a, b, c, d, e, f, g, hh] = h;
    for (let i = 0; i < 64; i++) {
      const t1 = (hh + (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7)))
        + ((e & f) ^ (~e & g)) + SHA256_K[i] + w[i]) >>> 0;
      const t2 = ((((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10)))
        + ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
      hh = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    const acc = [a, b, c, d, e, f, g, hh];
    for (let i = 0; i < 8; i++) h[i] = (h[i] + acc[i]) >>> 0;
  }
  return Array.from(h, (v) => v.toString(16).padStart(8, "0")).join("");
}

export async function sha256Hex(data: Uint8Array): Promise<string> {
  const digest = globalThis.crypto?.subtle && await globalThis.crypto.subtle.digest("SHA-256", data);
  if (digest) return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
  return sha256JS(data);
}

export async function verifyCABundle(bytes: Uint8Array, expected: string | null = CACERT_SHA256): Promise<Uint8Array> {
  if (expected === null) return bytes;
  if (expected === CACERT_SHA256 && bytes.byteLength !== CACERT_SIZE) {
    throw new Error(`CroakE2E: CA bundle size mismatch (${bytes.byteLength} != ${CACERT_SIZE})`);
  }
  if (await sha256Hex(bytes) !== expected) throw new Error("CroakE2E: CA bundle SHA-256 pin mismatch");
  return bytes;
}

export class E2ETLSContext {
  readonly exports: E2ETLSExports;
  readonly handle: number;

  constructor(exports: E2ETLSExports, caPem: Uint8Array, verify: boolean) {
    this.exports = exports;
    this.handle = exports.croak_tls_ctx_new();
    if (!this.handle) throw new Error("CroakE2E: croak_tls_ctx_new failed");
    let ptr = 0;
    try {
      ptr = exports.croak_scratch_alloc(caPem.byteLength);
      if (!ptr) throw new Error("CroakE2E: WASM scratch space exhausted");
      new Uint8Array(exports.memory.buffer, ptr, caPem.byteLength).set(caPem);
      if (exports.croak_tls_ctx_set_ca(this.handle, ptr, caPem.byteLength) !== 1) {
        throw new Error("CroakE2E: croak_tls_ctx_set_ca failed");
      }
      if (!verify && exports.croak_tls_ctx_set_verify(this.handle, 0) !== 1) {
        throw new Error("CroakE2E: croak_tls_ctx_set_verify failed");
      }
    } catch (err) {
      if (ptr) exports.croak_scratch_free(ptr);
      exports.croak_tls_ctx_free(this.handle);
      throw err;
    }
    exports.croak_scratch_free(ptr);
  }

  free(): void {
    this.exports.croak_tls_ctx_free(this.handle);
  }
}

export class E2ETLSConnection {
  readonly handle: number;
  readonly host: string;
  readonly exports: E2ETLSExports;
  readonly ioPtr: number;
  hasOut = true;
  private readonly ctx: E2ETLSContext;
  private readonly scratchPtr: number;
  private freed = false;

  constructor(ctx: E2ETLSContext, host: string, alpn: string) {
    this.ctx = ctx;
    this.exports = ctx.exports;
    this.host = host;
    const hostBytes = e2eTE.encode(host);
    const alpnBytes = e2eTE.encode(alpn);
    const hpLen = align16(hostBytes.byteLength);
    const apLen = align16(alpnBytes.byteLength);
    const scratchPtr = ctx.exports.croak_scratch_alloc(hpLen + apLen + TLS_IO_CAP);
    if (!scratchPtr) throw new Error("CroakE2E: WASM scratch space exhausted");
    this.scratchPtr = scratchPtr;
    this.ioPtr = scratchPtr + hpLen + apLen;
    const mem = new Uint8Array(ctx.exports.memory.buffer);
    mem.set(hostBytes, scratchPtr);
    mem.set(alpnBytes, scratchPtr + hpLen);
    this.handle = ctx.exports.croak_tls_conn_new(
      ctx.handle, scratchPtr, hostBytes.byteLength, scratchPtr + hpLen, alpnBytes.byteLength,
    );
    if (!this.handle) {
      ctx.exports.croak_scratch_free(scratchPtr);
      throw new Error("CroakE2E: croak_tls_conn_new failed");
    }
  }

  free(): void {
    if (this.freed) return;
    this.freed = true;
    this.exports.croak_tls_conn_free(this.handle);
    this.exports.croak_scratch_free(this.scratchPtr);
  }

  error(): string {
    const n = this.exports.croak_tls_conn_error(this.handle, this.ioPtr, TLS_ERR_CAP);
    return n > 0 ? e2eTD.decode(new Uint8Array(this.exports.memory.buffer, this.ioPtr, n)) : "";
  }

  private fail(op: string, code: number): never {
    throw new Error(`CroakE2E: ${op} failed (${code}): ${this.error() || "TLS error"}`);
  }

  step(): number {
    this.hasOut = true;
    return this.exports.croak_tls_conn_step(this.handle);
  }

  feed(ciphertext: Uint8Array): void {
    if (!ciphertext.byteLength) return;
    this.hasOut = true;
    const mem = new Uint8Array(this.exports.memory.buffer);
    for (let off = 0; off < ciphertext.byteLength; ) {
      const n = Math.min(TLS_IO_CAP, ciphertext.byteLength - off);
      mem.set(ciphertext.subarray(off, off + n), this.ioPtr);
      if (this.exports.croak_tls_conn_in(this.handle, this.ioPtr, n) !== 1) {
        this.fail("croak_tls_conn_in", 0);
      }
      off += n;
    }
  }

  drainTo(dest: Uint8Array): number {
    const cap = Math.min(dest.byteLength, MAX_CHUNK);
    const mem = new Uint8Array(this.exports.memory.buffer);
    let total = 0;
    while (total < cap) {
      const n = this.exports.croak_tls_conn_out(
        this.handle, this.ioPtr, Math.min(TLS_IO_CAP, cap - total),
      );
      if (n <= 0) { this.hasOut = false; break; }
      dest.set(mem.subarray(this.ioPtr, this.ioPtr + n), total);
      total += n;
    }
    if (total === cap) this.hasOut = true;
    return total;
  }

  write(plaintext: Uint8Array): number {
    const n = Math.min(plaintext.byteLength, TLS_IO_CAP);
    if (n > 0) new Uint8Array(this.exports.memory.buffer, this.ioPtr, n).set(plaintext.subarray(0, n));
    const ret = this.exports.croak_tls_conn_write(this.handle, this.ioPtr, n);
    if (ret > 0) this.hasOut = true;
    return ret;
  }

  writeWSFrame(plaintext: Uint8Array, opcode: number, fin: boolean): number {
    const mem = new Uint8Array(this.exports.memory.buffer);
    const frame = encodeWSFrame(plaintext, opcode, true, fin, mem.subarray(this.ioPtr, this.ioPtr + TLS_IO_CAP));
    const ret = this.exports.croak_tls_conn_write(this.handle, this.ioPtr, frame.byteLength);
    if (ret > 0) this.hasOut = true;
    return ret;
  }

  read(): { data?: Uint8Array; eof: boolean } {
    const n = this.exports.croak_tls_conn_read(this.handle, this.ioPtr, TLS_IO_CAP);
    if (n > 0) return { data: new Uint8Array(this.exports.memory.buffer, this.ioPtr, n).slice(), eof: false };
    if (n === -1) return { eof: true };
    if (n === 0) return { eof: false };
    this.fail("croak_tls_conn_read", n);
  }

  peerSPKI(): Uint8Array {
    const n = this.exports.croak_tls_conn_peer_spki(this.handle, this.ioPtr, TLS_ERR_CAP);
    if (n <= 0) throw new Error("CroakE2E: croak_tls_conn_peer_spki failed");
    return new Uint8Array(this.exports.memory.buffer, this.ioPtr, n).slice();
  }
}
