
import { MAX_CHUNK } from "../../frame.ts";

export const TUNNEL_SHARED_IN = new Uint8Array(MAX_CHUNK);
export const TUNNEL_SHARED_OUT = new Uint8Array(MAX_CHUNK);
export const TUNNEL_CREDIT_BATCH = 2 * MAX_CHUNK;

export type TunnelDesc = { host: string; port: number };

export type TunnelEvent =
  | { type: "opened" }
  | { type: "credit"; remaining: number; absolute: boolean }
  | { type: "data"; payload: Uint8Array }
  | { type: "error"; error: Error }
  | { type: "end" };

export type TunnelHooks = {
  sendData: (id: number, payload: Uint8Array) => void;
  sendClose: (id: number, reason: number) => void;
  sendCredit?: (id: number, amount: number) => void;
};

export type Tunnel = {
  readonly id: number;
  readonly ready: Promise<void>;
  credits: number;
  open(desc: TunnelDesc): void;
  nextCiphertext(): Promise<Uint8Array | null>;
  outBuffer(): Uint8Array;
  sendBuffered(buf: Uint8Array, len: number): Promise<void> | null;
  fail(err: Error): void;
  abort(): void;
};

export function abortError(): DOMException {
  return new DOMException("The operation was aborted.", "AbortError");
}

export class TunnelCore implements Tunnel {
  credits = 0;
  readonly ready: Promise<void>;
  private opened = false;
  private closed = false;
  private failure: Error | null = null;
  private consumed = 0;
  private cipherQueue: Uint8Array[] = [];
  private pending: Uint8Array | null = null;
  private pendingOff = 0;
  private creditWaiters: (() => void)[] = [];
  private dataWaiter: (() => void) | null = null;
  private settleOpen: (() => void) | null = null;
  private rejectOpen: (err: Error) => void = () => {};
  readonly id: number;
  private readonly hooks: TunnelHooks;
  private readonly closeReason: number;
  private readonly creditMode: "bytes" | "packets";
  private readonly creditChunk: number;
  private readonly creditBatch: number;

  constructor(id: number, hooks: TunnelHooks, closeReason: number,
    creditMode: "bytes" | "packets" = "bytes", creditChunk = MAX_CHUNK, creditBatch = TUNNEL_CREDIT_BATCH) {
    this.id = id;
    this.hooks = hooks;
    this.closeReason = closeReason;
    this.creditMode = creditMode;
    this.creditChunk = creditChunk;
    this.creditBatch = creditBatch;
    this.ready = new Promise<void>((resolve, reject) => {
      this.settleOpen = resolve;
      this.rejectOpen = reject;
    });
  }

  onEvent(ev: TunnelEvent): void {
    switch (ev.type) {
      case "opened":
        if (this.opened) return;
        this.opened = true;
        this.settleOpen?.();
        this.settleOpen = null;
        break;
      case "credit":
        if (ev.absolute) this.credits = Math.max(0, ev.remaining);
        else this.credits += ev.remaining;
        for (const w of this.creditWaiters.splice(0)) w();
        break;
      case "data":
        this.cipherQueue.push(ev.payload);
        const w = this.dataWaiter;
        this.dataWaiter = null;
        w?.();
        break;
      case "error":
        this.fail(ev.error);
        break;
      case "end":
        this.closed = true;
        const dw = this.dataWaiter;
        this.dataWaiter = null;
        dw?.();
        break;
    }
  }

  fail(err: Error): void {
    if (this.failure) return;
    this.failure = err;
    this.closed = true;
    this.rejectOpen(err);
    for (const w of this.creditWaiters.splice(0)) w();
    const dw = this.dataWaiter;
    this.dataWaiter = null;
    dw?.();
  }

  abort(): void {
    if (!this.closed && !this.failure) this.hooks.sendClose(this.id, this.closeReason);
    this.fail(abortError());
  }

  async nextCiphertext(): Promise<Uint8Array | null> {
    for (;;) {
      if (this.failure) throw this.failure;
      const first = this.cipherQueue.shift();
      if (first) {
        let out = first;
        if (first.byteLength < MAX_CHUNK && this.cipherQueue.length > 0) {
          let len = first.byteLength;
          TUNNEL_SHARED_IN.set(first);
          while (this.cipherQueue.length > 0 && len < MAX_CHUNK) {
            const c = this.cipherQueue[0];
            const n = Math.min(c.byteLength, MAX_CHUNK - len);
            TUNNEL_SHARED_IN.set(c.subarray(0, n), len);
            len += n;
            if (n < c.byteLength) { this.cipherQueue[0] = c.subarray(n); break; }
            this.cipherQueue.shift();
          }
          out = TUNNEL_SHARED_IN.subarray(0, len);
        }
        this.consumed += out.byteLength;
        if (this.hooks.sendCredit && this.consumed >= this.creditBatch) {
          this.hooks.sendCredit(this.id, this.consumed);
          this.consumed = 0;
        }
        return out;
      }
      if (this.closed) return null;
      await new Promise<void>((resolve) => { this.dataWaiter = resolve; });
    }
  }

  outBuffer(): Uint8Array {
    return TUNNEL_SHARED_OUT;
  }

  sendBuffered(buf: Uint8Array, len: number): Promise<void> | null {
    if (this.pending) {
      const copy = buf.slice(0, len);
      return this.drainPending().then(() => this.sendBuffered(copy, copy.byteLength));
    }
    let off = 0;
    while (off < len && this.credits > 0 && !this.failure) {
      const n = this.creditMode === "packets"
        ? Math.min(this.creditChunk, len - off)
        : Math.min(this.credits, MAX_CHUNK, len - off);
      this.credits -= this.creditMode === "packets" ? 1 : n;
      this.hooks.sendData(this.id, buf.subarray(off, off + n));
      off += n;
    }
    if (this.failure) return Promise.reject(this.failure);
    if (off < len) {
      this.pending = buf.slice(off, len);
      this.pendingOff = 0;
      return this.drainPending();
    }
    return null;
  }

  private async drainPending(): Promise<void> {
    while (this.pending !== null) {
      while (this.credits <= 0 && !this.failure) {
        await new Promise<void>((resolve) => this.creditWaiters.push(resolve));
      }
      if (this.failure) throw this.failure;
      const p = this.pending;
      const n = this.creditMode === "packets"
        ? Math.min(this.creditChunk, p.byteLength - this.pendingOff)
        : Math.min(this.credits, MAX_CHUNK, p.byteLength - this.pendingOff);
      this.credits -= this.creditMode === "packets" ? 1 : n;
      this.hooks.sendData(this.id, p.subarray(this.pendingOff, this.pendingOff + n));
      this.pendingOff += n;
      if (this.pendingOff >= p.byteLength) { this.pending = null; this.pendingOff = 0; }
    }
  }
}
