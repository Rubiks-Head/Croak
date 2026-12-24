
import { MinimalWs } from "./ws.mjs";
import {
  Op, MAX_CHUNK, INITIAL_WINDOW, CREDIT_STEP,
  encodeFrame, decodeFrame, encodeJSON, decodeJSON,
  encodeCredit, decodeCredit,
} from "./cgt.mjs";

export class AbortError extends Error {
  constructor(message = "intentional abort") { super(message); this.name = "AbortError"; this.intentional = true; }
}
export class CgtError extends Error {
  constructor(message) { super(message); this.name = "CgtError"; }
}
export class TransportError extends Error {
  constructor(message) { super(message); this.name = "TransportError"; }
}
export class TimeoutError extends Error {
  constructor(message) { super(message); this.name = "TimeoutError"; }
}

const MAX_BODY = 2 << 20;

export class CgtConnection {
  constructor(url, label, counters = {}) {
    this.url = url;
    this.label = label;
    this.counters = counters;
    this.ws = null;
    this.nextId = 1;
    this.streams = new Map();
    this.closed = true;
    this.connectPromise = null;
    this.handshakeMs = 0;
    this.framesSent = 0;
    this.framesRecv = 0;
    this.creditFramesSent = 0;
    this.creditFramesRecv = 0;
  }

  connect(timeoutMs = 5000) {
    if (this.connectPromise) return this.connectPromise;
    const p = this.connectOnce(timeoutMs).finally(() => { this.connectPromise = null; });
    this.connectPromise = p;
    return p;
  }

  ensureConnected() {
    if (!this.closed) return Promise.resolve(this);
    return this.connect();
  }

  async connectOnce(timeoutMs) {
    if (this.ws) this.destroy();
    const ws = new MinimalWs(this.url);
    this.ws = ws;
    ws.on("message", (data) => {
      try { this.onMessage(data); }
      catch (e) { this.counters.protocolErrors = (this.counters.protocolErrors || 0) + 1; this.failAll(new CgtError(`frame decode: ${e.message}`)); }
    });
    ws.on("close", (info) => {
      this.closed = true;
      if (info.unexpected) this.counters.unexpectedCloses = (this.counters.unexpectedCloses || 0) + 1;
      this.failAll(new TransportError(`WS closed (${info.code} ${info.reason})`));
    });
    await ws.connect(timeoutMs);
    this.closed = false;
    this.handshakeMs = ws.handshakeMs;
    return this;
  }

  send(op, id, payload) {
    if (this.closed || !this.ws || this.ws.closing) return false;
    try {
      const ok = this.ws.sendBinary(encodeFrame(op, id, payload));
      if (ok) this.framesSent++;
      return ok;
    } catch {
      return false;
    }
  }

  onMessage(data) {
    const f = decodeFrame(data);
    this.framesRecv++;
    const s = this.streams.get(f.id);
    if (!s) return;
    switch (f.op) {
      case Op.Credit: {
        s.upCredits += decodeCredit(f.payload);
        s.creditFramesRecv++;
        this.creditFramesRecv++;
        if (s.creditWaiter) { const w = s.creditWaiter; s.creditWaiter = null; w(); }
        break;
      }
      case Op.HTTPHead: {
        try {
          s.head = decodeJSON(f.payload);
          s.headReceived = true;
          this.grantCredit(s);
        } catch (e) {
          s.settle(new CgtError(`bad HTTPHead JSON: ${e.message}`));
        }
        break;
      }
      case Op.Data: {
        if (s.bodyLen + f.payload.length <= MAX_BODY) {
          s.bodyParts.push(Buffer.from(f.payload));
          s.bodyLen += f.payload.length;
          s.dataFrames++;
        }
        this.grantCredit(s);
        break;
      }
      case Op.End: {
        s.settle(null, {
          status: s.head ? s.head.status : 0,
          statusText: s.head ? s.head.statusText : "",
          headers: s.head ? s.head.headers : [],
          bodyLength: s.bodyLen,
          body: Buffer.concat(s.bodyParts, s.bodyLen),
          elapsedMs: Date.now() - s.startedAt,
          creditFramesSent: s.creditFramesSent,
          creditFramesRecv: s.creditFramesRecv,
          dataFrames: s.dataFrames,
        });
        break;
      }
      case Op.Error:
      case Op.Abort: {
        let msg = f.op === Op.Abort ? "aborted" : "error";
        try { const j = decodeJSON(f.payload); if (j && j.message) msg = j.message; } catch {}
        s.settle(f.op === Op.Abort ? new AbortError(msg) : new CgtError(msg));
        break;
      }
      default:
        break;
    }
  }

  grantCredit(s) {
    const give = () => {
      if (s.settled || this.closed) return;
      if (this.send(Op.Credit, s.id, encodeCredit(CREDIT_STEP))) {
        s.creditFramesSent++;
        this.creditFramesSent++;
      }
    };
    if (s.creditDelayMs > 0) {
      const t = setTimeout(give, s.creditDelayMs);
      s.timers.add(t);
    } else {
      give();
    }
  }

  request({ method = "GET", url, headers = [], body = Buffer.alloc(0), timeoutMs = 8000, creditDelayMs = 0 }) {
    return new Promise((resolve, reject) => {
      if (this.closed) return reject(new TransportError("connection not established"));
      const id = this.nextId++ >>> 0;
      if (id === 0) this.nextId = 1;
      const s = {
        id, url, method, startedAt: Date.now(), upCredits: 0,
        head: null, headReceived: false, bodyParts: [], bodyLen: 0,
        dataFrames: 0, creditFramesSent: 0, creditFramesRecv: 0,
        creditWaiter: null, creditDelayMs, timers: new Set(), settled: false,
        settle: null,
      };
      const timer = setTimeout(() => s.settle(new TimeoutError(`request timeout after ${timeoutMs}ms`)), timeoutMs);
      s.timers.add(timer);
      s.settle = (err, result) => {
        if (s.settled) return;
        s.settled = true;
        for (const t of s.timers) clearTimeout(t);
        s.timers.clear();
        if (s.creditWaiter) { const w = s.creditWaiter; s.creditWaiter = null; w(); }
        this.streams.delete(id);
        if (err) reject(err); else resolve(result);
      };
      this.streams.set(id, s);

      const desc = encodeJSON({ method, url, headers });
      if (!this.send(Op.HTTPOpen, id, desc)) {
        s.settle(new TransportError("HTTPOpen send failed"));
        return;
      }
      this.sendBody(s, body, timeoutMs);
    });
  }

  async sendBody(s, body, timeoutMs) {
    const deadline = s.startedAt + timeoutMs;
    let off = 0;
    while (!s.settled && off < body.length) {
      if (s.upCredits <= 0) {
        const ok = await new Promise((resolve) => {
          if (s.settled) return resolve(false);
          const guard = setTimeout(() => {
            if (s.creditWaiter === waiter) s.creditWaiter = null;
            resolve(false);
          }, Math.max(1, Math.min(1000, deadline - Date.now())));
          s.timers.add(guard);
          const waiter = () => { clearTimeout(guard); s.timers.delete(guard); resolve(true); };
          s.creditWaiter = waiter;
        });
        if (!ok) break;
      }
      if (s.settled) return;
      const n = Math.min(s.upCredits, MAX_CHUNK, body.length - off);
      if (!n) continue;
      s.upCredits -= n;
      if (!this.send(Op.Data, s.id, body.subarray(off, off + n))) return;
      off += n;
    }
    if (!s.settled) this.send(Op.End, s.id);
  }

  abort(id) {
    const s = this.streams.get(id);
    if (!s || s.settled) return false;
    this.send(Op.Abort, id);
    s.settle(new AbortError("intentional abort"));
    return true;
  }

  activeStreams() {
    return [...this.streams.values()].filter((s) => !s.settled)
      .map((s) => ({ id: s.id, url: s.url, elapsedMs: Date.now() - s.startedAt }));
  }

  failAll(err) {
    for (const s of [...this.streams.values()]) s.settle(err);
  }

  close() {
    if (!this.ws) return;
    this.ws.close();
    this.closed = true;
    this.failAll(new TransportError("client closing"));
  }

  destroy() {
    if (this.ws) this.ws.destroy();
    this.closed = true;
    this.failAll(new TransportError("client destroyed"));
  }
}

export { Op, MAX_CHUNK, INITIAL_WINDOW, CREDIT_STEP };
