
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  CancellationToken,
  CancelScope,
  Deadline,
  createAbortError,
  createTimeoutError,
  isAbortError,
  isTimeoutError,
  linkAbortSignal,
  policyDeadline,
  resolveTimeoutPolicy,
  withTimeout,
  type TimeoutPolicy,
} from "./index.ts";

function fakeClock(start = 1_000) {
  let t = start;
  return {
    clock: () => t,
    advance: (ms: number) => { t += ms; },
    get now() { return t; },
  };
}

function trackListeners(controller: AbortController) {
  const signal = controller.signal;
  let active = 0;
  const origAdd = signal.addEventListener.bind(signal);
  const origRemove = signal.removeEventListener.bind(signal);
  signal.addEventListener = ((type: string, listener: EventListenerOrEventListenerObject, options?: unknown) => {
    active++;
    return origAdd(type, listener, options as AddEventListenerOptions | boolean);
  }) as typeof signal.addEventListener;
  signal.removeEventListener = ((type: string, listener: EventListenerOrEventListenerObject, options?: unknown) => {
    active--;
    return origRemove(type, listener, options as EventListenerOptions | boolean);
  }) as typeof signal.removeEventListener;
  return { get active() { return active; } };
}

describe("Deadline arithmetic", () => {
  it("uses a monotonic clock for after/remainingMs/expired", () => {
    const fc = fakeClock();
    const d = Deadline.after(500, fc.clock);
    assert.equal(d.expiresAt, 1_500);
    assert.equal(d.remainingMs, 500);
    assert.equal(d.expired, false);
    fc.advance(499);
    assert.equal(d.remainingMs, 1);
    assert.equal(d.expired, false);
    fc.advance(1);
    assert.equal(d.remainingMs, 0);
    assert.equal(d.expired, true);
    assert.throws(() => d.throwIfExpired("head"), (err: unknown) =>
      isTimeoutError(err) && (err as DOMException).message.includes("head"));
  });

  it("never expires when duration is Infinity", () => {
    const fc = fakeClock();
    const d = Deadline.never(fc.clock);
    fc.advance(1e9);
    assert.equal(d.expiresAt, Infinity);
    assert.equal(d.remainingMs, Infinity);
    assert.equal(d.expired, false);
  });

  it("min and shrink intersect budgets", () => {
    const fc = fakeClock();
    const outer = Deadline.after(1_000, fc.clock);
    const inner = Deadline.after(200, fc.clock);
    assert.equal(outer.min(inner), inner);
    assert.equal(inner.min(outer), inner);
    assert.equal(outer.shrink(200).expiresAt, inner.expiresAt);
    assert.equal(outer.shrink(5_000), outer);
    fc.advance(1_200);
    assert.equal(outer.min(inner).expired, true);
  });

  it("at() builds an absolute monotonic deadline and validates inputs", () => {
    const fc = fakeClock(42);
    const d = Deadline.at(100, fc.clock);
    assert.equal(d.expiresAt, 100);
    assert.equal(d.remainingMs, 58);
    assert.throws(() => Deadline.after(-1, fc.clock), RangeError);
    assert.throws(() => Deadline.after(Number.NaN, fc.clock), RangeError);
    assert.throws(() => Deadline.at(-1, fc.clock), RangeError);
  });

  it("policyDeadline caps per-phase budgets with totalTimeoutMs", () => {
    const fc = fakeClock();
    const policy: TimeoutPolicy = {
      connectTimeoutMs: 100,
      headTimeoutMs: 250,
      idleTimeoutMs: 400,
      totalTimeoutMs: 500,
    };
    assert.equal(policyDeadline(policy, "connect", { clock: fc.clock }).expiresAt, 1_100);
    assert.equal(policyDeadline(policy, "head", { clock: fc.clock, now: 1_100 }).expiresAt, 1_350);
    assert.equal(policyDeadline(policy, "idle", { clock: fc.clock, now: 1_200, startedAt: 1_000 }).expiresAt, 1_500);
    assert.equal(policyDeadline(policy, "total", { clock: fc.clock, startedAt: 1_000 }).expiresAt, 1_500);

    const tight: TimeoutPolicy = { connectTimeoutMs: 2_000, totalTimeoutMs: 300 };
    assert.equal(policyDeadline(tight, "connect", { clock: fc.clock }).expiresAt, 1_300);
    assert.deepEqual(resolveTimeoutPolicy({ idleTimeoutMs: Infinity }).idleTimeoutMs, Infinity);
    assert.throws(() => resolveTimeoutPolicy({ headTimeoutMs: -5 }), RangeError);
  });
});

describe("CancelScope hierarchy", () => {
  it("propagates cancellation to nested children with the original reason", () => {
    const root = new CancelScope();
    const child = root.child();
    const grandchild = child.child();
    const seen: unknown[] = [];
    root.onCancel((r) => seen.push(["root", r]));
    child.onCancel((r) => seen.push(["child", r]));
    grandchild.onCancel((r) => seen.push(["grandchild", r]));
    assert.equal(root.childCount, 1);
    assert.equal(child.childCount, 1);

    const reason = new Error("upstream closed");
    root.cancel(reason);
    assert.equal(root.aborted, true);
    assert.equal(child.aborted, true);
    assert.equal(grandchild.aborted, true);
    assert.equal(root.reason, reason);
    assert.equal(child.reason, reason);
    assert.equal(grandchild.reason, reason);
    assert.equal(seen.length, 3);
    assert.equal(root.childCount, 0);
    assert.equal(child.childCount, 0);
    root.dispose(); child.dispose(); grandchild.dispose();
  });

  it("disposing a child detaches it without affecting parent or siblings", () => {
    const parent = new CancelScope();
    const a = parent.child();
    const b = parent.child();
    a.dispose();
    assert.equal(parent.childCount, 1);
    assert.equal(a.aborted, false);
    parent.cancel(createAbortError("parent done"));
    assert.equal(b.aborted, true);
    assert.equal(a.aborted, false, "disposed child must not receive parent cancellation");
    parent.dispose(); b.dispose();
  });

  it("disposing a parent cancels remaining children", () => {
    const root = new CancelScope();
    const child = root.child();
    let childReason: unknown;
    child.onCancel((r) => { childReason = r; });
    root.dispose();
    assert.equal(child.aborted, true);
    assert.equal(root.childCount, 0);
    assert.ok(isAbortError(childReason));
    child.dispose();
  });

  it("immediately cancels children created under an already-canceled scope", () => {
    const root = new CancelScope();
    root.cancel(createAbortError("early"));
    let fired = 0;
    const child = root.child({ onCancel: () => { fired++; } });
    assert.equal(child.aborted, true);
    assert.equal(fired, 1);
    assert.equal(isAbortError(child.reason), true);
    child.dispose(); root.dispose();
  });

  it("fires onCancel hooks once and supports unsubscribing", () => {
    const scope = new CancelScope();
    let count = 0;
    const off = scope.onCancel(() => { count++; });
    off();
    scope.onCancel(() => { count++; });
    scope.cancel();
    scope.cancel();
    assert.equal(count, 1);
    scope.dispose();
  });

  it("timeout fires TimeoutError and propagates through the hierarchy", async () => {
    const root = new CancelScope({ timeoutMs: 20 });
    const child = root.child();
    const err = await withTimeout(
      () => new Promise<never>(() => {}),
      200,
      { token: root },
    ).catch((e: unknown) => e);
    assert.equal(isTimeoutError(err), true);
    assert.equal(root.timeoutReached, true);
    assert.equal(child.timeoutReached, true);
    assert.equal(child.aborted, true);
    root.dispose(); child.dispose();
  });

  it("resetIdle extends an idle budget but stays capped by total", async () => {
    const fc = fakeClock();
    const policy: TimeoutPolicy = { idleTimeoutMs: 50, totalTimeoutMs: 100 };
    const scope = new CancelScope({ policy, clock: fc.clock });
    fc.advance(40);
    scope.resetIdle();
    assert.equal(scope.deadline.expiresAt <= 1_100, true);
    assert.equal(scope.aborted, false);
    scope.dispose();
  });
});

describe("linkAbortSignal and CancellationToken", () => {
  it("forwards MDN AbortError and custom reason", () => {
    const src = new AbortController();
    const dst = new AbortController();
    const unlink = linkAbortSignal(src.signal, dst);
    src.abort();
    assert.equal(dst.signal.aborted, true);
    assert.equal(isAbortError(dst.signal.reason), true);
    assert.equal((dst.signal.reason as DOMException).name, "AbortError");
    unlink();
  });

  it("forwards custom abort reason verbatim", () => {
    const src = new AbortController();
    const token = new CancellationToken();
    const custom = new Error("cancelled by caller");
    linkAbortSignal(src.signal, token);
    src.abort(custom);
    assert.equal(token.aborted, true);
    assert.equal(token.reason, custom);
    token.dispose();
  });

  it("cancels target immediately when source is already aborted", () => {
    const src = new AbortController();
    src.abort(createAbortError("pre-aborted"));
    const token = new CancellationToken({ signal: src.signal });
    assert.equal(token.aborted, true);
    assert.equal(isAbortError(token.reason), true);
    token.dispose();
  });

  it("unlink stops later abort propagation", () => {
    const src = new AbortController();
    const dst = new AbortController();
    const unlink = linkAbortSignal(src.signal, dst);
    unlink();
    src.abort();
    assert.equal(dst.signal.aborted, false);
  });

  it("invokes token listeners once and clears them on cancel", () => {
    const token = new CancellationToken();
    let calls = 0;
    const off = token.addListener(() => { calls++; });
    const reason = createAbortError("stop");
    token.cancel(reason);
    token.cancel(reason);
    assert.equal(calls, 1);
    assert.equal(token.reason, reason);
    off();
    assert.throws(() => token.throwIfAborted(), (e: unknown) => e === reason);
  });

  it("error factories match MDN DOMException AbortError/TimeoutError names", () => {
    const abort = createAbortError();
    const timeout = createTimeoutError("connect");
    assert.ok(abort instanceof DOMException);
    assert.equal(abort.name, "AbortError");
    assert.equal(abort.message, "The operation was aborted.");
    assert.ok(timeout instanceof DOMException);
    assert.equal(timeout.name, "TimeoutError");
    assert.equal(timeout.message, "The operation timed out. (connect)");
    assert.equal(isAbortError(abort), true);
    assert.equal(isTimeoutError(timeout), true);
  });

  it("dispose releases timers without aborting", async () => {
    const token = new CancellationToken({ timeoutMs: 15 });
    token.dispose();
    await new Promise<void>((r) => setTimeout(r, 30));
    assert.equal(token.aborted, false);
  });
});

describe("withTimeout", () => {
  it("resolves when the operation completes before the deadline", async () => {
    const value = await withTimeout(Promise.resolve(42), 100);
    assert.equal(value, 42);
  });

  it("rejects with TimeoutError and calls onTimeout once", async () => {
    let hooks = 0;
    const err = await withTimeout(
      () => new Promise<never>(() => {}),
      15,
      { phase: "connect", onTimeout: () => { hooks++; } },
    ).catch((e: unknown) => e);
    assert.equal(isTimeoutError(err), true);
    assert.ok((err as DOMException).message.includes("connect"));
    assert.equal(hooks, 1);
    await new Promise<void>((r) => setTimeout(r, 25));
    assert.equal(hooks, 1, "onTimeout must not fire again after settle");
  });

  it("does not start a thunk when the deadline is already expired", async () => {
    const fc = fakeClock();
    const expired = Deadline.after(0, fc.clock);
    let started = false;
    let hooks = 0;
    const err = await withTimeout(() => { started = true; return Promise.resolve(1); }, expired,
      { onTimeout: () => { hooks++; } }).catch((e: unknown) => e);
    assert.equal(started, false);
    assert.equal(isTimeoutError(err), true);
    assert.equal(hooks, 1);
  });

  it("composes an external AbortSignal and rejects with AbortError", async () => {
    const ac = new AbortController();
    let hooks = 0;
    const p = withTimeout(() => new Promise<never>(() => {}), 1_000, {
      signal: ac.signal,
      onTimeout: () => { hooks++; },
    });
    ac.abort();
    const err = await p.catch((e: unknown) => e);
    assert.equal(isAbortError(err), true);
    assert.equal(hooks, 0);
  });

  it("race: abort wins over an in-flight operation", async () => {
    const ac = new AbortController();
    let resolveWork!: (v: string) => void;
    const work = new Promise<string>((r) => { resolveWork = r; });
    let settled = 0;
    const p = withTimeout(work, 1_000, { signal: ac.signal }).finally(() => { settled++; });
    ac.abort(createAbortError("client closed"));
    const err = await p.catch((e: unknown) => e);
    assert.equal(isAbortError(err), true);
    assert.equal(settled, 1);
    resolveWork("late");
    assert.equal(await work, "late", "late resolution must not cause unhandled rejection");
  });

  it("race: resolve wins and a later abort has no effect", async () => {
    const ac = new AbortController();
    const result = await withTimeout(Promise.resolve("ok"), 1_000, { signal: ac.signal });
    assert.equal(result, "ok");
    ac.abort();
    assert.equal(ac.signal.aborted, true);
  });

  it("Deadline.wait resolves at expiry and rejects on abort", async () => {
    await Deadline.after(10).wait();
    const ac = new AbortController();
    const pending = Deadline.never().wait({ signal: ac.signal });
    ac.abort(createAbortError("stop waiting"));
    const err = await pending.catch((e: unknown) => e);
    assert.equal(isAbortError(err), true);
  });
});

describe("listener leak checks", () => {
  it("nested scopes leave zero listeners on parent and external signals", () => {
    const parentAC = new AbortController();
    const externalAC = new AbortController();
    const parentTrack = trackListeners(parentAC);
    const externalTrack = trackListeners(externalAC);
    const root = new CancelScope({ signal: parentAC.signal });
    assert.equal(parentTrack.active, 1);
    for (let i = 0; i < 20; i++) {
      const child = root.child({ signal: externalAC.signal });
      const grand = child.child();
      grand.dispose();
      child.dispose();
    }
    assert.equal(root.childCount, 0);
    assert.equal(externalTrack.active, 0);
    root.dispose();
    assert.equal(parentTrack.active, 0);
  });

  it("withTimeout cleans up listeners on resolve, reject and abort", async () => {
    const ac = new AbortController();
    const track = trackListeners(ac);
    await withTimeout(Promise.resolve(1), 100, { signal: ac.signal });
    assert.equal(track.active, 0);
    await withTimeout(Promise.reject(new Error("boom")), 100, { signal: ac.signal }).catch(() => {});
    assert.equal(track.active, 0);
    const pending = withTimeout(() => new Promise<never>(() => {}), 100, { signal: ac.signal });
    assert.equal(track.active, 1);
    ac.abort();
    await pending.catch(() => {});
    assert.equal(track.active, 0);
  });
});
