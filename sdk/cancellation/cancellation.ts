
export type Clock = () => number;
export type TimeoutPhase = "connect" | "head" | "idle" | "total";

export const MAX_TIMER_MS = 2_147_483_647;

export const monotonicNow: Clock = () =>
  typeof performance !== "undefined" && typeof performance.now === "function"
    ? performance.now()
    : Date.now();

export function validateTimeoutMs(value: number, label = "timeoutMs"): number {
  if (typeof value !== "number" || Number.isNaN(value) || value < 0) {
    throw new RangeError(`${label} must be a non-negative number or Infinity`);
  }
  return value;
}

export function createAbortError(message = "The operation was aborted."): DOMException {
  return new DOMException(message, "AbortError");
}

export function createTimeoutError(phase?: string, message?: string): DOMException {
  const base = message ?? "The operation timed out.";
  return new DOMException(phase ? `${base} (${phase})` : base, "TimeoutError");
}

export function normalizeAbortReason(reason: unknown): unknown {
  return reason === undefined ? createAbortError() : reason;
}

export function isAbortError(err: unknown): boolean {
  return typeof err === "object" && err !== null && (err as { name?: unknown }).name === "AbortError";
}

export function isTimeoutError(err: unknown): boolean {
  return typeof err === "object" && err !== null && (err as { name?: unknown }).name === "TimeoutError";
}

export type TimeoutPolicy = {
  connectTimeoutMs?: number;
  headTimeoutMs?: number;
  idleTimeoutMs?: number;
  totalTimeoutMs?: number;
};

export const DEFAULT_TIMEOUT_POLICY: Readonly<Required<TimeoutPolicy>> = Object.freeze({
  connectTimeoutMs: 10_000,
  headTimeoutMs: 15_000,
  idleTimeoutMs: 30_000,
  totalTimeoutMs: 120_000,
});

export function resolveTimeoutPolicy(policy?: TimeoutPolicy): Required<TimeoutPolicy> {
  const merged: Required<TimeoutPolicy> = { ...DEFAULT_TIMEOUT_POLICY, ...policy };
  for (const key of Object.keys(merged) as (keyof Required<TimeoutPolicy>)[]) {
    validateTimeoutMs(merged[key], key);
  }
  return merged;
}

export type PolicyDeadlineOptions = {
  clock?: Clock;

  now?: number;

  startedAt?: number;
};

export function policyDeadline(
  policy: TimeoutPolicy,
  phase: TimeoutPhase,
  options: PolicyDeadlineOptions = {},
): Deadline {
  const clock = options.clock ?? monotonicNow;
  const now = options.now ?? clock();
  const startedAt = options.startedAt ?? now;
  const p = resolveTimeoutPolicy(policy);
  const totalEnd = startedAt + p.totalTimeoutMs;
  let end: number;
  switch (phase) {
    case "connect": end = now + p.connectTimeoutMs; break;
    case "head": end = now + p.headTimeoutMs; break;
    case "idle": end = now + p.idleTimeoutMs; break;
    case "total": end = totalEnd; break;
  }
  if (phase !== "total" && totalEnd < end) end = totalEnd;
  return Deadline.at(end, clock);
}

export class Deadline {
  readonly expiresAt: number;
  readonly clock: Clock;

  constructor(durationMs: number = Infinity, clock: Clock = monotonicNow, absolute = false) {
    this.clock = clock;
    const val = validateTimeoutMs(durationMs);
    this.expiresAt = !absolute && val !== Infinity ? clock() + val : val;
  }

  static never(clock?: Clock): Deadline {
    return new Deadline(Infinity, clock);
  }

  static after(durationMs: number, clock?: Clock): Deadline {
    return new Deadline(durationMs, clock);
  }

  static at(expiresAt: number, clock: Clock = monotonicNow): Deadline {
    return new Deadline(expiresAt, clock, true);
  }

  get remainingMs(): number {
    return this.expiresAt === Infinity ? Infinity : Math.max(0, this.expiresAt - this.clock());
  }

  get expired(): boolean {
    return this.expiresAt !== Infinity && this.clock() >= this.expiresAt;
  }

  min(other: Deadline): Deadline {
    return other.expiresAt < this.expiresAt ? other : this;
  }

  shrink(durationMs: number): Deadline {
    return this.min(Deadline.after(durationMs, this.clock));
  }

  throwIfExpired(phase?: string): void {
    if (this.expired) throw createTimeoutError(phase);
  }

  wait(options: { signal?: AbortSignal | null; phase?: string } = {}): Promise<void> {
    return withTimeout<void>(new Promise<void>(() => {}), this, {
      signal: options.signal,
      phase: options.phase,
    }).catch((err: unknown) => {
      if (isTimeoutError(err)) return undefined;
      throw err;
    });
  }
}

export function linkAbortSignal(
  source: AbortSignal | null | undefined,
  target: AbortController | CancellationToken,
  reason?: unknown,
): () => void {
  if (!source) return () => {};
  const forward = (): void => {
    const srcReason = source.reason;
    const finalReason = srcReason === undefined ? normalizeAbortReason(reason) : srcReason;
    if (target instanceof CancellationToken) target.cancel(finalReason);
    else target.abort(finalReason);
  };
  if (source.aborted) {
    forward();
    return () => {};
  }
  source.addEventListener("abort", forward, { once: true });
  const onTargetAbort = (): void => cleanup();
  target.signal.addEventListener("abort", onTargetAbort, { once: true });
  let cleaned = false;
  function cleanup(): void {
    if (cleaned) return;
    cleaned = true;
    source.removeEventListener("abort", forward);
    target.signal.removeEventListener("abort", onTargetAbort);
  }
  return cleanup;
}

export type CancellationTokenOptions = {
  signal?: AbortSignal | null;
  deadline?: Deadline;
  timeoutMs?: number;
  phase?: string;
  clock?: Clock;
};

export class CancellationToken {
  readonly controller: AbortController;
  deadline: Deadline;
  private readonly phase?: string;
  private readonly listeners = new Set<(reason: unknown) => void>();
  private unlinkExternal: (() => void) | undefined;
  private timer: ReturnType<typeof setTimeout> | undefined;
  private disposed = false;
  private timedOut = false;

  constructor(options: CancellationTokenOptions = {}) {
    this.controller = new AbortController();
    this.phase = options.phase;
    const clock = options.clock ?? options.deadline?.clock ?? monotonicNow;
    this.deadline = options.deadline ??
      (options.timeoutMs === undefined ? Deadline.never(clock) : Deadline.after(options.timeoutMs, clock));
    this.unlinkExternal = linkAbortSignal(options.signal, this);
    if (!this.aborted) this.arm();
  }

  get signal(): AbortSignal { return this.controller.signal; }
  get aborted(): boolean { return this.controller.signal.aborted; }
  get reason(): unknown { return this.controller.signal.reason; }
  get timeoutReached(): boolean { return this.timedOut; }

  addListener(listener: (reason: unknown) => void): () => void {
    if (this.disposed || this.aborted) {
      listener(this.reason);
      return () => {};
    }
    this.listeners.add(listener);
    return () => { this.listeners.delete(listener); };
  }

  throwIfAborted(): void {
    if (this.aborted) throw this.reason ?? createAbortError();
  }

  cancel(reason?: unknown): void {
    if (this.aborted) return;
    this.clearTimer();
    this.unlinkExternal?.();
    this.timedOut = isTimeoutError(reason);
    this.controller.abort(normalizeAbortReason(reason));
    const pending = [...this.listeners];
    this.listeners.clear();
    for (const fn of pending) {
      try { fn(this.reason); } catch {  }
    }
  }

  rearm(deadline: Deadline): void {
    if (this.aborted || this.disposed) return;
    this.clearTimer();
    this.deadline = deadline;
    this.arm();
  }

  dispose(): void {
    this.clearTimer();
    this.unlinkExternal?.();
    this.listeners.clear();
    this.disposed = true;
  }

  private clearTimer(): void {
    if (this.timer !== undefined) {
      clearTimeout(this.timer);
      this.timer = undefined;
    }
  }

  private arm(): void {
    if (this.aborted || this.disposed || this.deadline.expiresAt === Infinity) return;
    const rem = this.deadline.remainingMs;
    if (rem <= 0) {
      this.timedOut = true;
      this.cancel(createTimeoutError(this.phase));
      return;
    }
    this.timer = setTimeout(() => {
      this.timer = undefined;
      this.arm();
    }, Math.min(rem, MAX_TIMER_MS));
  }
}

export type WithTimeoutOptions = {

  signal?: AbortSignal | null;

  token?: { readonly signal: AbortSignal } | null;
  phase?: string;
  message?: string;

  onTimeout?: (reason: DOMException) => void;
};

function toDeadline(timeout: number | Deadline | TimeoutPolicy): Deadline {
  if (timeout instanceof Deadline) return timeout;
  if (typeof timeout === "number") return Deadline.after(timeout);
  const start = monotonicNow();
  const phases: TimeoutPhase[] = ["connect", "head", "idle", "total"];
  let d = Deadline.never();
  for (const phase of phases) {
    d = d.min(policyDeadline(timeout, phase, { now: start, startedAt: start }));
  }
  return d;
}

export function withTimeout<T>(
  work: Promise<T> | (() => T | Promise<T>),
  timeout: number | Deadline | TimeoutPolicy,
  options: WithTimeoutOptions = {},
): Promise<T> {
  const deadline = toDeadline(timeout);
  const controller = new AbortController();
  const unlinkSignal = linkAbortSignal(options.signal, controller);
  const unlinkToken = options.token ? linkAbortSignal(options.token.signal, controller) : () => {};
  const unlink = (): void => { unlinkSignal(); unlinkToken(); };

  if (controller.signal.aborted) {
    unlink();
    return Promise.reject(normalizeAbortReason(controller.signal.reason));
  }
  if (deadline.expired) {
    const reason = createTimeoutError(options.phase, options.message);
    controller.abort(reason);
    unlink();
    options.onTimeout?.(reason);
    return Promise.reject(reason);
  }

  return new Promise<T>((resolve, reject) => {
    let settled = false;
    let timedOut = false;
    let timer: ReturnType<typeof setTimeout> | undefined;

    const cleanup = (): void => {
      if (timer !== undefined) clearTimeout(timer);
      controller.signal.removeEventListener("abort", onAbort);
      unlink();
    };
    const settle = (done: () => void): void => {
      if (settled) return;
      settled = true;
      cleanup();
      done();
    };
    const onAbort = (): void => {
      const reason = normalizeAbortReason(controller.signal.reason);
      if (timedOut && reason instanceof DOMException && reason.name === "TimeoutError") {
        options.onTimeout?.(reason);
      }
      settle(() => reject(reason));
    };
    const arm = (): void => {
      if (settled || deadline.expiresAt === Infinity) return;
      const rem = deadline.remainingMs;
      if (rem <= 0) {
        timedOut = true;
        controller.abort(createTimeoutError(options.phase, options.message));
        return;
      }
      timer = setTimeout(arm, Math.min(rem, MAX_TIMER_MS));
    };

    controller.signal.addEventListener("abort", onAbort, { once: true });
    arm();

    let started: Promise<T>;
    try {
      started = Promise.resolve(typeof work === "function" ? work() : work);
    } catch (err) {
      settle(() => reject(err));
      return;
    }
    started.then(
      (value) => settle(() => resolve(value)),
      (err) => settle(() => reject(err)),
    );
  });
}
