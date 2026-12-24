
import {
  CancellationToken,
  Deadline,
  createAbortError,
  linkAbortSignal,
  monotonicNow,
  policyDeadline,
  type Clock,
  type TimeoutPhase,
  type TimeoutPolicy,
} from "./cancellation.ts";

export type CancelScopeOptions = {
  parent?: CancelScope | null;
  signal?: AbortSignal | null;
  deadline?: Deadline;
  timeoutMs?: number;
  policy?: TimeoutPolicy;
  phase?: TimeoutPhase;
  clock?: Clock;
  onCancel?: (reason: unknown) => void;
};

export class CancelScope {
  readonly parent: CancelScope | null;
  readonly deadline: Deadline;
  readonly policy?: TimeoutPolicy;
  private readonly token: CancellationToken;
  private readonly children = new Set<CancelScope>();
  private readonly hooks = new Set<(reason: unknown) => void>();
  private detachFromParent: () => void = () => {};
  private unlinkSignal: () => void = () => {};
  private disposed = false;

  constructor(options: CancelScopeOptions = {}) {
    this.parent = options.parent ?? null;
    this.policy = options.policy;
    const clock = options.clock ?? options.deadline?.clock ?? this.parent?.deadline.clock ?? monotonicNow;
    this.deadline = options.deadline ??
      (options.timeoutMs !== undefined ? Deadline.after(options.timeoutMs, clock)
        : options.policy ? policyDeadline(options.policy, options.phase ?? "total", { clock })
          : Deadline.never(clock));
    this.token = new CancellationToken({ deadline: this.deadline, phase: options.phase, clock });
    this.token.addListener((reason) => {
      const pending = [...this.hooks];
      this.hooks.clear();
      for (const hook of pending) {
        try { hook(reason); } catch {  }
      }
    });
    if (this.parent) this.detachFromParent = this.parent.attach(this);
    this.unlinkSignal = linkAbortSignal(options.signal, this.token);
    if (options.onCancel) this.hooks.add(options.onCancel);
    if (this.aborted) {

      const pending = [...this.hooks];
      this.hooks.clear();
      for (const hook of pending) {
        try { hook(this.reason); } catch {}
      }
    }
  }

  get signal(): AbortSignal { return this.token.signal; }
  get aborted(): boolean { return this.token.aborted; }
  get reason(): unknown { return this.token.reason; }
  get timeoutReached(): boolean { return this.token.timeoutReached; }

  get childCount(): number { return this.children.size; }

  child(options: Omit<CancelScopeOptions, "parent"> = {}): CancelScope {
    return new CancelScope({ ...options, parent: this });
  }

  onCancel(hook: (reason: unknown) => void): () => void {
    if (this.aborted) {
      hook(this.reason);
      return () => {};
    }
    if (this.disposed) return () => {};
    this.hooks.add(hook);
    return () => { this.hooks.delete(hook); };
  }

  cancel(reason?: unknown): void {
    if (this.disposed) return;
    this.token.cancel(reason);
    const pending = [...this.children];
    this.children.clear();
    for (const child of pending) child.cancel(this.reason);
    this.detachFromParent();
    this.unlinkSignal();
  }

  throwIfAborted(): void {
    this.token.throwIfAborted();
  }

  resetIdle(options: PolicyDeadlineOptionsLike = {}): void {
    const policy = options.policy ?? this.policy;
    if (!policy || policy.idleTimeoutMs === undefined) return;
    const clock = this.deadline.clock;
    const start = options.startedAt ?? clock();
    const idle = policyDeadline(policy, "idle", { clock, startedAt: start });
    this.token.rearm(idle);
  }

  dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    const pending = [...this.children];
    this.children.clear();
    for (const child of pending) {
      child.cancel(createAbortError("Parent CancelScope disposed."));
    }
    this.token.dispose();
    this.detachFromParent();
    this.unlinkSignal();
    this.hooks.clear();
  }

  [Symbol.dispose](): void {
    this.dispose();
  }

  private attach(child: CancelScope): () => void {
    if (this.disposed || this.aborted) {
      child.cancel(this.reason ?? createAbortError());
      return () => {};
    }
    this.children.add(child);
    const unlink = linkAbortSignal(this.token.signal, child.token);
    return () => {
      this.children.delete(child);
      unlink();
    };
  }
}

type PolicyDeadlineOptionsLike = {
  policy?: TimeoutPolicy;
  startedAt?: number;
};
