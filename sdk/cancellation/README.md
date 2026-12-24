# Croak SDK, Unified Cancellation & Timeout Handling (v0.50.0-alpha)

Small, dependency-free TypeScript primitives that unify `AbortSignal` composition,
monotonic deadlines, and hierarchical cancellation across Croak's fetch, WebSocket,
WebTransport, and WASM transports. All public exports are re-exported from
[`index.ts`](./index.ts).

## MDN references (authoritative)

| Concept | MDN citation |
| --- | --- |
| `AbortController`, `signal`, `abort(reason)` | <https://developer.mozilla.org/en-US/docs/Web/API/AbortController> |
| `AbortController.abort()` | <https://developer.mozilla.org/en-US/docs/Web/API/AbortController/abort> |
| `AbortSignal`, `aborted`, `reason`, `abort` event, `throwIfAborted()` | <https://developer.mozilla.org/en-US/docs/Web/API/AbortSignal> |
| `AbortSignal.reason` | <https://developer.mozilla.org/en-US/docs/Web/API/AbortSignal/reason> |
| `AbortSignal.throwIfAborted()` | <https://developer.mozilla.org/en-US/docs/Web/API/AbortSignal/throwIfAborted> |
| `AbortSignal.abort()` / `any()` / `timeout()` | <https://developer.mozilla.org/en-US/docs/Web/API/AbortSignal/any_static> · <https://developer.mozilla.org/en-US/docs/Web/API/AbortSignal/timeout_static> |
| `DOMException` error names, `AbortError` ("The operation was aborted.", legacy code 20) and `TimeoutError` ("The operation timed out.", legacy code 23) | <https://developer.mozilla.org/en-US/docs/Web/API/DOMException#error_names> |
| Removing `abort` listeners when an operation finishes (`{ once: true }` alone is insufficient) | <https://developer.mozilla.org/en-US/docs/Web/API/AbortSignal#removing_the_abort_event_listener> |

Per MDN's AbortSignal docs, an abortable Promise API rejects with the signal's
`reason`, and for `fetch()` an abort without a custom reason rejects with a
`DOMException` named `AbortError`; `AbortSignal.timeout()` expires with
`TimeoutError`. This module preserves both shapes: `createAbortError()` produces
`new DOMException("The operation was aborted.", "AbortError")`,
`createTimeoutError()` produces `new DOMException("The operation timed out.", "TimeoutError")`,
and custom `abort(reason)` values are forwarded verbatim.

## Public API

### `Deadline` (monotonic clock)

`Deadline` anchors expiration to `performance.now()` (fallback `Date.now()`), so
wall-clock jumps cannot change a timeout. `expiresAt === Infinity` means no deadline.

```ts
Deadline.after(ms, clock?) // relative budget
Deadline.at(expiresAt, clock?) // absolute monotonic timestamp
Deadline.never(clock?) // non-expiring
deadline.remainingMs / expired // clamped >= 0
deadline.min(other) / shrink(ms) // intersection of budgets (earliest wins)
deadline.throwIfExpired(phase?)
await deadline.wait({ signal }) // resolves at expiry; rejects with abort reason
```

### `TimeoutPolicy`

```ts
type TimeoutPolicy = {
  connectTimeoutMs?: number;
  headTimeoutMs?: number;
  idleTimeoutMs?: number;
  totalTimeoutMs?: number;
};
```

`DEFAULT_TIMEOUT_POLICY` is `{ connect: 10_000, head: 15_000, idle: 30_000, total: 120_000 }` ms;
`Infinity` disables a single budget, and `resolveTimeoutPolicy()` merges/validates.
`policyDeadline(policy, phase, { clock, now, startedAt })` computes the phase
budget intersected with the total budget from `startedAt`. `CancelScope.resetIdle()`
re-arms a sliding `idleTimeoutMs` budget without exceeding `totalTimeoutMs`.

### `CancellationToken` and `linkAbortSignal`

```ts
const token = new CancellationToken({ signal, deadline, timeoutMs, phase, clock });
token.signal // AbortSignal for existing croak transports
token.aborted / reason / timeoutReached
token.addListener(fn) // returns unsubscribe
token.throwIfAborted()
token.cancel(reason?) // DOMException AbortError when reason omitted
token.rearm(deadline)
token.dispose() // clears timer/listeners without aborting
```

`linkAbortSignal(source, target, reason?)` composes an external `AbortSignal` into
an `AbortController` or `CancellationToken`. It forwards `source.reason` verbatim,
handles an already-aborted source synchronously, and returns an `unlink()` function
that removes listeners from **both** the source and the target (avoiding leaks on
long-lived global signals, per MDN's listener-cleanup guidance).

### `withTimeout`

```ts
await withTimeout(work, timeoutMs | Deadline | TimeoutPolicy, {
  signal, token, phase, message, onTimeout,
});
```

`work` may be a `Promise<T>` or a thunk `() => T | Promise<T>` (a thunk is not
started if the deadline is already expired or the signal already aborted). The
first of resolve, reject, abort, or timeout wins; `onTimeout` fires exactly once
only for timeout expiry. Timers and every `AbortSignal` listener are cleared in
all settle paths.

### `CancelScope` (hierarchical cancellation)

```ts
const root = new CancelScope({ signal, policy, timeoutMs, deadline, clock });
const child = root.child({ onCancel });
const grand = child.child();
const off = grand.onCancel((reason) => { /* release I/O */ });
root.cancel(createAbortError("user navigated")); // cascades to child + grand
child.dispose(); // detaches, releases listeners
root.dispose(); // cancels remaining descendants
```

Cancellation propagates down the tree with the originating reason. A scope created
under an already-canceled parent cancels immediately. `dispose()` detaches from the
parent and removes its signal listeners; a child disposed early does not receive
parent cancellation. `CancelScope` also supports `using` via `[Symbol.dispose]()`.

## Integration notes for Croak transports

`CroakTransport.request()` and `CroakQuicTransport.request()` accept
`signal: AbortSignal | undefined` and already throw `DOMException("The operation was aborted.", "AbortError")`.
Pass `scope.signal` / `token.signal` (or `withTimeout`'s `signal`) to those methods;
on `onTimeout` / `onCancel`, send `Op.Abort`, cancel the body reader, and call
`core.closeMuxStream(muxId)` so WASM byte-credit state is released.
`CroakQuicTransportOptions.connectTimeoutMs` (default 5000 ms) maps directly to a
`connectTimeoutMs` policy budget via `policyDeadline(policy, "connect")`.

## Tests

```powershell
node --experimental-strip-types --test --test-force-exit croak/sdk/cancellation/cancellation.test.ts
```

Covers nested cancel scopes, timeout firing, abort propagation, listener-leak
assertions on instrumented `AbortSignal`s, abort-vs-resolve races, and monotonic
deadline/policy arithmetic.
