
import type { RawHeaders, TransferrableResponse } from "../../../browser/frame.ts";
import { bodyFromTransport } from "./body.ts";
import { CroakHeaders } from "./headers.ts";
import { normalizeMethod, CroakRequest, type CroakRequestInit } from "./request.ts";
import { CroakResponse } from "./response.ts";

const MAX_REDIRECTS = 20;
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const NULL_BODY_STATUSES = new Set([101, 103, 204, 205, 304]);
const BODY_HEADERS_TO_STRIP = ["content-encoding", "content-language", "content-location", "content-type"];

export interface CroakFetchTransport {
  init?: () => Promise<void>;
  request: (
    remote: URL,
    method: string,
    body: BodyInit | null,
    headers: RawHeaders,
    signal: AbortSignal | undefined,
  ) => Promise<TransferrableResponse>;
  close?: () => void;
}

export type CroakFetchInit = CroakRequestInit & {

  transport?: CroakFetchTransport;

  timeoutMs?: number;

  maxRedirects?: number;
};

export type CroakFetchOptions = {
  transport?: CroakFetchTransport;
  maxRedirects?: number;
};

export function abortErrorFrom(signal: AbortSignal): DOMException {
  const reason = signal.reason;
  if (reason instanceof DOMException) return reason;
  return new DOMException(
    reason instanceof Error ? reason.message : "The operation was aborted.",
    "AbortError",
  );
}

function combineSignals(
  external: AbortSignal | null | undefined,
  timeoutMs: number | undefined,
): { signal: AbortSignal; cleanup: () => void } {
  const signals: AbortSignal[] = [];
  if (external) signals.push(external);
  if (timeoutMs !== undefined) {
    if (!Number.isFinite(timeoutMs) || timeoutMs < 0) {
      throw new RangeError("CroakFetch: timeoutMs must be a non-negative finite number");
    }
    signals.push(AbortSignal.timeout(timeoutMs));
  }
  if (signals.length === 0) return { signal: new AbortController().signal, cleanup: () => {} };
  if (signals.length === 1) return { signal: signals[0], cleanup: () => {} };
  if (typeof AbortSignal.any === "function") {
    return { signal: AbortSignal.any(signals), cleanup: () => {} };
  }
  const controller = new AbortController();
  const onAbort = (s: AbortSignal) => () => {
    if (!controller.signal.aborted) controller.abort(s.reason);
  };
  const listeners = signals.map((s) => {
    const fn = onAbort(s);
    s.addEventListener("abort", fn, { once: true });
    return { s, fn };
  });
  return {
    signal: controller.signal,
    cleanup: () => { for (const { s, fn } of listeners) s.removeEventListener("abort", fn); },
  };
}

function withAbort<T>(promise: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) return Promise.reject(abortErrorFrom(signal));
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(abortErrorFrom(signal));
    signal.addEventListener("abort", onAbort, { once: true });
    promise.then(
      (value) => { signal.removeEventListener("abort", onAbort); resolve(value); },
      (err) => { signal.removeEventListener("abort", onAbort); reject(err); },
    );
  });
}

function guardBody(
  stream: ReadableStream<Uint8Array> | null,
  signal: AbortSignal,
): ReadableStream<Uint8Array> | null {
  if (!stream) return null;
  const reader = stream.getReader();
  let cleaned = false;
  const cleanup = () => {
    if (cleaned) return;
    cleaned = true;
    signal.removeEventListener("abort", onAbort);
  };
  const onAbort = () => {
    cleanup();
    void reader.cancel(abortErrorFrom(signal)).catch(() => {});
  };
  signal.addEventListener("abort", onAbort, { once: true });
  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      try {
        const { done, value } = await reader.read();
        if (signal.aborted) {
          cleanup();
          controller.error(abortErrorFrom(signal));
        } else if (done) {
          cleanup();
          controller.close();
        } else controller.enqueue(value);
      } catch (err) {
        cleanup();
        controller.error(err);
      }
    },
    cancel(reason) {
      cleanup();
      return reader.cancel(reason);
    },
  });
}

function buildResponse(
  tr: TransferrableResponse,
  currentURL: string,
  signal: AbortSignal,
  asManualRedirect = false,
  followedRedirects = false,
): CroakResponse {
  if (tr.status === 0) return CroakResponse.error();
  const extra = tr as TransferrableResponse & { finalURL?: string; redirected?: boolean };
  const raw = NULL_BODY_STATUSES.has(tr.status) ? null : bodyFromTransport(tr.body);
  const stream = guardBody(raw, signal);
  return new CroakResponse(stream, {
    status: tr.status,
    statusText: tr.statusText,
    headers: tr.headers,
    url: extra.finalURL ?? currentURL,

    redirected: !asManualRedirect && (extra.redirected === true || followedRedirects),
    type: asManualRedirect ? "opaqueredirect" : "default",
  });
}

function findLocation(headers: unknown): string | null {
  if (Array.isArray(headers)) {
    for (const item of headers) {
      if (Array.isArray(item) && String(item[0]).toLowerCase() === "location") return String(item[1]);
    }
    return null;
  }
  if (headers && typeof headers === "object") {
    for (const [k, v] of Object.entries(headers as Record<string, unknown>)) {
      if (k.toLowerCase() === "location") {
        return Array.isArray(v) ? String(v[0] ?? "") : String(v);
      }
    }
  }
  return null;
}

async function resolveTransport(
  init: CroakFetchInit | undefined,
  options: CroakFetchOptions | CroakFetchTransport | undefined,
): Promise<{ transport: CroakFetchTransport; maxRedirects: number }> {
  const opt = options && "request" in options ? { transport: options } : options;
  const transport = init?.transport ?? opt?.transport;
  if (!transport || typeof transport.request !== "function") {
    throw new TypeError("CroakFetch: a CroakFetchTransport is required");
  }
  return { transport, maxRedirects: opt?.maxRedirects ?? init?.maxRedirects ?? MAX_REDIRECTS };
}

export async function croakFetch(
  input: string | URL | CroakRequest,
  init?: CroakFetchInit,
  options?: CroakFetchOptions | CroakFetchTransport,
): Promise<CroakResponse> {
  const { transport, maxRedirects } = await resolveTransport(init, options);

  let current = input instanceof CroakRequest
    ? (init ? new CroakRequest(input, init) : input)
    : new CroakRequest(input, init);
  const { signal, cleanup } = combineSignals(current.signal, init?.timeoutMs);
  if (signal.aborted) {
    cleanup();
    throw abortErrorFrom(signal);
  }
  try {
    await withAbort(Promise.resolve(transport.init?.()), signal);

    let redirects = 0;
    for (;;) {
      const body = await withAbort(current.takeBodyForTransport(), signal);
      const tr = await withAbort(
        transport.request(current.parsedURL, current.method, body, current.headers.toRawHeaders(), signal),
        signal,
      );
      if (signal.aborted) throw abortErrorFrom(signal);

      const location = REDIRECT_STATUSES.has(tr.status) ? findLocation(tr.headers) : null;
      if (location === null) return buildResponse(tr, current.url, signal, false, redirects > 0);

      if (current.redirect === "error") {
        void bodyFromTransport(tr.body)?.cancel().catch(() => {});
        throw new TypeError(`CroakFetch: redirect encountered with redirect: "error" (${tr.status})`);
      }

      if (current.redirect === "manual") {
        return buildResponse(tr, current.url, signal, true);
      }

      if (redirects >= maxRedirects) {
        void bodyFromTransport(tr.body)?.cancel().catch(() => {});
        throw new TypeError(`CroakFetch: too many redirects (max ${maxRedirects})`);
      }
      void bodyFromTransport(tr.body)?.cancel().catch(() => {});
      redirects++;

      let nextURL: URL;
      try {
        nextURL = new URL(location, current.parsedURL);
      } catch {
        throw new TypeError(`CroakFetch: invalid redirect Location "${location}"`);
      }

      let method = current.method;
      let nextBody: BodyInit | null = null;
      if ((tr.status === 301 || tr.status === 302) && method === "POST") method = "GET";
      else if (tr.status === 303 && method !== "GET" && method !== "HEAD") method = "GET";
      const headers = new CroakHeaders(current.headers);
      if (method === "GET" || method === "HEAD") {
        nextBody = null;
        for (const h of BODY_HEADERS_TO_STRIP) headers.delete(h);
      } else {

        if (body instanceof ReadableStream) {
          throw new TypeError("CroakFetch: cannot replay a streaming body across a redirect");
        }
        nextBody = body;
      }

      if (nextURL.origin !== current.parsedURL.origin) headers.delete("authorization");

      const nextInit: CroakRequestInit = {
        method: normalizeMethod(method),
        headers,
        body: nextBody,
        signal,
        redirect: current.redirect,
        keepalive: current.keepalive,
        duplex: undefined,
      };
      current = new CroakRequest(nextURL.href, nextInit);
    }
  } catch (err) {
    if (signal.aborted) throw abortErrorFrom(signal);
    throw err;
  } finally {
    cleanup();
  }
}

export default croakFetch;
