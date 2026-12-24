
import {
  CroakBody,
  extractBody,
  readAllBytes,
  type ExtractedBody,
} from "./body.ts";
import { CroakHeaders, type HeadersInitLike } from "./headers.ts";

const UPPERCASE_METHODS = new Set(["DELETE", "GET", "HEAD", "OPTIONS", "POST", "PUT"]);
const FORBIDDEN_METHODS = new Set(["CONNECT", "TRACE", "TRACK"]);

export type CroakRedirectMode = "follow" | "error" | "manual";

export type CroakRequestInit = {
  method?: string;
  headers?: HeadersInitLike;
  body?: BodyInit | null;
  signal?: AbortSignal | null;
  duplex?: "half";
  keepalive?: boolean;
  redirect?: CroakRedirectMode;
  mode?: "cors" | "no-cors" | "same-origin" | "navigate";
  credentials?: "omit" | "same-origin" | "include";
  cache?: string;
  referrer?: string;
  referrerPolicy?: string;
  integrity?: string;
};

export function normalizeMethod(method: string): string {
  const upper = String(method).toUpperCase();
  if (FORBIDDEN_METHODS.has(upper)) {
    throw new TypeError(`CroakRequest: forbidden method "${upper}"`);
  }
  return UPPERCASE_METHODS.has(upper) ? upper : String(method);
}

export class CroakRequest extends CroakBody {
  readonly method: string;
  readonly url: string;
  readonly headers: CroakHeaders;
  readonly signal: AbortSignal;
  readonly duplex: "half" | undefined;
  readonly keepalive: boolean;
  readonly redirect: CroakRedirectMode;
  readonly mode: string;
  readonly credentials: string;
  readonly cache: string;
  readonly referrer: string;
  readonly referrerPolicy: string;
  readonly integrity: string;
  readonly destination = "";

  readonly parsedURL: URL;
  private readonly streaming: boolean;

  constructor(input: string | URL | CroakRequest, init: CroakRequestInit = {}) {
    let url: URL;
    let baseHeaders: CroakHeaders | null = null;
    let bodyInput: unknown = init.body;
    let baseSignal: AbortSignal | null = null;
    let method = init.method;

    if (input instanceof CroakRequest) {
      url = new URL(input.url);
      baseHeaders = input.headers;
      method ??= input.method;
      if (init.body === undefined) bodyInput = input.body;
      if (!("signal" in init)) baseSignal = input.signal;
    } else {
      try {
        url = new URL(String(input));
      } catch {
        throw new TypeError(`CroakRequest: invalid URL "${String(input)}"`);
      }
    }

    const signal = "signal" in init
      ? (init.signal ?? new AbortController().signal)
      : (baseSignal ?? new AbortController().signal);

    const m = normalizeMethod(method ?? "GET");
    const redirect = init.redirect ?? "follow";
    if (redirect !== "follow" && redirect !== "error" && redirect !== "manual") {
      throw new TypeError(`CroakRequest: invalid redirect mode "${String(redirect)}"`);
    }
    if (bodyInput != null && (m === "GET" || m === "HEAD")) {
      throw new TypeError(`CroakRequest: ${m} request cannot have a body`);
    }

    const extracted: ExtractedBody = extractBody(bodyInput);
    if (extracted.streaming && init.duplex !== "half") {
      throw new TypeError('CroakRequest: streaming body requires duplex: "half"');
    }
    CroakBody.assertKeepalive(extracted, init.keepalive === true);

    const headers = init.headers !== undefined
      ? new CroakHeaders(init.headers)
      : baseHeaders
        ? new CroakHeaders(baseHeaders)
        : new CroakHeaders();
    if (extracted.contentType !== null && !headers.has("content-type")) {
      headers.set("content-type", extracted.contentType);
    }

    super(extracted.stream);
    this.method = m;
    this.url = url.href;
    this.parsedURL = url;
    this.headers = headers;
    this.signal = signal;
    this.duplex = extracted.streaming ? "half" : undefined;
    this.keepalive = init.keepalive === true;
    this.redirect = redirect;
    this.mode = init.mode ?? "cors";
    this.credentials = init.credentials ?? "same-origin";
    this.cache = init.cache ?? "default";
    this.referrer = init.referrer ?? "about:client";
    this.referrerPolicy = init.referrerPolicy ?? "";
    this.integrity = init.integrity ?? "";
    this.streaming = extracted.streaming;
  }

  clone(): CroakRequest {
    const teed = this.teeBody();
    const copy = Object.create(CroakRequest.prototype) as CroakRequest;
    const fields: Record<string, unknown> = {
      method: this.method,
      url: this.url,
      parsedURL: new URL(this.url),
      headers: new CroakHeaders(this.headers),
      signal: this.signal,
      duplex: this.duplex,
      keepalive: this.keepalive,
      redirect: this.redirect,
      mode: this.mode,
      credentials: this.credentials,
      cache: this.cache,
      referrer: this.referrer,
      referrerPolicy: this.referrerPolicy,
      integrity: this.integrity,
      destination: this.destination,
      streaming: this.streaming,
      bodyUsed: false,
      body: teed ? teed[1] : null,
    };
    for (const [k, v] of Object.entries(fields)) (copy as unknown as Record<string, unknown>)[k] = v;
    if (teed) this.body = teed[0];
    return copy;
  }

  async takeBodyForTransport(): Promise<BodyInit | null> {
    if (this.bodyUsed) throw new TypeError("Cannot fetch a Request with a used body");
    this.bodyUsed = true;
    if (!this.body) return null;
    if (this.body.locked) throw new TypeError("CroakRequest: body stream is locked");
    return this.streaming ? this.body : readAllBytes(this.body);
  }
}

export default CroakRequest;
