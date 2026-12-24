
import { CroakBody, extractBody } from "./body.ts";
import { CroakHeaders, type HeadersInitLike } from "./headers.ts";

const NULL_BODY_STATUSES = new Set([101, 103, 204, 205, 304]);
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

export type CroakResponseType = "default" | "error" | "opaqueredirect";

export type CroakResponseInit = {
  status?: number;
  statusText?: string;
  headers?: HeadersInitLike;
  url?: string;
  redirected?: boolean;
  type?: CroakResponseType;
};

export class CroakResponse extends CroakBody {
  readonly status: number;
  readonly statusText: string;
  readonly ok: boolean;
  readonly headers: CroakHeaders;
  readonly redirected: boolean;
  readonly url: string;
  readonly type: CroakResponseType;

  constructor(body: BodyInit | null = null, init: CroakResponseInit = {}) {
    const status = init.status ?? 200;
    if (!Number.isInteger(status) || status < 200 || status > 599) {
      throw new RangeError(`CroakResponse: invalid status ${String(status)}`);
    }
    if (body != null && NULL_BODY_STATUSES.has(status)) {
      throw new TypeError(`CroakResponse: status ${status} cannot have a body`);
    }
    const extracted = extractBody(body);
    const headers = new CroakHeaders(init.headers);
    if (extracted.contentType !== null && !headers.has("content-type")) {
      headers.set("content-type", extracted.contentType);
    }
    super(NULL_BODY_STATUSES.has(status) ? null : extracted.stream);
    this.status = status;
    this.statusText = init.statusText ?? "";
    this.ok = status >= 200 && status <= 299;
    this.headers = headers;
    this.redirected = init.redirected === true;
    this.url = init.url ?? "";
    this.type = init.type ?? "default";
  }

  static error(): CroakResponse {
    const res = Object.create(CroakResponse.prototype) as CroakResponse;
    const fields: Record<string, unknown> = {
      status: 0, statusText: "", ok: false, headers: new CroakHeaders(),
      redirected: false, url: "", type: "error", body: null, bodyUsed: false,
    };
    for (const [k, v] of Object.entries(fields)) (res as unknown as Record<string, unknown>)[k] = v;
    return res;
  }

  static redirect(url: string | URL, status = 302): CroakResponse {
    if (!REDIRECT_STATUSES.has(status)) {
      throw new RangeError(`CroakResponse.redirect: invalid status ${String(status)}`);
    }
    let location: string;
    try {
      location = new URL(String(url)).href;
    } catch {
      location = String(url);
    }
    return new CroakResponse(null, {
      status,
      headers: { location },
    });
  }

  clone(): CroakResponse {
    const teed = this.teeBody();
    const copy = Object.create(CroakResponse.prototype) as CroakResponse;
    const fields: Record<string, unknown> = {
      status: this.status,
      statusText: this.statusText,
      ok: this.ok,
      headers: new CroakHeaders(this.headers),
      redirected: this.redirected,
      url: this.url,
      type: this.type,
      bodyUsed: false,
      body: teed ? teed[1] : null,
    };
    for (const [k, v] of Object.entries(fields)) (copy as unknown as Record<string, unknown>)[k] = v;
    if (teed) this.body = teed[0];
    return copy;
  }
}

export default CroakResponse;
