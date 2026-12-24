
export type HeadersInitLike =
  | CroakHeaders
  | Iterable<[string, string]>
  | Record<string, string | string[]>;

export type RawHeaderPairs = [string, string][];

const TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

const INVALID_VALUE_RE = /[\0\r\n]/;
const HTTP_WS = /^[\t\n\f\r ]+|[\t\n\f\r ]+$/g;

function normalizeInit(init: HeadersInitLike | null | undefined): RawHeaderPairs {
  const pairs: RawHeaderPairs = [];
  if (init == null) return pairs;
  if (init instanceof CroakHeaders) {
    for (const [k, v] of init.entries()) pairs.push([k, v]);

    const sc = init.getSetCookie();
    if (sc.length > 0) {
      let i = 0;
      for (let j = 0; j < pairs.length; j++) {
        if (pairs[j][0] === "set-cookie") pairs[j][1] = sc[i++] ?? pairs[j][1];
      }
    }
    return pairs;
  }
  if (typeof (init as Iterable<unknown>)[Symbol.iterator] === "function") {
    for (const entry of init as Iterable<unknown>) {
      if (!Array.isArray(entry) || entry.length < 2) {
        throw new TypeError("CroakHeaders: expected [name, value] pair");
      }
      pairs.push([String(entry[0]), String(entry[1])]);
    }
    return pairs;
  }
  if (typeof init === "object") {
    for (const [k, v] of Object.entries(init as Record<string, unknown>)) {
      if (Array.isArray(v)) {
        for (const item of v) pairs.push([k, String(item)]);
      } else if (v !== undefined && v !== null) {
        pairs.push([k, String(v)]);
      }
    }
    return pairs;
  }
  throw new TypeError("CroakHeaders: unsupported HeadersInit");
}

export function validateHeaderName(name: string): string {
  const n = String(name);
  if (!TOKEN_RE.test(n)) throw new TypeError(`CroakHeaders: invalid header name "${n}"`);
  return n.toLowerCase();
}

export function normalizeHeaderValue(value: string): string {
  const v = String(value).replace(HTTP_WS, "");
  if (INVALID_VALUE_RE.test(v)) throw new TypeError("CroakHeaders: invalid header value");
  return v;
}

export function combineHeaderValues(values: string[]): string {
  return values.join(", ");
}

export class CroakHeaders implements Iterable<[string, string]> {

  private readonly store = new Map<string, string[]>();

  constructor(init?: HeadersInitLike | null) {
    for (const [name, value] of normalizeInit(init)) this.append(name, value);
  }

  append(name: string, value: string): void {
    const key = validateHeaderName(name);
    const v = normalizeHeaderValue(value);
    const list = this.store.get(key);
    if (list) list.push(v);
    else this.store.set(key, [v]);
  }

  set(name: string, value: string): void {
    const key = validateHeaderName(name);
    this.store.set(key, [normalizeHeaderValue(value)]);
  }

  get(name: string): string | null {
    const list = this.store.get(validateHeaderName(name));
    return list ? combineHeaderValues(list) : null;
  }

  has(name: string): boolean {
    return this.store.has(validateHeaderName(name));
  }

  delete(name: string): void {
    this.store.delete(validateHeaderName(name));
  }

  getSetCookie(): string[] {
    return (this.store.get("set-cookie") ?? []).slice();
  }

  *entries(): IterableIterator<[string, string]> {
    for (const key of [...this.store.keys()].sort()) {
      yield [key, combineHeaderValues(this.store.get(key)!)];
    }
  }

  *keys(): IterableIterator<string> {
    for (const [key] of this.entries()) yield key;
  }

  *values(): IterableIterator<string> {
    for (const [, value] of this.entries()) yield value;
  }

  [Symbol.iterator](): IterableIterator<[string, string]> {
    return this.entries();
  }

  forEach(
    callback: (value: string, key: string, parent: CroakHeaders) => void,
    thisArg?: unknown,
  ): void {
    for (const [k, v] of this.entries()) callback.call(thisArg, v, k, this);
  }

  toRawHeaders(): RawHeaderPairs {
    const out: RawHeaderPairs = [];
    for (const [key, list] of this.store) {
      for (const v of list) out.push([key, v]);
    }
    return out;
  }

  static fromTransport(headers: unknown): CroakHeaders {
    const h = new CroakHeaders();
    if (Array.isArray(headers)) {
      for (const item of headers) {
        if (Array.isArray(item) && item.length >= 2) {
          try { h.append(String(item[0]), String(item[1])); } catch {}
        }
      }
    } else if (headers && typeof headers === "object") {
      for (const [k, v] of Object.entries(headers as Record<string, unknown>)) {
        if (Array.isArray(v)) {
          for (const item of v) {
            try { h.append(k, String(item)); } catch {}
          }
        } else if (v !== undefined && v !== null) {
          try { h.append(k, String(v)); } catch {}
        }
      }
    }
    return h;
  }
}

export default CroakHeaders;
