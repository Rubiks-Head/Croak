# Croak Fetch SDK, v0.50.0-alpha

A WHATWG Fetch-compatible API over `CroakTransport` / `CroakQuicTransport` and `croak.wasm`.
Normative reference: [MDN Web Fetch API](https://developer.mozilla.org/en-US/docs/Web/API/Fetch_API).

## API surface

Import from `croak/sdk/fetch/index.ts`:

```ts
import {
  croakFetch, CroakRequest, CroakResponse, CroakHeaders, CROAK_FETCH_VERSION,
} from "./index.ts";
```

| Export | MDN equivalent | Notes |
| --- | --- | --- |
| `croakFetch(input, init?, options?)` | [`fetch()`](https://developer.mozilla.org/en-US/docs/Web/API/fetch) | `input`: `string \| URL \| CroakRequest`; `options`: `CroakFetchTransport \| { transport, maxRedirects }`; transport may also be passed as `init.transport`. |
| `CroakRequest` | [`Request`](https://developer.mozilla.org/en-US/docs/Web/API/Request) | `method`, `url`, `headers`, `signal`, `body`, `bodyUsed`, `duplex`, `keepalive`, `redirect`, `mode`, `credentials`, `cache`, `referrer`, `referrerPolicy`, `integrity`, `destination`, `clone()`, `text()`, `json()`, `arrayBuffer()`, `blob()`, `formData()`, `bytes()`. |
| `CroakResponse` | [`Response`](https://developer.mozilla.org/en-US/docs/Web/API/Response) | `status`, `statusText`, `ok`, `headers`, `body`, `bodyUsed`, `redirected`, `url`, `type`, `clone()`, body consumers, plus static `error()` and `redirect(url, status)`. |
| `CroakHeaders` | [`Headers`](https://developer.mozilla.org/en-US/docs/Web/API/Headers) | Case-insensitive names, value trimming, `append`, `set`, `get`, `has`, `delete`, `getSetCookie`, sorted `entries`/`keys`/`values`/`forEach`/`[Symbol.iterator]`, `toRawHeaders()`, `fromTransport()`. |
| `abortErrorFrom(signal)` | [`AbortSignal.reason`](https://developer.mozilla.org/en-US/docs/Web/API/AbortSignal/reason) | Normalizes abort reasons to `AbortError` / `TimeoutError` `DOMException`. |

`CroakFetchInit` extends `CroakRequestInit` with non-standard conveniences:
`transport?: CroakFetchTransport`, `timeoutMs?: number` (aborts with `TimeoutError` via `AbortSignal.timeout()`), `maxRedirects?: number` (default 20).

### Usage

```ts
import { CroakTransport } from "../../browser/croak-transport.ts";
import { croakFetch } from "./index.ts";

const transport = new CroakTransport({ endpoint: "ws://127.0.0.1:9100/gtp" });
const res = await croakFetch("https://example.com/api", {
  method: "POST",
  headers: { "x-client": "croak" },
  body: JSON.stringify({ ping: true }),
  timeoutMs: 10_000,
}, { transport });
console.log(res.status, res.ok, res.redirected, await res.json());
```

`CroakFetchTransport` is the structural subset of `ProxyTransport` (`src/frame.ts`)
implemented by both `CroakTransport` and `CroakQuicTransport`: `init?()` and
`request(remote, method, body, headers, signal)`. Real WASM H3/QPACK framing and
byte-credit accounting happen inside those transports using `croak.wasm`.

## Conformance rules (MDN-cited)

- **Headers**: case-insensitive lookup, leading/trailing whitespace trimming,
  `append` vs `set`, comma-joined `get`, separate `getSetCookie()`, sorted
  iteration, token/CRLF validation ([MDN Headers](https://developer.mozilla.org/en-US/docs/Web/API/Headers)).
- **BodyInit**: `string`, `Blob`, `Uint8Array`/`ArrayBuffer`/`ArrayBufferView`,
  `FormData`, `URLSearchParams`, `ReadableStream`; inferred `Content-Type` per
  [MDN Body](https://developer.mozilla.org/en-US/docs/Web/API/Body) and
  [XMLHttpRequestBodyInit](https://developer.mozilla.org/en-US/docs/Web/API/XMLHttpRequestBodyInit).
  One-shot consumption sets `bodyUsed`; `clone()` tees the stream and throws
  `TypeError` on used bodies.
- **Redirects**: `follow` (default, max 20), `manual`, `error`; 301/302 POST->GET,
  303 non-GET/HEAD->GET, 307/308 preserve method/body; relative `Location` resolved
  against current URL; `Authorization` dropped cross-origin; `redirected` and
  `url` set on the final response ([MDN RequestInit.redirect](https://developer.mozilla.org/en-US/docs/Web/API/RequestInit#redirect),
  [MDN Response.redirected](https://developer.mozilla.org/en-US/docs/Web/API/Response/redirected)).
- **Abort / timeout**: `AbortSignal` and `timeoutMs` reject with `AbortError`
  or `TimeoutError` `DOMException`, and error in-flight response body streams
  ([MDN AbortController](https://developer.mozilla.org/en-US/docs/Web/API/AbortController),
  [AbortSignal.timeout](https://developer.mozilla.org/en-US/docs/Web/API/AbortSignal/timeout_static)).
- **keepalive / duplex**: `keepalive` rejects streaming bodies and bodies over
  64 KiB; `ReadableStream` request bodies require `duplex: "half"`
  ([MDN RequestInit.keepalive](https://developer.mozilla.org/en-US/docs/Web/API/RequestInit#keepalive),
  [RequestInit.duplex](https://developer.mozilla.org/en-US/docs/Web/API/RequestInit#duplex)).

## Limitations

- **No CORS preflight or CORS enforcement**: the relay proxy handles origin
  policy on the client's behalf, so requests are tunneled verbatim without
  browser-style `OPTIONS` preflight or CORS response filtering. `mode`,
  `credentials`, `referrerPolicy`, `cache`, and `integrity` are stored for
  compatibility but are not enforced.
- **`redirect: "manual"` preserves the 3xx status and `Location` header** with
  `type = "opaqueredirect"` instead of returning a fully filtered status-0 opaque
  response; this keeps redirect inspection useful for proxy clients.
- **A transport must be supplied** via `options` or `init.transport`; there is
  no direct origin connection or default WebSocket endpoint.
- **307/308 redirects cannot replay a streaming request body** (throws
  `TypeError`), matching Fetch's one-shot body rule.
- `Headers.get("set-cookie")` joins values with `", "` per Fetch `get()`; use
  `getSetCookie()` to obtain individual cookie values.

## Tests

```powershell
node --experimental-strip-types --test --test-force-exit croak/sdk/fetch/fetch.test.ts
```
