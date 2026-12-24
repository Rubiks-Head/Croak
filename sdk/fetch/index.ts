
export { croakFetch, abortErrorFrom } from "./internal/fetch.ts";
export type { CroakFetchTransport, CroakFetchInit, CroakFetchOptions } from "./internal/fetch.ts";
export { CroakRequest, normalizeMethod } from "./internal/request.ts";
export type { CroakRequestInit, CroakRedirectMode } from "./internal/request.ts";
export { CroakResponse } from "./internal/response.ts";
export type { CroakResponseInit, CroakResponseType } from "./internal/response.ts";
export { CroakHeaders } from "./internal/headers.ts";
export type { HeadersInitLike, RawHeaderPairs } from "./internal/headers.ts";
export { CroakBody, extractBody } from "./internal/body.ts";
export type { ExtractedBody } from "./internal/body.ts";

export const CROAK_FETCH_VERSION = "0.50.0-alpha";
