
import type {
  CroakCoreExports,
  CroakFullExports,
  CroakWasiImports,
} from "./croak-wasm.js";

export type {
  CroakCoreExports,
  CroakFullExports,
  CroakExports,
  CroakWasiImports,
  CroakWasiSnapshotPreview1,
  CroakAbiVersion,
  CroakQuicCipher,
  CroakQuicPacketType,
  CroakQuicInitialKeys,
  CroakQuicInitialKeysOffsets,
  CroakQuicOpenInfo,
  CroakQuicOpenInfoOffsets,
  CroakClientHelloInfo,
  CroakClientHelloInfoOffsets,
  CroakAllocStats,
  CroakAllocStatsOffsets,
  CroakQpackHeaderField,
  CroakQpackDecodedOutput,
  WasmPtr,
  U32,
  I32,
  U64,
  CStringPtr,
} from "./croak-wasm.js";

export type CroakSdkVersion = "0.50.0-alpha";
export declare const SDK_VERSION: CroakSdkVersion;

export declare const CROAK_VERSION: 0x00010000;
export declare const H3_FRAME_HEADERS: 0x01n;
export declare const INITIAL_WINDOW: 262144;
export declare const MAX_CHUNK: 65536;
export declare const CREDIT_STEP: 65536;
export declare const HEADER_BYTES: 5;

export declare const Op: {
  readonly HTTPOpen: 0x01;
  readonly HTTPHead: 0x02;
  readonly Data: 0x03;
  readonly End: 0x04;
  readonly WSOpen: 0x05;
  readonly WSOpened: 0x06;
  readonly WSClose: 0x07;
  readonly Abort: 0x08;
  readonly Error: 0x09;
  readonly Credit: 0x0a;
  readonly DataText: 0x0b;
};
export type Op = (typeof Op)[keyof typeof Op];

export type RawHeaders = [string, string][];
export type WebSocketDataType = Blob | ArrayBuffer | string | Uint8Array;
export type FetchBodyType = ReadableStream<Uint8Array> | ArrayBuffer | Blob | string | Uint8Array;
export type TransferrableResponse = {
  body: FetchBodyType;
  headers: RawHeaders;
  status: number;
  statusText: string;
};

export interface ProxyTransport {
  init: () => Promise<void>;
  ready: boolean;
  meta?: () => Record<string, never>;
  connect: (
    url: URL,
    protocols: string[],
    requestHeaders: RawHeaders,
    onopen: (protocol: string, extensions: string) => void,
    onmessage: (data: WebSocketDataType) => void,
    onclose: (code: number, reason: string) => void,
    onerror: (error: string) => void,
  ) => [(data: WebSocketDataType) => void, (code: number, reason: string) => void];
  request: (
    remote: URL,
    method: string,
    body: BodyInit | null,
    headers: RawHeaders,
    signal: AbortSignal | undefined,
  ) => Promise<TransferrableResponse>;
}

export type Frame = { op: Op; id: number; payload: Uint8Array };
export type HTTPOpenDesc = {
  method: string;
  url: string;
  headers: RawHeaders;
  origin?: string;
  referrer?: string;
};
export type HTTPHeadDesc = {
  status: number;
  statusText: string;
  headers: RawHeaders;
  finalURL: string;
  redirected: boolean;
};
export type WSOpenDesc = { url: string; protocols: string[]; headers: RawHeaders };
export type WSOpenedDesc = { protocol: string; extensions: string };
export type WSCloseDesc = { code: number; reason: string };
export type ErrorDesc = { name: string; message: string };

export type CroakH3Request = {
  method: string;
  scheme: string;
  authority: string;
  path: string;
};
export type CroakRequestEncoding = {
  qpackBlock: Uint8Array;
  h3Frame: Uint8Array;
  windowVarint: Uint8Array;
};
export type CroakStats = {
  version: number;
  h3Frames: number;
  qpackBlocks: number;
  varints: number;
  muxOpened: number;
  muxClosed: number;
  creditsTaken: number;
  creditsGranted: number;
  lastQpackBlock: Uint8Array | null;
  lastH3Frame: Uint8Array | null;
  creditWindowVarint: Uint8Array | null;
};
export type CroakLoadOptions = {

  wasmURL?: string;

  wasmBytes?: Uint8Array;
};

export declare class CroakCore {
  readonly version: number;
  readonly exports: CroakCoreExports;
  constructor(exports: CroakCoreExports);
  get stats(): CroakStats;

  encodeH3Request(req: CroakH3Request, windowBytes: number): CroakRequestEncoding;
  openMuxStream(): bigint;
  takeMuxCredit(id: bigint, want: number): number;
  grantMuxCredit(id: bigint, bytes: number): boolean;
  closeMuxStream(id: bigint): boolean;
}
export declare function loadCroakCore(opts?: CroakLoadOptions): Promise<CroakCore>;

export declare class CroakFullCore extends CroakCore {
  readonly full: CroakFullExports;
  constructor(exports: CroakFullExports);

  tlsClientHello(host: string, alpn?: string): Uint8Array;
}
export declare function loadCroakFullCore(opts?: CroakLoadOptions): Promise<CroakFullCore>;

export type CroakRequestTelemetry = {
  method: string;
  url: string;
  h3Frame: Uint8Array;
  qpackBlock: Uint8Array;
  windowVarint: Uint8Array;
  muxId: bigint;
};
export type CroakTransportOptions = {

  endpoint: string;
  protocols?: string[];
  WebSocket?: typeof WebSocket;
  wasmURL?: string;
  wasmBytes?: Uint8Array;
  onCroakRequest?: (info: CroakRequestTelemetry) => void;
};
export declare class CroakTransport implements ProxyTransport {
  ready: boolean;
  core: CroakCore | null;
  constructor(opts: CroakTransportOptions);
  meta(): Record<string, never>;
  get croakStats(): CroakStats | null;
  init(): Promise<void>;
  close(): void;
  request(
    remote: URL,
    method: string,
    body: BodyInit | null,
    headers: RawHeaders,
    signal: AbortSignal | undefined,
  ): Promise<TransferrableResponse>;
  connect(
    url: URL,
    protocols: string[],
    requestHeaders: RawHeaders,
    onopen: (protocol: string, extensions: string) => void,
    onmessage: (data: WebSocketDataType) => void,
    onclose: (code: number, reason: string) => void,
    onerror: (error: string) => void,
  ): [(data: WebSocketDataType) => void, (code: number, reason: string) => void];
}

export interface CroakWebTransportBidiStream {
  readable: ReadableStream<Uint8Array>;
  writable: WritableStream<Uint8Array>;
}
export interface CroakWebTransportLike {
  readonly ready: Promise<void>;
  readonly closed: Promise<{ closeCode: number; reason: string }>;
  readonly incomingBidirectionalStreams: ReadableStream<CroakWebTransportBidiStream>;
  readonly datagrams?: {
    readable: ReadableStream<Uint8Array>;
    writable: WritableStream<Uint8Array>;
  };
  createBidirectionalStream(): Promise<CroakWebTransportBidiStream>;
  close(info?: { closeCode: number; reason: string }): void;
}
export type CroakWebTransportConstructor = new (
  url: string,
  options?: unknown,
) => CroakWebTransportLike;

export type CroakQuicRequestTelemetry = CroakRequestTelemetry & {

  tlsClientHello: Uint8Array | null;
};
export type CroakQuicTransportOptions = {

  endpoint: string;

  fallbackEndpoint?: string;
  WebTransport?: CroakWebTransportConstructor;
  WebSocket?: typeof WebSocket;
  wasmURL?: string;
  wasmBytes?: Uint8Array;
  fallbackWasmBytes?: Uint8Array;
  preferWebSocket?: boolean;

  requireWebTransport?: boolean;

  connectTimeoutMs?: number;

  datagramCredits?: boolean;
  onCroakRequest?: (info: CroakQuicRequestTelemetry) => void;
};
export declare class CroakQuicTransport implements ProxyTransport {
  ready: boolean;

  mode: "webtransport" | "websocket" | null;
  webTransportObserved: boolean;
  fallbackReason: string | null;
  core: CroakFullCore | null;
  wt: CroakWebTransportLike | null;
  fallback: CroakTransport | null;
  constructor(opts: CroakQuicTransportOptions);
  meta(): Record<string, never>;
  get croakStats(): CroakStats | null;
  init(): Promise<void>;
  close(): void;
  request(
    remote: URL,
    method: string,
    body: BodyInit | null,
    headers: RawHeaders,
    signal: AbortSignal | undefined,
  ): Promise<TransferrableResponse>;
  connect(
    url: URL,
    protocols: string[],
    requestHeaders: RawHeaders,
    onopen: (protocol: string, extensions: string) => void,
    onmessage: (data: WebSocketDataType) => void,
    onclose: (code: number, reason: string) => void,
    onerror: (error: string) => void,
  ): [(data: WebSocketDataType) => void, (code: number, reason: string) => void];
}

export type CroakFetchOptions = Omit<CroakQuicTransportOptions, "onCroakRequest"> & {

  transport?: ProxyTransport;
  method?: string;
  headers?: HeadersInit | RawHeaders;
  body?: BodyInit | null;
  signal?: AbortSignal | null;
  redirect?: RequestRedirect;
  onCroakRequest?: (info: CroakQuicRequestTelemetry | CroakRequestTelemetry) => void;

  toResponse?: (res: TransferrableResponse, url: URL) => Response;
};
export declare function croakFetch(
  input: string | URL,
  options?: CroakFetchOptions,
): Promise<Response>;

export default CroakQuicTransport;
