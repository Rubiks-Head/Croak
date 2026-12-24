
export const Op = {
  HTTPOpen: 0x01,
  HTTPHead: 0x02,
  Data: 0x03,
  End: 0x04,
  WSOpen: 0x05,
  WSOpened: 0x06,
  WSClose: 0x07,
  Abort: 0x08,
  Error: 0x09,
  Credit: 0x0a,
  DataText: 0x0b,
  RawOpen: 0x0c,
  RawOpened: 0x0d,
} as const;
export type Op = (typeof Op)[keyof typeof Op];

export const MAX_CHUNK = 65536;
export const INITIAL_WINDOW = 4 * MAX_CHUNK;
export const CREDIT_STEP = MAX_CHUNK;
export const HEADER_BYTES = 5;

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

export type RawOpenDesc = {
  host: string;
  port: number;
};

export type WSOpenDesc = {
  url: string;
  protocols: string[];
  headers: RawHeaders;
};

export type WSOpenedDesc = { protocol: string; extensions: string };
export type WSCloseDesc = { code: number; reason: string };
export type ErrorDesc = { name: string; message: string };

export type Frame = { op: Op; id: number; payload: Uint8Array };

const te = new TextEncoder();
const td = new TextDecoder();

const emptyFramePayload = new Uint8Array(0);

export function encodeFrame(op: Op, id: number, payload: Uint8Array = emptyFramePayload): Uint8Array {
  if (!Number.isInteger(id) || id < 0 || id > 0xffffffff) {
    throw new RangeError(`CGT: invalid stream id ${id}`);
  }
  const len = payload.byteLength;
  if (len > MAX_CHUNK + 4096) {
    throw new RangeError(`CGT: payload too large (${len})`);
  }
  const out = new Uint8Array(HEADER_BYTES + len);
  out[0] = op;
  new DataView(out.buffer).setUint32(1, id, false);
  if (len > 0) out.set(payload, HEADER_BYTES);
  return out;
}

export function decodeFrame(data: Uint8Array): Frame {
  if (data.byteLength < HEADER_BYTES) {
    throw new RangeError("CGT: truncated frame header");
  }
  return {
    op: data[0] as Op,
    id: new DataView(data.buffer, data.byteOffset, data.byteLength).getUint32(1, false),
    payload: data.subarray(HEADER_BYTES),
  };
}

export function encodeJSON(value: unknown): Uint8Array {
  return te.encode(JSON.stringify(value));
}

export function decodeJSON<T>(payload: Uint8Array): T {
  return JSON.parse(td.decode(payload)) as T;
}

export function encodeCredit(credits: number): Uint8Array {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, credits, false);
  return out;
}

export function decodeCredit(payload: Uint8Array): number {
  if (payload.byteLength !== 4) throw new RangeError("CGT: credit payload must be 4 bytes");
  return new DataView(payload.buffer, payload.byteOffset, 4).getUint32(0, false);
}

export async function toBytes(body: BodyInit | null | undefined): Promise<Uint8Array | null> {
  if (body == null) return null;
  if (body instanceof Uint8Array) return body;
  if (typeof body === "string") return te.encode(body);
  if (body instanceof ArrayBuffer) return new Uint8Array(body);
  if (ArrayBuffer.isView(body)) {
    return new Uint8Array(body.buffer, body.byteOffset, body.byteLength);
  }
  if (typeof Blob !== "undefined" && body instanceof Blob) {
    return new Uint8Array(await body.arrayBuffer());
  }
  if (typeof ReadableStream !== "undefined" && body instanceof ReadableStream) {
    const reader = body.getReader();
    const parts: Uint8Array[] = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      const chunk = typeof value === "string" ? te.encode(value) : new Uint8Array(value);
      parts.push(chunk);
      total += chunk.byteLength;
    }
    const out = new Uint8Array(total);
    let off = 0;
    for (const p of parts) {
      out.set(p, off);
      off += p.byteLength;
    }
    return out;
  }
  throw new TypeError("CGT: unsupported body type");
}
