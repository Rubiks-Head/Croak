
const te = new TextEncoder();
const td = new TextDecoder("utf-8", { fatal: false });
const CR_LF = "\r\n";
const KEEPALIVE_LIMIT = 64 * 1024;

export type ExtractedBody = {

  stream: ReadableStream<Uint8Array> | null;

  bytes: Uint8Array | null;

  contentType: string | null;

  streaming: boolean;

  empty: boolean;

  knownLength: number | null;
};

export function isBodyInit(value: unknown): boolean {
  if (value == null) return true;
  if (typeof value === "string") return true;
  if (typeof ReadableStream !== "undefined" && value instanceof ReadableStream) return true;
  if (typeof Blob !== "undefined" && value instanceof Blob) return true;
  if (typeof FormData !== "undefined" && value instanceof FormData) return true;
  if (typeof URLSearchParams !== "undefined" && value instanceof URLSearchParams) return true;
  if (value instanceof ArrayBuffer || ArrayBuffer.isView(value)) return true;
  return false;
}

function escapeMultipart(s: string): string {
  return s.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\r/g, "%0D").replace(/\n/g, "%0A");
}

async function encodeFormData(form: FormData, boundary: string): Promise<Uint8Array> {
  const parts: Uint8Array[] = [];
  for (const [name, value] of form.entries()) {
    let header = `--${boundary}${CR_LF}Content-Disposition: form-data; name="${escapeMultipart(name)}"`;
    let content: Uint8Array;
    if (typeof Blob !== "undefined" && value instanceof Blob) {
      const filename = "name" in value && typeof value.name === "string" ? value.name : "blob";
      header += `; filename="${escapeMultipart(filename)}"${CR_LF}`;
      header += `Content-Type: ${value.type || "application/octet-stream"}${CR_LF}`;
      content = new Uint8Array(await value.arrayBuffer());
    } else {
      header += CR_LF;
      content = te.encode(String(value));
    }
    parts.push(te.encode(`${header}${CR_LF}`), content, te.encode(CR_LF));
  }
  parts.push(te.encode(`--${boundary}--${CR_LF}`));
  const total = parts.reduce((n, p) => n + p.byteLength, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.byteLength; }
  return out;
}

function oneChunkStream(bytes: Uint8Array | null): ReadableStream<Uint8Array> {
  return new ReadableStream<Uint8Array>({
    start(controller) {
      if (bytes !== null && bytes.byteLength > 0) controller.enqueue(bytes);
      controller.close();
    },
  });
}

export function extractBody(init: unknown): ExtractedBody {
  if (init == null) {
    return { stream: null, bytes: null, contentType: null, streaming: false, empty: true, knownLength: 0 };
  }
  if (typeof ReadableStream !== "undefined" && init instanceof ReadableStream) {
    return {
      stream: init as ReadableStream<Uint8Array>, bytes: null, contentType: null,
      streaming: true, empty: false, knownLength: null,
    };
  }
  if (typeof init === "string") {
    const bytes = te.encode(init);
    return {
      stream: oneChunkStream(bytes), bytes, contentType: "text/plain;charset=UTF-8",
      streaming: false, empty: false, knownLength: bytes.byteLength,
    };
  }
  if (typeof URLSearchParams !== "undefined" && init instanceof URLSearchParams) {
    const bytes = te.encode(init.toString());
    return {
      stream: oneChunkStream(bytes), bytes,
      contentType: "application/x-www-form-urlencoded;charset=UTF-8",
      streaming: false, empty: false, knownLength: bytes.byteLength,
    };
  }
  if (typeof Blob !== "undefined" && init instanceof Blob) {
    const blob = init;
    const stream = new ReadableStream<Uint8Array>({
      async start(controller) {
        controller.enqueue(new Uint8Array(await blob.arrayBuffer()));
        controller.close();
      },
    });
    return {
      stream, bytes: null, contentType: blob.type || null,
      streaming: false, empty: false, knownLength: blob.size,
    };
  }
  if (typeof FormData !== "undefined" && init instanceof FormData) {
    const form = init;
    const boundary = `----CroakForm${Math.random().toString(16).slice(2)}${Date.now().toString(16)}`;
    const stream = new ReadableStream<Uint8Array>({
      async start(controller) {
        controller.enqueue(await encodeFormData(form, boundary));
        controller.close();
      },
    });
    return {
      stream, bytes: null, contentType: `multipart/form-data; boundary=${boundary}`,
      streaming: false, empty: false, knownLength: null,
    };
  }
  if (init instanceof ArrayBuffer) {
    const bytes = new Uint8Array(init);
    return {
      stream: oneChunkStream(bytes), bytes, contentType: null,
      streaming: false, empty: false, knownLength: bytes.byteLength,
    };
  }
  if (ArrayBuffer.isView(init)) {
    const bytes = new Uint8Array(init.buffer, init.byteOffset, init.byteLength);
    return {
      stream: oneChunkStream(bytes), bytes, contentType: null,
      streaming: false, empty: false, knownLength: bytes.byteLength,
    };
  }
  throw new TypeError("CroakFetch: unsupported BodyInit type");
}

export function bodyFromTransport(body: unknown): ReadableStream<Uint8Array> | null {
  if (body == null) return null;
  if (body instanceof ReadableStream) return body as ReadableStream<Uint8Array>;
  if (typeof body === "string") return oneChunkStream(te.encode(body));
  if (body instanceof ArrayBuffer) return oneChunkStream(new Uint8Array(body));
  if (ArrayBuffer.isView(body)) {
    return oneChunkStream(new Uint8Array(body.buffer, body.byteOffset, body.byteLength));
  }
  if (typeof Blob !== "undefined" && body instanceof Blob) {
    return new ReadableStream<Uint8Array>({
      async start(controller) {
        controller.enqueue(new Uint8Array(await body.arrayBuffer()));
        controller.close();
      },
    });
  }
  throw new TypeError("CroakFetch: unsupported transport response body");
}

export async function readAllBytes(body: ReadableStream<Uint8Array>): Promise<Uint8Array> {
  const reader = body.getReader();
  const parts: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      const chunk = typeof value === "string"
        ? te.encode(value)
        : value instanceof Uint8Array
          ? value
          : new Uint8Array(value as ArrayBuffer);
      parts.push(chunk);
      total += chunk.byteLength;
    }
  } finally {
    reader.releaseLock();
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) { out.set(p, off); off += p.byteLength; }
  return out;
}

export function decodeUTF8(bytes: Uint8Array): string {
  const start = bytes.byteLength >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf ? 3 : 0;
  return td.decode(bytes.subarray(start));
}

export abstract class CroakBody {
  private _body: ReadableStream<Uint8Array> | null = null;
  private _bodyUsed = false;

  get body(): ReadableStream<Uint8Array> | null {
    return this._body;
  }

  set body(stream: ReadableStream<Uint8Array> | null) {
    this._body = stream;
    if (!stream) return;
    const self = this;
    const getReader = stream.getReader.bind(stream);
    const cancel = stream.cancel.bind(stream);
    stream.getReader = ((...args: unknown[]) => {
      self._bodyUsed = true;
      return (getReader as (...a: unknown[]) => unknown)(...args);
    }) as typeof stream.getReader;
    stream.cancel = ((...args: unknown[]) => {
      self._bodyUsed = true;
      return (cancel as (...a: unknown[]) => Promise<void>)(...args);
    }) as typeof stream.cancel;
  }

  get bodyUsed(): boolean {
    return this._bodyUsed;
  }

  set bodyUsed(value: boolean) {
    this._bodyUsed = value;
  }

  protected constructor(body: ReadableStream<Uint8Array> | null) {
    this.body = body;
  }

  protected mimeType(): string {
    return this.headers.get("content-type") ?? "";
  }

  abstract get headers(): { get(name: string): string | null };

  protected async consume(): Promise<Uint8Array> {
    if (this.bodyUsed) throw new TypeError("Body is already used");
    this.bodyUsed = true;
    if (!this._body) return new Uint8Array(0);
    if (this._body.locked) throw new TypeError("Body stream is locked");
    return readAllBytes(this._body);
  }

  async text(): Promise<string> {
    return decodeUTF8(await this.consume());
  }

  async json(): Promise<unknown> {
    return JSON.parse(await this.text()) as unknown;
  }

  async arrayBuffer(): Promise<ArrayBuffer> {
    const bytes = await this.consume();
    return bytes.buffer as ArrayBuffer;
  }

  async blob(): Promise<Blob> {
    const bytes = await this.consume();
    return new Blob([bytes as BlobPart], { type: this.mimeType() });
  }

  async formData(): Promise<FormData> {
    const bytes = await this.consume();
    const form = new FormData();
    const mime = this.mimeType();
    if (/^multipart\/form-data\b/i.test(mime)) {
      const match = /boundary=(?:"([^"]+)"|([^;\s]+))/i.exec(mime);
      if (!match) throw new TypeError("Malformed multipart/form-data boundary");
      const boundary = match[1] ?? match[2];
      const text = decodeUTF8(bytes);
      const delimiter = `--${boundary}`;
      for (const section of text.split(delimiter).slice(1)) {
        if (section.startsWith("--")) break;
        const bodyStart = section.indexOf(`${CR_LF}${CR_LF}`);
        if (bodyStart < 0) continue;
        const head = section.slice(0, bodyStart);
        let content = section.slice(bodyStart + 4);
        if (content.endsWith(CR_LF)) content = content.slice(0, -2);
        const name = /Content-Disposition:[^\r\n]*?\bname="([^"]*)"/i.exec(head)?.[1];
        if (name === undefined) continue;
        const filename = /Content-Disposition:[^\r\n]*?\bfilename="([^"]*)"/i.exec(head)?.[1];
        if (filename !== undefined) {
          const type = /Content-Type:\s*([^\r\n]+)/i.exec(head)?.[1]?.trim() ?? "application/octet-stream";
          form.append(name, new Blob([content], { type }), filename);
        } else form.append(name, content);
      }
      return form;
    }
    if (/^application\/x-www-form-urlencoded\b/i.test(mime)) {
      for (const [k, v] of new URLSearchParams(decodeUTF8(bytes))) form.append(k, v);
      return form;
    }
    throw new TypeError("Body is not multipart/form-data or application/x-www-form-urlencoded");
  }

  async bytes(): Promise<Uint8Array> {
    return (await this.consume()).slice();
  }

  protected teeBody(): [ReadableStream<Uint8Array>, ReadableStream<Uint8Array>] | null {
    if (this.bodyUsed) throw new TypeError("Cannot clone a body that has already been used");
    if (!this._body) return null;
    if (this._body.locked) throw new TypeError("Cannot clone a locked body stream");

    return ReadableStream.prototype.tee.call(this._body) as [ReadableStream<Uint8Array>, ReadableStream<Uint8Array>];
  }

  static assertKeepalive(body: ExtractedBody, keepalive: boolean): void {
    if (!keepalive) return;
    if (body.streaming) throw new TypeError("CroakFetch: streaming body cannot be used with keepalive");
    const size = body.bytes ? body.bytes.byteLength : body.knownLength;
    if (size !== null && size > KEEPALIVE_LIMIT) {
      throw new TypeError(`CroakFetch: keepalive body exceeds ${KEEPALIVE_LIMIT} bytes`);
    }
  }
}
