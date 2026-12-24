const Op = {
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


}         ;
                                              

const MAX_CHUNK = 65536;
const INITIAL_WINDOW = 4 * MAX_CHUNK;
const CREDIT_STEP = MAX_CHUNK;
const HEADER_BYTES = 5;

                                            
                                                                         
                                                                                                  

                                     
                      
                      
                 
                     
  

                                 
                            
                 
            
             
                        
                               
                                                           
                                                 
                                                    
                                     
                                                                                   
            
                
                   
                          
                        
                                    
                                      
 

                            
                 
              
                      
                  
                    
  

                            
                 
                     
                      
                   
                      
  

                           
               
               
  

                          
              
                      
                      
  

                                                                    
                                                           
                                                          

                                                                

const te = new TextEncoder();
const td = new TextDecoder();

const emptyFramePayload = new Uint8Array(0);

function encodeFrame(op    , id        , payload             = emptyFramePayload)             {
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

function decodeFrame(data            )        {
  if (data.byteLength < HEADER_BYTES) {
    throw new RangeError("CGT: truncated frame header");
  }
  return {
    op: data[0]      ,
    id: new DataView(data.buffer, data.byteOffset, data.byteLength).getUint32(1, false),
    payload: data.subarray(HEADER_BYTES),
  };
}

function encodeJSON(value         )             {
  return te.encode(JSON.stringify(value));
}

function decodeJSON   (payload            )    {
  return JSON.parse(td.decode(payload))     ;
}

function encodeCredit(credits        )             {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, credits, false);
  return out;
}

function decodeCredit(payload            )         {
  if (payload.byteLength !== 4) throw new RangeError("CGT: credit payload must be 4 bytes");
  return new DataView(payload.buffer, payload.byteOffset, 4).getUint32(0, false);
}

async function toBytes(body                             )                             {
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
    const parts               = [];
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

const CROAK_VERSION = 0x00010000;
const H3_FRAME_HEADERS = 0x01n;

                            
                             
                              
                                                                         
                                                                                                   
                        
                   
                   
                      
                 
                
                
              
                               
                                          
                                                              
                                                                
  

                              
                 
                 
                    
               
  

                                    
                         
                      
                           
  

                          
                  
                   
                      
                  
                    
                    
                       
                         
                                    
                                 
                                        
  

                                

                   

                         
  

const SCRATCH_BASE = 4 * 1024 * 1024;
const SCRATCH_SIZE = 64 * 1024;
const croakTE = new TextEncoder();

class CroakCore {
           version        ;
          bump = 0;
                   statsData            ;

           exports              ;

  constructor(exports              ) {
    this.exports = exports;
    if (typeof exports.croak_version !== "function") {
      throw new Error("Croak: invalid WASM exports (missing croak_version)");
    }
    const version = exports.croak_version();
    if (version !== CROAK_VERSION) {
      throw new Error(`Croak: unsupported WASM version 0x${version.toString(16)}`);
    }
    this.version = version;
    this.statsData = {
      version,
      h3Frames: 0,
      qpackBlocks: 0,
      varints: 0,
      muxOpened: 0,
      muxClosed: 0,
      creditsTaken: 0,
      creditsGranted: 0,
      lastQpackBlock: null,
      lastH3Frame: null,
      creditWindowVarint: null,
    };
  }

  get stats()             {
    return {
      ...this.statsData,
      lastQpackBlock: this.statsData.lastQpackBlock?.slice() ?? null,
      lastH3Frame: this.statsData.lastH3Frame?.slice() ?? null,
      creditWindowVarint: this.statsData.creditWindowVarint?.slice() ?? null,
    };
  }

          resetScratch()       {
    this.bump = 0;
  }

          alloc(n        )         {
    const ptr = (this.bump + 15) & ~15;
    const next = ptr + n;
    if (next > SCRATCH_SIZE) throw new Error("Croak: WASM scratch space exhausted");
    this.bump = next;
    return SCRATCH_BASE + ptr;
  }

          putCString(s        )         {
    if (s.includes("\0")) throw new Error("Croak: NUL byte in C string parameter");
    const bytes = croakTE.encode(s);
    const ptr = this.alloc(bytes.byteLength + 1);
    new Uint8Array(this.exports.memory.buffer, ptr, bytes.byteLength).set(bytes);
    new Uint8Array(this.exports.memory.buffer, ptr + bytes.byteLength, 1)[0] = 0;
    return ptr;
  }

          copyFrom(ptr        , len        )             {
    return new Uint8Array(this.exports.memory.buffer, ptr, len).slice();
  }

  encodeH3Request(req                , windowBytes        )                       {
    this.resetScratch();
    const pMethod = this.putCString(req.method.toUpperCase());
    const pScheme = this.putCString(req.scheme);
    const pAuthority = this.putCString(req.authority);
    const pPath = this.putCString(req.path || "/");

    const qpackCap = 8192;
    const pQpack = this.alloc(qpackCap);
    const qpackLen = this.exports.croak_qpack_request(
      pMethod,
      pScheme,
      pAuthority,
      pPath,
      pQpack,
      qpackCap,
    );
    if (qpackLen <= 1) throw new Error("Croak: croak_qpack_request failed");
    const qpackBlock = this.copyFrom(pQpack, qpackLen);
    if (qpackBlock[0] !== 0x00) throw new Error("Croak: invalid QPACK prefix");

    const h3Cap = 8192;
    const pH3 = this.alloc(h3Cap);
    const h3Len = this.exports.croak_h3_frame(H3_FRAME_HEADERS, pQpack, qpackLen, pH3, h3Cap);
    if (h3Len <= 0) throw new Error("Croak: croak_h3_frame failed");
    const h3Frame = this.copyFrom(pH3, h3Len);
    if (h3Frame[0] !== 0x01) throw new Error("Croak: invalid H3 HEADERS frame tag");

    const pVarint = this.alloc(16);
    const varintLen = this.exports.croak_quic_varint(BigInt(windowBytes), pVarint, 16);
    if (varintLen <= 0) throw new Error("Croak: croak_quic_varint failed");
    const windowVarint = this.copyFrom(pVarint, varintLen);

    this.statsData.qpackBlocks++;
    this.statsData.h3Frames++;
    this.statsData.varints++;
    this.statsData.lastQpackBlock = qpackBlock;
    this.statsData.lastH3Frame = h3Frame;
    this.statsData.creditWindowVarint = windowVarint;
    return { qpackBlock, h3Frame, windowVarint };
  }

  openMuxStream()         {
    const id = this.exports.croak_mux_open();
    this.statsData.muxOpened++;
    return id;
  }

  takeMuxCredit(id        , want        )         {
    const wantN = Math.max(0, Math.floor(want));
    if (wantN === 0) return 0;
    const n = Number(this.exports.croak_mux_take_credit(id, BigInt(wantN)));
    if (n > 0) this.statsData.creditsTaken++;
    return n;
  }

  grantMuxCredit(id        , bytes        )          {
    const ok = this.exports.croak_mux_grant_credit(id, BigInt(Math.max(0, Math.floor(bytes)))) === 1;
    if (ok) this.statsData.creditsGranted++;
    return ok;
  }

  closeMuxStream(id        )          {
    const ok = this.exports.croak_mux_close(id) === 1;
    if (ok) this.statsData.muxClosed++;
    return ok;
  }
}

async function loadCroakCore(opts                   = {})                     {
  let bytes = opts.wasmBytes;
  if (!bytes) {
    const inNode = typeof process !== "undefined" && Boolean(process.versions?.node);
    if (opts.wasmURL || !inNode) {
      const url = opts.wasmURL ?? new URL("./croak.wasm", import.meta.url).href;
      const res = await fetch(url);
      if (!res.ok) throw new Error(`Croak: failed to fetch ${url} (${res.status})`);
      bytes = new Uint8Array(await res.arrayBuffer());
    } else {
      const { readFileSync } = await import("node:fs");
      const { dirname, resolve } = await import("node:path");
      const { fileURLToPath } = await import("node:url");
      const here = dirname(fileURLToPath(import.meta.url));
      bytes = readFileSync(resolve(here, "../../dist/croak.wasm"));
    }
  }
  const { instance } = await WebAssembly.instantiate(bytes                , {});
  return new CroakCore(instance.exports                           );
}

const TLS_SCRATCH = 8 * 1024 * 1024;
const TLS_OUT_CAP = 8192;
const WASI_EFAULT = 21;
const fullTE = new TextEncoder();
const fullTD = new TextDecoder();

const CSPRNG_ERROR =
  "CroakFull: secure entropy unavailable; globalThis.crypto.getRandomValues is required (no Math.random fallback)";

class CroakFullCore extends CroakCore {
           full                  ;

  constructor(exports                  ) {
    super(exports);
    this.full = exports;
  }

  tlsClientHello(host        , alpn = "h3")             {
    const ctx = this.full.croak_tls_ctx_new();
    if (!ctx) throw new Error("CroakFull: croak_tls_ctx_new failed");
    try {
      const mem = new Uint8Array(this.full.memory.buffer);
      const hostBytes = fullTE.encode(host);
      const alpnBytes = fullTE.encode(alpn);
      if (TLS_SCRATCH + hostBytes.byteLength + alpnBytes.byteLength + 32 + TLS_OUT_CAP + 256 >
          this.full.memory.buffer.byteLength) {
        throw new Error("CroakFull: TLS scratch inputs exceed linear memory");
      }
      let ptr = TLS_SCRATCH;
      const pHost = ptr;
      mem.set(hostBytes, ptr);
      ptr += hostBytes.byteLength + 16;
      const pAlpn = ptr;
      mem.set(alpnBytes, ptr);
      ptr += alpnBytes.byteLength + 16;
      const pOut = ptr;
      const n = this.full.croak_tls_client_hello(ctx, pHost, pAlpn, pOut, TLS_OUT_CAP);
      if (n <= 0) {
        const errLen = this.full.croak_tls_last_error(ctx, ptr, 256);
        const msg = fullTD.decode(mem.subarray(ptr, ptr + errLen));
        throw new Error(`CroakFull: TLS ClientHello failed: ${msg || "unknown error"}`);
      }
      return mem.slice(pOut, pOut + n);
    } finally {
      this.full.croak_tls_ctx_free(ctx);
    }
  }
}

async function loadCroakFullCore(opts                   = {})                         {

  if (typeof globalThis.crypto?.getRandomValues !== "function") {
    throw new Error(CSPRNG_ERROR);
  }
  let bytes = opts.wasmBytes;
  if (!bytes) {
    const inNode = typeof process !== "undefined" && Boolean(process.versions?.node);
    if (opts.wasmURL || !inNode) {
      const url = opts.wasmURL ?? new URL("./croak-full.wasm", import.meta.url).href;
      const res = await fetch(url);
      if (!res.ok) throw new Error(`CroakFull: failed to fetch ${url} (${res.status})`);
      bytes = new Uint8Array(await res.arrayBuffer());
    } else {
      const { readFileSync } = await import("node:fs");
      const { dirname, resolve } = await import("node:path");
      const { fileURLToPath } = await import("node:url");
      bytes = readFileSync(resolve(dirname(fileURLToPath(import.meta.url)), "../../dist/croak-full.wasm"));
    }
  }
  let instance                      ;
  const wasi = {
    random_get(ptr        , len        )         {
      if (!Number.isInteger(ptr) || !Number.isInteger(len) || ptr < 0 || len < 0) {
        return WASI_EFAULT;
      }
      const memory = instance.exports.memory.buffer;
      if (ptr > memory.byteLength || len > memory.byteLength - ptr) return WASI_EFAULT;
      if (typeof globalThis.crypto?.getRandomValues !== "function") {
        throw new Error(CSPRNG_ERROR);
      }
      const buf = new Uint8Array(memory, ptr, len);
      for (let off = 0; off < len; off += 65536) {
        globalThis.crypto.getRandomValues(buf.subarray(off, Math.min(off + 65536, len)));
      }
      return 0;
    },
    clock_time_get(_id        , _precision        , outPtr        )         {
      const memory = instance.exports.memory.buffer;
      if (!Number.isInteger(outPtr) || outPtr < 0 || outPtr > memory.byteLength - 8) {
        return WASI_EFAULT;
      }
      new DataView(memory).setBigUint64(outPtr, BigInt(Date.now()) * 1000000n, true);
      return 0;
    },
  };
  ({ instance } = await WebAssembly.instantiate(bytes                , {
    wasi_snapshot_preview1: wasi,
  }));
  return new CroakFullCore(instance.exports                               );
}

const httpTE = new TextEncoder();
const MAX_HEAD_BYTES = 65536;
const MAX_LINE_BYTES = 8192;
const MAX_WS_MESSAGE = 16 * 1024 * 1024;
const HTTP_TOKEN = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;

                                
                 
                     
                      
  

                       
                                  
                                        
                                                   
                    
                     

const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const SKIP_REQUEST_HEADERS = new Set([
  "host", "connection", "keep-alive", "proxy-connection",
  "transfer-encoding", "content-length", "upgrade",
]);

function rawResponseHeaders(headers            )                                     {
  const out                                     = [];
  for (const [k, v] of headers) {
    const key = k.toLowerCase();
    out.push([key, v]);
    if (key === "location" && out.location === undefined) out.location = v;
  }
  return out;
}

function serializeHTTPRequest(
  remote     ,
  method        ,
  body                   ,
  headers            ,
  connection = "close",
)             {
  if (!HTTP_TOKEN.test(method)) throw new Error("CroakE2E: invalid HTTP method");
  const target = remote.pathname + remote.search;
  if (/[\x00-\x20\x7f]/.test(target)) throw new Error("CroakE2E: invalid HTTP request target");
  const lines = [`${method.toUpperCase()} ${target} HTTP/1.1`, `Host: ${remote.host}`, `Connection: ${connection}`];
  if (connection === "Upgrade") lines.push("Upgrade: websocket");
  for (const [name, value] of headers) {
    const lower = name.toLowerCase();
    if (SKIP_REQUEST_HEADERS.has(lower)) continue;
    if (!HTTP_TOKEN.test(name) || /[\x00-\x08\x0a-\x1f\x7f]/.test(value)) {
      throw new Error("CroakE2E: invalid HTTP header");
    }
    lines.push(`${name}: ${value}`);
  }
  if (body !== null) lines.push(`Content-Length: ${body.byteLength}`);
  for (const line of lines) {
    if (line.length > MAX_LINE_BYTES) throw new Error("CroakE2E: HTTP header line too large");
  }
  const head = httpTE.encode(lines.join("\r\n") + "\r\n\r\n");
  if (head.byteLength > MAX_HEAD_BYTES) throw new Error("CroakE2E: HTTP header block too large");
  if (body === null || body.byteLength === 0) return head;
  const out = new Uint8Array(head.byteLength + body.byteLength);
  out.set(head);
  out.set(body, head.byteLength);
  return out;
}

function indexOfSeq(data            , seq          )         {
  const n = data.byteLength - seq.length;
  for (let i = 0; i <= n; i++) {
    let ok = true;
    for (let j = 0; j < seq.length; j++) {
      if (data[i + j] !== seq[j]) { ok = false; break; }
    }
    if (ok) return i;
  }
  return -1;
}

const CRLF = [0x0d, 0x0a];
const CRLF2 = [0x0d, 0x0a, 0x0d, 0x0a];

function parseHead(text        )                   {
  if (text.length > MAX_HEAD_BYTES) throw new Error("CroakE2E: HTTP header block too large");
  const lines = text.split("\r\n");
  const statusLine = lines.shift() ?? "";
  if (statusLine.length > MAX_LINE_BYTES) throw new Error("CroakE2E: HTTP header line too large");
  const match = /^HTTP\/[0-9.]+[ \t]+(\d{3})(?:[ \t]+(.*))?$/.exec(statusLine.trim());
  if (!match) throw new Error("CroakE2E: malformed HTTP status line");
  const headers             = [];
  for (const line of lines) {
    if (!line) continue;
    if (line.length > MAX_LINE_BYTES) throw new Error("CroakE2E: HTTP header line too large");
    const colon = line.indexOf(":");
    if (colon <= 0) throw new Error("CroakE2E: malformed HTTP header");
    headers.push([line.slice(0, colon).trim().toLowerCase(), line.slice(colon + 1).trim()]);
  }
  return { status: Number(match[1]), statusText: match[2] ?? "", headers };
}

const EMPTY = new Uint8Array(0);

class HTTPResponseReader {
          chunks               = [];
          off = 0;
          headText = "";
          lineText = "";
                   headTD = new TextDecoder("latin1");
                   lineTD = new TextDecoder("latin1");
          mode                                                   = "head";
          chunkState                                        = "size";
          remaining = 0;
          eof = false;
                   readPlaintext                                  ;
                   noBody         ;

  constructor(readPlaintext                                  , noBody = false) {
    this.readPlaintext = readPlaintext;
    this.noBody = noBody;
  }

          pending()             {
    return this.chunks.length > 0 ? this.chunks[0].subarray(this.off) : EMPTY;
  }

          append(chunk            )       {
    if (chunk.byteLength > 0) this.chunks.push(chunk);
  }

          skip(n        )       {
    this.off += n;
    while (this.chunks.length > 0 && this.off >= this.chunks[0].byteLength) {
      this.off -= this.chunks[0].byteLength;
      this.chunks.shift();
    }
  }

          takeLine()                {
    for (;;) {
      const p = this.pending();
      const idx = indexOfSeq(p, CRLF);
      if (idx >= 0) {
        if (this.lineText.length + idx > MAX_LINE_BYTES) throw new Error("CroakE2E: HTTP header line too large");
        const line = this.lineText + this.lineTD.decode(p.subarray(0, idx), { stream: true }) + this.lineTD.decode();
        this.lineText = "";
        this.skip(idx + 2);
        return line;
      }
      const take = Math.max(0, p.byteLength - 1);
      if (take > 0) {
        if (this.lineText.length + take > MAX_LINE_BYTES) throw new Error("CroakE2E: HTTP header line too large");
        this.lineText += this.lineTD.decode(p.subarray(0, take), { stream: true });
        this.skip(take);
      }
      return null;
    }
  }

          configure(head                  )       {
    if (this.noBody || head.status === 204 || head.status === 304 || (head.status >= 100 && head.status < 200)) {
      this.mode = "done";
      return;
    }
    const te = head.headers.filter(([k]) => k === "transfer-encoding").map(([, v]) => v.toLowerCase());
    if (te.length > 0 && te[te.length - 1].split(",").map((s) => s.trim()).includes("chunked")) {
      this.mode = "chunked";
      this.chunkState = "size";
      return;
    }
    const cls = head.headers.filter(([k]) => k === "content-length").map(([, v]) => v.trim());
    if (cls.length > 1) throw new Error("CroakE2E: duplicate Content-Length");
    if (cls.length === 1) {
      if (!/^\d+$/.test(cls[0])) throw new Error("CroakE2E: invalid Content-Length");
      this.remaining = Number(cls[0]);
      if (!Number.isSafeInteger(this.remaining)) throw new Error("CroakE2E: Content-Length too large");
      this.mode = this.remaining === 0 ? "done" : "length";
      return;
    }
    this.mode = "close";
  }

  async readHead()                            {
    for (;;) {
      const p = this.pending();
      const idx = indexOfSeq(p, CRLF2);
      if (idx >= 0) {
        if (this.headText.length + idx > MAX_HEAD_BYTES) throw new Error("CroakE2E: HTTP header block too large");
        this.headText += this.headTD.decode(p.subarray(0, idx), { stream: true });
        const text = this.headText + this.headTD.decode();
        this.headText = "";
        const head = parseHead(text);
        this.skip(idx + 4);
        if (head.status >= 100 && head.status < 200 && head.status !== 101) continue;
        this.configure(head);
        return head;
      }
      const take = Math.max(0, p.byteLength - 3);
      if (take > 0) {
        if (this.headText.length + take > MAX_HEAD_BYTES) throw new Error("CroakE2E: HTTP header block too large");
        this.headText += this.headTD.decode(p.subarray(0, take), { stream: true });
        this.skip(take);
      }
      if (this.eof) throw new Error("CroakE2E: truncated HTTP response headers");
      const chunk = await this.readPlaintext();
      if (chunk === null) this.eof = true;
      else this.append(chunk);
    }
  }

          parseChunked()                    {
    for (;;) {
      const p = this.pending();
      if (this.chunkState === "size") {
        const line = this.takeLine();
        if (line === null) return null;
        const token = line.split(";")[0].trim();
        if (!/^[0-9a-fA-F]+$/.test(token)) throw new Error("CroakE2E: invalid chunk size");
        const size = parseInt(token, 16);
        if (!Number.isSafeInteger(size)) throw new Error("CroakE2E: chunk size too large");
        if (size === 0) { this.chunkState = "trailers"; continue; }
        this.remaining = size;
        this.chunkState = "data";
        continue;
      }
      if (this.chunkState === "data") {
        if (p.byteLength === 0) return null;
        const n = Math.min(p.byteLength, this.remaining);
        const out = p.subarray(0, n);
        this.skip(n);
        this.remaining -= n;
        if (this.remaining === 0) this.chunkState = "crlf";
        return out;
      }
      if (this.chunkState === "crlf") {
        if (p.byteLength < 2) return null;
        if (p[0] !== 0x0d || p[1] !== 0x0a) throw new Error("CroakE2E: malformed chunk terminator");
        this.skip(2);
        this.chunkState = "size";
        continue;
      }
      const line = this.takeLine();
      if (line === null) return null;
      if (line.length === 0) this.mode = "done";
      return null;
    }
  }

  async readBody()                             {
    for (;;) {
      if (this.mode === "done") return null;
      const p = this.pending();
      if (this.mode === "length") {
        if (p.byteLength > 0) {
          const n = Math.min(p.byteLength, this.remaining);
          const out = p.subarray(0, n);
          this.skip(n);
          this.remaining -= n;
          if (this.remaining === 0) this.mode = "done";
          return out;
        }
      } else if (this.mode === "close") {
        if (p.byteLength > 0) {
          const out = p;
          this.skip(p.byteLength);
          return out;
        }
      } else if (this.mode === "chunked") {
        const out = this.parseChunked();
        if (out !== null) return out;
        if (this.mode === "done") return null;
      }
      if (this.eof) {
        if (this.mode === "close") { this.mode = "done"; return null; }
        throw new Error("CroakE2E: truncated HTTP response body");
      }
      const chunk = await this.readPlaintext();
      if (chunk === null) this.eof = true;
      else this.append(chunk);
    }
  }
}

function toBase64(bytes            )         {
  let bin = "";
  for (let i = 0; i < bytes.byteLength; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function fromBase64(text        )             {
  const bin = atob(text);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function encodeWSFrame(
  data            , opcode        , masked         , fin = true,
  dest             , destOff = 0,
)             {
  const len = data.byteLength;
  const headerLen = 2 + (len < 126 ? 0 : len < 65536 ? 2 : 8) + (masked ? 4 : 0);
  const out = dest ?? new Uint8Array(headerLen + len);
  out[destOff] = (fin ? 0x80 : 0) | (opcode & 0x0f);
  let off = destOff + 2;
  const dv = new DataView(out.buffer, out.byteOffset);
  if (len < 126) out[destOff + 1] = (masked ? 0x80 : 0) | len;
  else if (len < 65536) {
    out[destOff + 1] = (masked ? 0x80 : 0) | 126;
    dv.setUint16(off, len, false);
    off += 2;
  } else {
    out[destOff + 1] = (masked ? 0x80 : 0) | 127;
    dv.setBigUint64(off, BigInt(len), false);
    off += 8;
  }
  const body = destOff + headerLen;
  if (masked) {
    const key = new Uint8Array(4);
    globalThis.crypto?.getRandomValues(key);
    out.set(key, off);
    const src = new DataView(data.buffer, data.byteOffset, len);
    const word = key[0] | (key[1] << 8) | (key[2] << 16) | (key[3] << 24);
    let i = 0;
    for (; i + 4 <= len; i += 4) dv.setUint32(body + i, (src.getUint32(i, true) ^ word) >>> 0, true);
    for (; i < len; i++) out[body + i] = data[i] ^ key[i & 3];
  } else out.set(data, body);
  return dest ? out.subarray(destOff, body + len) : out;
}

function unmaskWS(payload            , mask            )             {
  const len = payload.byteLength;
  const out = new Uint8Array(len);
  const src = new DataView(payload.buffer, payload.byteOffset, len);
  const dst = new DataView(out.buffer);
  const word = mask[0] | (mask[1] << 8) | (mask[2] << 16) | (mask[3] << 24);
  let i = 0;
  for (; i + 4 <= len; i += 4) dst.setUint32(i, (src.getUint32(i, true) ^ word) >>> 0, true);
  for (; i < len; i++) out[i] = payload[i] ^ mask[i & 3];
  return out;
}

class WSFrameParser {
          buf             = EMPTY;
          off = 0;
          fragments               = [];
          fragmentBytes = 0;
          fragmentOpcode = 0;

  feed(chunk            )              {
    const messages              = [];
    const avail = this.buf.byteLength - this.off;
    if (chunk.byteLength > 0) {
      if (avail === 0) {
        this.buf = chunk;
        this.off = 0;
      } else {
        const next = new Uint8Array(avail + chunk.byteLength);
        next.set(this.buf.subarray(this.off));
        next.set(chunk, avail);
        this.buf = next;
        this.off = 0;
      }
    }
    for (;;) {
      const p = this.buf.subarray(this.off);
      if (p.byteLength < 2) break;
      const fin = (p[0] & 0x80) !== 0;
      const opcode = p[0] & 0x0f;
      const masked = (p[1] & 0x80) !== 0;
      if ((p[0] & 0x70) !== 0) throw new Error("CroakE2E: unsupported WebSocket RSV bits");
      let len = p[1] & 0x7f;
      let headerLen = 2;
      if (len === 126) {
        if (p.byteLength < 4) break;
        len = new DataView(p.buffer, p.byteOffset, 4).getUint16(2, false);
        headerLen = 4;
      } else if (len === 127) {
        if (p.byteLength < 10) break;
        const big = new DataView(p.buffer, p.byteOffset, 10).getBigUint64(2, false);
        if (big > BigInt(MAX_WS_MESSAGE)) throw new Error("CroakE2E: WebSocket frame too large");
        len = Number(big);
        headerLen = 10;
      }
      if (opcode >= 0x8 && (!fin || len > 125)) throw new Error("CroakE2E: invalid WebSocket control frame");
      const bodyOff = headerLen + (masked ? 4 : 0);
      const total = bodyOff + len;
      if (p.byteLength < total) break;
      let payload = p.subarray(bodyOff, total);
      if (masked) payload = unmaskWS(payload, p.subarray(headerLen, headerLen + 4));
      this.off += total;
      if (opcode === 0x9) { messages.push({ type: "ping" }); continue; }
      if (opcode === 0xa) { messages.push({ type: "pong" }); continue; }
      if (opcode === 0x8) {
        const code = payload.byteLength >= 2
          ? new DataView(payload.buffer, payload.byteOffset, 2).getUint16(0, false) : 1005;
        messages.push({ type: "close", code, reason: new TextDecoder().decode(payload.subarray(2)) });
        continue;
      }
      if (opcode === 0x1 || opcode === 0x2) {
        this.fragmentOpcode = opcode;
        this.fragments = [];
        this.fragmentBytes = 0;
      } else if (opcode !== 0x0 || this.fragmentOpcode === 0) {
        throw new Error("CroakE2E: unknown WebSocket opcode");
      }
      if (this.fragmentBytes + payload.byteLength > MAX_WS_MESSAGE) {
        throw new Error("CroakE2E: WebSocket message too large");
      }
      if (fin && this.fragments.length === 0) {
        const op = opcode === 0x0 ? this.fragmentOpcode : opcode;
        this.fragmentOpcode = 0;
        messages.push(op === 0x1 ? { type: "text", data: new TextDecoder().decode(payload) }
          : { type: "binary", data: payload });
        continue;
      }
      this.fragments.push(payload);
      this.fragmentBytes += payload.byteLength;
      if (fin) {
        const data = new Uint8Array(this.fragmentBytes);
        let pos = 0;
        for (const part of this.fragments) { data.set(part, pos); pos += part.byteLength; }
        const op = this.fragmentOpcode;
        this.fragments = [];
        this.fragmentBytes = 0;
        this.fragmentOpcode = 0;
        messages.push(op === 0x1 ? { type: "text", data: new TextDecoder().decode(data) } : { type: "binary", data });
      }
    }
    if (this.off >= this.buf.byteLength) { this.buf = EMPTY; this.off = 0; }
    else if (this.off > 65536 && this.off >= this.buf.byteLength - this.off) {
      this.buf = this.buf.slice(this.off);
      this.off = 0;
    }
    return messages;
  }
}

async function computeWSAccept(key        )                  {
  const data = await globalThis.crypto?.subtle?.digest("SHA-1", httpTE.encode(key + WS_GUID));
  if (!data) throw new Error("CroakE2E: WebCrypto SHA-1 unavailable for WebSocket handshake");
  return toBase64(new Uint8Array(data));
}

const CACERT_SHA256 = "5b5269f4a47f06c55c6b6517c8b029dc75bc0ac78a8cb7c1897a37193e947dff";
const CACERT_SIZE = 120438;
const TLS_IO_CAP = 16384;

                             
                             
                                  
                                                                          
                                                                  
                                            
                                                                                                                  
                                              
                                                                        
                                                                            
                                                
                                                                           
                                                                             
                                                                              
                                                                                  
                                             
                                            
  

const e2eTE = new TextEncoder();
const e2eTD = new TextDecoder();
const TLS_ERR_CAP = 4096;
const align16 = (n        )         => (n + 15) & ~15;

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function sha256JS(data            )         {
  const h = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);
  const padded = new Uint8Array(((data.byteLength + 9 + 63) >> 6) << 6);
  padded.set(data);
  padded[data.byteLength] = 0x80;
  const dv = new DataView(padded.buffer);
  const bits = data.byteLength * 8;
  dv.setUint32(padded.byteLength - 8, Math.floor(bits / 0x100000000), false);
  dv.setUint32(padded.byteLength - 4, bits >>> 0, false);
  const w = new Uint32Array(64);
  for (let off = 0; off < padded.byteLength; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const x = w[i - 15], y = w[i - 2];
      w[i] = (w[i - 16]
        + (((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3))
        + w[i - 7]
        + (((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10))) >>> 0;
    }
    let [a, b, c, d, e, f, g, hh] = h;
    for (let i = 0; i < 64; i++) {
      const t1 = (hh + (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7)))
        + ((e & f) ^ (~e & g)) + SHA256_K[i] + w[i]) >>> 0;
      const t2 = ((((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10)))
        + ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
      hh = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    const acc = [a, b, c, d, e, f, g, hh];
    for (let i = 0; i < 8; i++) h[i] = (h[i] + acc[i]) >>> 0;
  }
  return Array.from(h, (v) => v.toString(16).padStart(8, "0")).join("");
}

async function sha256Hex(data            )                  {
  const digest = globalThis.crypto?.subtle && await globalThis.crypto.subtle.digest("SHA-256", data);
  if (digest) return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
  return sha256JS(data);
}

async function verifyCABundle(bytes            , expected                = CACERT_SHA256)                      {
  if (expected === null) return bytes;
  if (expected === CACERT_SHA256 && bytes.byteLength !== CACERT_SIZE) {
    throw new Error(`CroakE2E: CA bundle size mismatch (${bytes.byteLength} != ${CACERT_SIZE})`);
  }
  if (await sha256Hex(bytes) !== expected) throw new Error("CroakE2E: CA bundle SHA-256 pin mismatch");
  return bytes;
}

class E2ETLSContext {
           exports               ;
           handle        ;

  constructor(exports               , caPem            , verify         ) {
    this.exports = exports;
    this.handle = exports.croak_tls_ctx_new();
    if (!this.handle) throw new Error("CroakE2E: croak_tls_ctx_new failed");
    let ptr = 0;
    try {
      ptr = exports.croak_scratch_alloc(caPem.byteLength);
      if (!ptr) throw new Error("CroakE2E: WASM scratch space exhausted");
      new Uint8Array(exports.memory.buffer, ptr, caPem.byteLength).set(caPem);
      if (exports.croak_tls_ctx_set_ca(this.handle, ptr, caPem.byteLength) !== 1) {
        throw new Error("CroakE2E: croak_tls_ctx_set_ca failed");
      }
      if (!verify && exports.croak_tls_ctx_set_verify(this.handle, 0) !== 1) {
        throw new Error("CroakE2E: croak_tls_ctx_set_verify failed");
      }
    } catch (err) {
      if (ptr) exports.croak_scratch_free(ptr);
      exports.croak_tls_ctx_free(this.handle);
      throw err;
    }
    exports.croak_scratch_free(ptr);
  }

  free()       {
    this.exports.croak_tls_ctx_free(this.handle);
  }
}

class E2ETLSConnection {
           handle        ;
           host        ;
           exports               ;
           ioPtr        ;
  hasOut = true;
                   ctx               ;
                   scratchPtr        ;
          freed = false;

  constructor(ctx               , host        , alpn        ) {
    this.ctx = ctx;
    this.exports = ctx.exports;
    this.host = host;
    const hostBytes = e2eTE.encode(host);
    const alpnBytes = e2eTE.encode(alpn);
    const hpLen = align16(hostBytes.byteLength);
    const apLen = align16(alpnBytes.byteLength);
    const scratchPtr = ctx.exports.croak_scratch_alloc(hpLen + apLen + TLS_IO_CAP);
    if (!scratchPtr) throw new Error("CroakE2E: WASM scratch space exhausted");
    this.scratchPtr = scratchPtr;
    this.ioPtr = scratchPtr + hpLen + apLen;
    const mem = new Uint8Array(ctx.exports.memory.buffer);
    mem.set(hostBytes, scratchPtr);
    mem.set(alpnBytes, scratchPtr + hpLen);
    this.handle = ctx.exports.croak_tls_conn_new(
      ctx.handle, scratchPtr, hostBytes.byteLength, scratchPtr + hpLen, alpnBytes.byteLength,
    );
    if (!this.handle) {
      ctx.exports.croak_scratch_free(scratchPtr);
      throw new Error("CroakE2E: croak_tls_conn_new failed");
    }
  }

  free()       {
    if (this.freed) return;
    this.freed = true;
    this.exports.croak_tls_conn_free(this.handle);
    this.exports.croak_scratch_free(this.scratchPtr);
  }

  error()         {
    const n = this.exports.croak_tls_conn_error(this.handle, this.ioPtr, TLS_ERR_CAP);
    return n > 0 ? e2eTD.decode(new Uint8Array(this.exports.memory.buffer, this.ioPtr, n)) : "";
  }

          fail(op        , code        )        {
    throw new Error(`CroakE2E: ${op} failed (${code}): ${this.error() || "TLS error"}`);
  }

  step()         {
    this.hasOut = true;
    return this.exports.croak_tls_conn_step(this.handle);
  }

  feed(ciphertext            )       {
    if (!ciphertext.byteLength) return;
    this.hasOut = true;
    const mem = new Uint8Array(this.exports.memory.buffer);
    for (let off = 0; off < ciphertext.byteLength; ) {
      const n = Math.min(TLS_IO_CAP, ciphertext.byteLength - off);
      mem.set(ciphertext.subarray(off, off + n), this.ioPtr);
      if (this.exports.croak_tls_conn_in(this.handle, this.ioPtr, n) !== 1) {
        this.fail("croak_tls_conn_in", 0);
      }
      off += n;
    }
  }

  drainTo(dest            )         {
    const cap = Math.min(dest.byteLength, MAX_CHUNK);
    const mem = new Uint8Array(this.exports.memory.buffer);
    let total = 0;
    while (total < cap) {
      const n = this.exports.croak_tls_conn_out(
        this.handle, this.ioPtr, Math.min(TLS_IO_CAP, cap - total),
      );
      if (n <= 0) { this.hasOut = false; break; }
      dest.set(mem.subarray(this.ioPtr, this.ioPtr + n), total);
      total += n;
    }
    if (total === cap) this.hasOut = true;
    return total;
  }

  write(plaintext            )         {
    const n = Math.min(plaintext.byteLength, TLS_IO_CAP);
    if (n > 0) new Uint8Array(this.exports.memory.buffer, this.ioPtr, n).set(plaintext.subarray(0, n));
    const ret = this.exports.croak_tls_conn_write(this.handle, this.ioPtr, n);
    if (ret > 0) this.hasOut = true;
    return ret;
  }

  writeWSFrame(plaintext            , opcode        , fin         )         {
    const mem = new Uint8Array(this.exports.memory.buffer);
    const frame = encodeWSFrame(plaintext, opcode, true, fin, mem.subarray(this.ioPtr, this.ioPtr + TLS_IO_CAP));
    const ret = this.exports.croak_tls_conn_write(this.handle, this.ioPtr, frame.byteLength);
    if (ret > 0) this.hasOut = true;
    return ret;
  }

  read()                                      {
    const n = this.exports.croak_tls_conn_read(this.handle, this.ioPtr, TLS_IO_CAP);
    if (n > 0) return { data: new Uint8Array(this.exports.memory.buffer, this.ioPtr, n).slice(), eof: false };
    if (n === -1) return { eof: true };
    if (n === 0) return { eof: false };
    this.fail("croak_tls_conn_read", n);
  }

  peerSPKI()             {
    const n = this.exports.croak_tls_conn_peer_spki(this.handle, this.ioPtr, TLS_ERR_CAP);
    if (n <= 0) throw new Error("CroakE2E: croak_tls_conn_peer_spki failed");
    return new Uint8Array(this.exports.memory.buffer, this.ioPtr, n).slice();
  }
}

const TUNNEL_SHARED_IN = new Uint8Array(MAX_CHUNK);
const TUNNEL_SHARED_OUT = new Uint8Array(MAX_CHUNK);
const TUNNEL_CREDIT_BATCH = 2 * MAX_CHUNK;

                                                        

                         
                      
                                                            
                                         
                                   
                    

                           
                                                      
                                                  
                                                    
  

                      
                      
                                
                  
                               
                                               
                          
                                                                   
                         
                
  

function abortError()               {
  return new DOMException("The operation was aborted.", "AbortError");
}

class TunnelCore                   {
  credits = 0;
           ready               ;
          opened = false;
          closed = false;
          failure               = null;
          consumed = 0;
          cipherQueue               = [];
          pending                    = null;
          pendingOff = 0;
          creditWaiters                 = [];
          dataWaiter                      = null;
          settleOpen                      = null;
          rejectOpen                       = () => {};
           id        ;
                   hooks             ;
                   closeReason        ;
                   creditMode                     ;
                   creditChunk        ;
                   creditBatch        ;

  constructor(id        , hooks             , closeReason        ,
    creditMode                      = "bytes", creditChunk = MAX_CHUNK, creditBatch = TUNNEL_CREDIT_BATCH) {
    this.id = id;
    this.hooks = hooks;
    this.closeReason = closeReason;
    this.creditMode = creditMode;
    this.creditChunk = creditChunk;
    this.creditBatch = creditBatch;
    this.ready = new Promise      ((resolve, reject) => {
      this.settleOpen = resolve;
      this.rejectOpen = reject;
    });
  }

  onEvent(ev             )       {
    switch (ev.type) {
      case "opened":
        if (this.opened) return;
        this.opened = true;
        this.settleOpen?.();
        this.settleOpen = null;
        break;
      case "credit":
        if (ev.absolute) this.credits = Math.max(0, ev.remaining);
        else this.credits += ev.remaining;
        for (const w of this.creditWaiters.splice(0)) w();
        break;
      case "data":
        this.cipherQueue.push(ev.payload);
        const w = this.dataWaiter;
        this.dataWaiter = null;
        w?.();
        break;
      case "error":
        this.fail(ev.error);
        break;
      case "end":
        this.closed = true;
        const dw = this.dataWaiter;
        this.dataWaiter = null;
        dw?.();
        break;
    }
  }

  fail(err       )       {
    if (this.failure) return;
    this.failure = err;
    this.closed = true;
    this.rejectOpen(err);
    for (const w of this.creditWaiters.splice(0)) w();
    const dw = this.dataWaiter;
    this.dataWaiter = null;
    dw?.();
  }

  abort()       {
    if (!this.closed && !this.failure) this.hooks.sendClose(this.id, this.closeReason);
    this.fail(abortError());
  }

  async nextCiphertext()                             {
    for (;;) {
      if (this.failure) throw this.failure;
      const first = this.cipherQueue.shift();
      if (first) {
        let out = first;
        if (first.byteLength < MAX_CHUNK && this.cipherQueue.length > 0) {
          let len = first.byteLength;
          TUNNEL_SHARED_IN.set(first);
          while (this.cipherQueue.length > 0 && len < MAX_CHUNK) {
            const c = this.cipherQueue[0];
            const n = Math.min(c.byteLength, MAX_CHUNK - len);
            TUNNEL_SHARED_IN.set(c.subarray(0, n), len);
            len += n;
            if (n < c.byteLength) { this.cipherQueue[0] = c.subarray(n); break; }
            this.cipherQueue.shift();
          }
          out = TUNNEL_SHARED_IN.subarray(0, len);
        }
        this.consumed += out.byteLength;
        if (this.hooks.sendCredit && this.consumed >= this.creditBatch) {
          this.hooks.sendCredit(this.id, this.consumed);
          this.consumed = 0;
        }
        return out;
      }
      if (this.closed) return null;
      await new Promise      ((resolve) => { this.dataWaiter = resolve; });
    }
  }

  outBuffer()             {
    return TUNNEL_SHARED_OUT;
  }

  sendBuffered(buf            , len        )                       {
    if (this.pending) {
      const copy = buf.slice(0, len);
      return this.drainPending().then(() => this.sendBuffered(copy, copy.byteLength));
    }
    let off = 0;
    while (off < len && this.credits > 0 && !this.failure) {
      const n = this.creditMode === "packets"
        ? Math.min(this.creditChunk, len - off)
        : Math.min(this.credits, MAX_CHUNK, len - off);
      this.credits -= this.creditMode === "packets" ? 1 : n;
      this.hooks.sendData(this.id, buf.subarray(off, off + n));
      off += n;
    }
    if (this.failure) return Promise.reject(this.failure);
    if (off < len) {
      this.pending = buf.slice(off, len);
      this.pendingOff = 0;
      return this.drainPending();
    }
    return null;
  }

          async drainPending()                {
    while (this.pending !== null) {
      while (this.credits <= 0 && !this.failure) {
        await new Promise      ((resolve) => this.creditWaiters.push(resolve));
      }
      if (this.failure) throw this.failure;
      const p = this.pending;
      const n = this.creditMode === "packets"
        ? Math.min(this.creditChunk, p.byteLength - this.pendingOff)
        : Math.min(this.credits, MAX_CHUNK, p.byteLength - this.pendingOff);
      this.credits -= this.creditMode === "packets" ? 1 : n;
      this.hooks.sendData(this.id, p.subarray(this.pendingOff, this.pendingOff + n));
      this.pendingOff += n;
      if (this.pendingOff >= p.byteLength) { this.pending = null; this.pendingOff = 0; }
    }
  }
}

const WISP_CONNECT = 0x01         ;
const WISP_DATA = 0x02         ;
const WISP_CONTINUE = 0x03         ;
const WISP_CLOSE = 0x04         ;
const WISP_INFO = 0x05         ;
const WISP_STREAM_TCP = 0x01         ;
const WISP_CLOSE_VOLUNTARY = 0x02         ;
const WISP_MAJOR = 2         ;
const WISP_MINOR = 0         ;

const wispTE = new TextEncoder();
const wispTD = new TextDecoder();

                                                                                 

function encodeWispPacket(type        , streamId        , payload             = new Uint8Array(0))             {
  if (!Number.isInteger(streamId) || streamId < 0 || streamId > 0xffffffff) {
    throw new RangeError("CroakE2E: invalid Wisp stream id");
  }
  const out = new Uint8Array(5 + payload.byteLength);
  out[0] = type;
  new DataView(out.buffer).setUint32(1, streamId, true);
  if (payload.byteLength) out.set(payload, 5);
  return out;
}

function decodeWispPacket(data            )             {
  if (data.byteLength < 5) throw new RangeError("CroakE2E: truncated Wisp packet");
  const type = data[0];
  if (type < WISP_CONNECT || type > WISP_INFO) throw new RangeError(`CroakE2E: invalid Wisp packet type ${type}`);
  return {
    type,
    streamId: new DataView(data.buffer, data.byteOffset, 5).getUint32(1, true),
    payload: data.subarray(5),
  };
}

function encodeWispInfo(major = WISP_MAJOR, minor = WISP_MINOR, extensions = new Uint8Array(0))             {
  const out = new Uint8Array(2 + extensions.byteLength);
  out[0] = major;
  out[1] = minor;
  if (extensions.byteLength) out.set(extensions, 2);
  return out;
}

function encodeWispConnect(host        , port        )             {
  const name = wispTE.encode(host);
  const out = new Uint8Array(3 + name.byteLength);
  out[0] = WISP_STREAM_TCP;
  new DataView(out.buffer).setUint16(1, port, true);
  out.set(name, 3);
  return out;
}

function decodeWispConnect(payload            )                                                         {
  if (payload.byteLength < 3) throw new RangeError("CroakE2E: truncated Wisp CONNECT payload");
  return {
    streamType: payload[0],
    port: new DataView(payload.buffer, payload.byteOffset, 3).getUint16(1, true),
    hostname: wispTD.decode(payload.subarray(3)),
  };
}

function encodeWispContinue(remaining        )             {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, remaining, true);
  return out;
}

function decodeWispContinue(payload            )         {
  if (payload.byteLength < 4) throw new RangeError("CroakE2E: truncated Wisp CONTINUE payload");
  return new DataView(payload.buffer, payload.byteOffset, 4).getUint32(0, true);
}

function encodeWispClose(reason        )             {
  return new Uint8Array([reason]);
}

function decodeWispClose(payload            )         {
  if (payload.byteLength < 1) throw new RangeError("CroakE2E: truncated Wisp CLOSE payload");
  return payload[0];
}

                            
                                                                             
                                                                                
  

class WispTunnel extends TunnelCore {
                   io              ;
          streamOpened = false;

  constructor(io              , id        ) {
    super(id, {
      sendData: (sid, payload) => io.sendPacket(WISP_DATA, sid, payload),
      sendClose: (sid, reason) => io.trySendPacket(WISP_CLOSE, sid, encodeWispClose(reason)),
    }, WISP_CLOSE_VOLUNTARY, "packets", TLS_IO_CAP, 0);
    this.io = io;
  }

  open(desc            )       {
    this.io.sendPacket(WISP_CONNECT, this.id, encodeWispConnect(desc.host, desc.port));
    this.streamOpened = true;
    this.onEvent({ type: "opened" });
  }

  onPacket(p            )       {
    switch (p.type) {
      case WISP_DATA:
        this.onEvent({ type: "data", payload: p.payload });
        break;
      case WISP_CONTINUE:
        if (!this.streamOpened) { this.streamOpened = true; this.onEvent({ type: "opened" }); }
        this.onEvent({ type: "credit", remaining: decodeWispContinue(p.payload), absolute: true });
        break;
      case WISP_CLOSE: {
        const reason = decodeWispClose(p.payload);
        if (reason >= 0x41) this.onEvent({ type: "error", error: new Error(`CroakE2E: Wisp stream closed (${reason})`) });
        else this.onEvent({ type: "end" });
        break;
      }
    }
  }
}

const sessionTE = new TextEncoder();
const CLOSE_ABNORMAL = 1006;
const WS_FORBIDDEN_HEADERS = new Set([
  "upgrade", "connection", "keep-alive", "proxy-connection",
  "sec-websocket-key", "sec-websocket-version", "sec-websocket-accept", "host",
]);

                                  
                        
                                                 
                                            
                                             
                                                
                                                                   
                                         
                                                                                           
                                                                                                          
                                                                                    
  

class E2EWSSession {
          tunnel                = null;
          conn                          = null;
          sendChain                = Promise.resolve();
          pendingFrames                                         = [];
          opened = false;
          closed = false;
          session                               = null;
                   transport                    ;                  url     ;
                   protocols          ;                  requestHeaders            ;
                   onopen                                                ;
                   onmessage                                   ;
                   onclose                                        ;
                   onerror                         ;

  constructor(transport                    , url     , protocols          , requestHeaders            ,
    onopen                                                , onmessage                                   ,
    onclose                                        , onerror                         ) {
    this.transport = transport; this.url = url; this.protocols = protocols; this.requestHeaders = requestHeaders;
    this.onopen = onopen; this.onmessage = onmessage; this.onclose = onclose; this.onerror = onerror;
  }

  start()       {
    void this.run().catch((err) => {
      const msg = err instanceof Error ? err.message : String(err);
      this.onerror(msg); this.finish(CLOSE_ABNORMAL, msg);
    });
  }

  send(data                   )       {
    if (this.closed) return;
    let bytes                    = null;
    let opcode = 0x2;
    if (typeof data === "string") { bytes = sessionTE.encode(data); opcode = 0x1; }
    else if (data instanceof Uint8Array) bytes = data;
    else if (data instanceof ArrayBuffer) bytes = new Uint8Array(data);
    else if (ArrayBuffer.isView(data)) bytes = new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
    else if (typeof Blob !== "undefined" && data instanceof Blob) {
      this.sendChain = this.sendChain.then(async () => {
        if (!this.closed) this.send(new Uint8Array(await data.arrayBuffer()));
      });
      return;
    } else throw new TypeError("CroakE2E: unsupported WebSocket send data");
    const payload = bytes ?? new Uint8Array(0);
    if (!this.opened && !this.closed) { this.pendingFrames.push({ data: payload, opcode }); return; }
    this.enqueue(() => this.flushWS(payload, opcode));
  }

  close(code        , reason        )       {
    if (this.closed) return;
    const reasonBytes = sessionTE.encode(reason);
    const payload = new Uint8Array(2 + reasonBytes.byteLength);
    new DataView(payload.buffer).setUint16(0, code, false);
    payload.set(reasonBytes, 2);
    this.enqueue(() => this.flushWS(payload, 0x8));
    this.sendChain.finally(() => this.tunnel?.abort()).catch(() => {});
    this.finish(code, reason);
  }

          flushWS(data            , opcode        )                {
    if (!this.opened || !this.tunnel || !this.conn) return Promise.resolve();
    return this.transport.writeWSMessage(this.tunnel, this.conn, data, opcode);
  }

          enqueue(fn                     )       {
    this.sendChain = this.sendChain.then(fn, fn).catch(() => {});
  }

          finish(code        , reason        )       {
    if (this.closed) return;
    this.closed = true;
    this.opened = false;
    if (this.session) this.transport.removeSession(this.session);
    this.conn?.free();
    this.onclose(code, reason);
  }

          async run()                {
    if (this.url.protocol !== "wss:") throw new Error("CroakE2E: connect() requires wss: (all traffic is TLS ciphertext)");
    await this.transport.init();
    if (!globalThis.crypto?.getRandomValues || !globalThis.crypto?.subtle) {
      throw new Error("CroakE2E: WebCrypto required for WebSocket handshake");
    }
    const keyBytes = new Uint8Array(16);
    globalThis.crypto.getRandomValues(keyBytes);
    const key = toBase64(keyBytes);
    const headers             = [
      ["Upgrade", "websocket"], ["Connection", "Upgrade"],
      ["Sec-WebSocket-Key", key], ["Sec-WebSocket-Version", "13"],
    ];
    if (this.protocols.length > 0) headers.push(["Sec-WebSocket-Protocol", this.protocols.join(", ")]);
    for (const [k, v] of this.requestHeaders) {
      if (!WS_FORBIDDEN_HEADERS.has(k.toLowerCase())) headers.push([k, v]);
    }
    const host = this.url.hostname.replace(/^\[|\]$/g, "");
    const port = Number(this.url.port) || 443;
    const tunnel = this.transport.openTunnel(host, port);
    const conn = this.transport.createTLS(host);
    this.tunnel = tunnel;
    this.conn = conn;
    this.session = { abort: () => tunnel.abort() };
    this.transport.addSession(this.session);
    try {
      await this.transport.handshake(tunnel, conn);
      this.transport.checkPin(conn);
      await this.transport.writePlaintext(tunnel, conn, serializeHTTPRequest(this.url, "GET", null, headers, "Upgrade"));
      const reader = new HTTPResponseReader(() => this.transport.readPlaintext(tunnel, conn));
      const head = await reader.readHead();
      const get = (name        ) => head.headers.filter(([k]) => k === name).map(([, v]) => v);
      const accept = get("sec-websocket-accept")[0] ?? "";
      if (head.status !== 101 || get("upgrade")[0]?.toLowerCase() !== "websocket" ||
          !get("connection").some((v) => v.toLowerCase().includes("upgrade")) ||
          accept !== await computeWSAccept(key)) {
        throw new Error(`CroakE2E: WebSocket upgrade rejected (${head.status})`);
      }
      this.opened = true;
      for (const { data, opcode } of this.pendingFrames.splice(0)) {
        this.enqueue(() => this.flushWS(data, opcode));
      }
      this.onopen(get("sec-websocket-protocol")[0] ?? "", get("sec-websocket-extensions")[0] ?? "");
      const parser = new WSFrameParser();
      const empty = new Uint8Array(0);
      for (;;) {
        const chunk = await this.transport.readPlaintext(tunnel, conn);
        if (chunk === null) { this.finish(CLOSE_ABNORMAL, "connection closed"); return; }
        for (const msg of parser.feed(chunk)) {
          if (msg.type === "text") this.onmessage(msg.data);
          else if (msg.type === "binary") this.onmessage(msg.data.slice().buffer);
          else if (msg.type === "ping") this.enqueue(() => this.flushWS(empty, 0xa));
          else if (msg.type === "close") {
            this.enqueue(() => this.flushWS(empty, 0x8));
            this.finish(msg.code, msg.reason);
            return;
          }
        }
      }
    } catch (err) {
      if (!this.closed) throw err;
    }
  }
}

let embeddedWasmBytes                    = null;
let embeddedCABytes                    = null;

                                            

const wsTE = new TextEncoder();
const toSocketBytes = (data         )                    => {
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  if (typeof data === "string") return wsTE.encode(data);
  return null;
};

class Croak                           {
  static setEmbeddedAssets(wasmBytes            , caBytes            )       {
    embeddedWasmBytes = wasmBytes.byteLength > 0 ? wasmBytes : null;
    embeddedCABytes = caBytes.byteLength > 0 ? caBytes : null;
  }

  meta()                        { return {}; }

  ready = false;
  core                       = null;
          socket                   = null;
          nextID = 1;
          wispWindow = 0;
          tunnels = new Map                ();
          sessions = new Set                ();
          opening                       = null;
                   WS                  ;
                   endpoint         ;
                   wasmURL         ;                  wasmBytes             ;
                   caURL         ;                  caPem                      ;
                   caSHA256               ;
                   verify         ;                  pinSPKI                      ;
                   tlsCore                ;

  constructor(opts              ) {
    this.endpoint = opts.endpoint;
    this.WS = opts.WebSocket ?? globalThis.WebSocket;
    this.wasmURL = opts.wasmURL; this.wasmBytes = opts.wasmBytes;
    this.caURL = opts.caURL; this.caPem = opts.caPem;
    this.caSHA256 = opts.caSHA256 === undefined ? CACERT_SHA256 : opts.caSHA256;
    this.verify = opts.verify ?? true; this.pinSPKI = opts.pinSPKI;
    this.tlsCore = opts.tlsCore;
    if (!this.WS) throw new Error("CroakE2E: no WebSocket implementation available");
  }

  async init()                {
    if (this.ready && this.socket?.readyState === this.WS.OPEN && this.core) return;
    if (this.opening) return this.opening;
    this.opening = (async () => {
      const explicitWasm = this.wasmURL !== undefined || this.wasmBytes !== undefined;
      const exports = this.tlsCore ?? (await loadCroakFullCore(explicitWasm
        ? { wasmURL: this.wasmURL, wasmBytes: this.wasmBytes }
        : { wasmBytes: embeddedWasmBytes ?? undefined },
      )).full                            ;
      const ca = await this.loadCA();
      if (!this.core) this.core = new E2ETLSContext(exports, ca, this.verify);
      const url = this.wispURL();
      await new Promise      ((resolve, reject) => {
        const ws = new this.WS(url, "wisp-v2");
        ws.binaryType = "arraybuffer";
        let settled = false;
        let infoReceived = false;
        let infoSent = false;
        let continueReceived = false;
        const rejectHandshake = (msg        ) => {
          if (!settled) { settled = true; reject(new Error(msg)); }
        };
        const settleOpen = () => {
          if (settled) return;
          settled = true;
          this.socket = ws;
          this.ready = true;
          resolve();
        };
        ws.onopen = () => { this.socket = ws; };
        ws.onerror = () => rejectHandshake("CroakE2E: Wisp WebSocket error");
        ws.onclose = () => {
          this.ready = false;
          this.socket = null;
          this.wispWindow = 0;
          rejectHandshake("CroakE2E: Wisp WebSocket closed before open");
          this.failAll("CroakE2E: Wisp WebSocket closed");
        };
        ws.onmessage = (ev) => {
          const bytes = toSocketBytes(ev.data);
          if (!bytes) return;
          let p;
          try { p = decodeWispPacket(bytes); } catch { return; }
          if (p.streamId === 0) {
            if (p.type === WISP_INFO && !infoReceived) {
              if (p.payload[0] !== WISP_MAJOR) {
                rejectHandshake("CroakE2E: unsupported Wisp version");
                return;
              }
              infoReceived = true;
              if (!infoSent) { infoSent = true; this.trySendPacket(WISP_INFO, 0, encodeWispInfo()); }
              if (continueReceived) settleOpen();
            } else if (p.type === WISP_CONTINUE && !continueReceived) {
              this.wispWindow = decodeWispContinue(p.payload);
              continueReceived = true;
              if (infoReceived) settleOpen();
            }
            return;
          }
          const tunnel = this.tunnels.get(p.streamId);
          if (tunnel instanceof WispTunnel) tunnel.onPacket(p);
        };
      });
    })().finally(() => { this.opening = null; });
    return this.opening;
  }

  close()       {
    this.failAll("CroakE2E: transport closed");
    this.socket?.close();
    this.socket = null;
    this.ready = false;
    this.core?.free();
    this.core = null;
  }

          async loadCA()                      {
    let ca            ;
    if (this.caPem !== undefined) {
      ca = typeof this.caPem === "string" ? wsTE.encode(this.caPem) : this.caPem;
    } else if (this.caURL !== undefined) {
      const res = await fetch(this.caURL);
      if (!res.ok) throw new Error(`CroakE2E: failed to fetch CA bundle ${this.caURL} (${res.status})`);
      ca = new Uint8Array(await res.arrayBuffer());
    } else if (embeddedCABytes) {
      ca = embeddedCABytes;
    } else {
      const url = "/dist/cacert.bin";
      const res = await fetch(url);
      if (!res.ok) throw new Error(`CroakE2E: failed to fetch CA bundle ${url} (${res.status})`);
      ca = new Uint8Array(await res.arrayBuffer());
    }
    return verifyCABundle(ca, this.caSHA256);
  }

          wispURL()         {
    if (this.endpoint) return this.endpoint;
    const loc = globalThis.location;
    if (!loc) throw new Error("CroakE2E: Wisp endpoint is required");
    const scheme = loc.protocol === "https:" ? "wss:" : "ws:";
    return `${scheme}//${loc.host}/wisp/`;
  }

          failAll(reason        )       {
    const err = new Error(reason);
    for (const s of this.sessions) s.abort();
    this.sessions.clear();
    for (const t of this.tunnels.values()) t.fail(err);
    this.tunnels.clear();
  }

  sendPacket(type        , streamId        , payload             )       {
    const ws = this.socket;
    if (!ws || ws.readyState !== ws.OPEN) throw new Error("CroakE2E: Wisp WebSocket is not open");
    ws.send(encodeWispPacket(type, streamId, payload));
  }

  trySendPacket(type        , streamId        , payload             )       {
    try { this.sendPacket(type, streamId, payload); } catch {}
  }

  addSession(s                )       { this.sessions.add(s); }
  removeSession(s                )       { this.sessions.delete(s); }

  openTunnel(host        , port        )         {
    const id = this.nextID++;
    const tunnel = new WispTunnel(this, id);
    tunnel.credits = this.wispWindow;
    this.tunnels.set(id, tunnel);
    tunnel.open({ host, port });
    return tunnel;
  }

  createTLS(host        )                   {
    if (!this.core) throw new Error("CroakE2E: transport not initialized");
    return new E2ETLSConnection(this.core, host, "http/1.1");
  }

  async handshake(tunnel        , conn                  )                {
    await tunnel.ready;
    for (;;) {
      const step = conn.step();
      const flush = this.flushTLS(tunnel, conn);
      if (flush) await flush;
      if (step === 1) return;
      if (step < 0) throw new Error(`CroakE2E: TLS handshake failed: ${conn.error() || step}`);
      const chunk = await tunnel.nextCiphertext();
      if (chunk === null) throw new Error("CroakE2E: Wisp stream closed during TLS handshake");
      conn.feed(chunk);
    }
  }

  checkPin(conn                  )       {
    if (this.pinSPKI === undefined) return;
    const expected = typeof this.pinSPKI === "string"
      ? (this.pinSPKI.startsWith("0x") ? fromBase64(this.pinSPKI.slice(2)) : fromBase64(this.pinSPKI))
      : this.pinSPKI;
    const actual = conn.peerSPKI();
    if (actual.byteLength !== expected.byteLength) throw new Error("CroakE2E: peer SPKI pin mismatch");
    let diff = 0;
    for (let i = 0; i < actual.byteLength; i++) diff |= actual[i] ^ expected[i];
    if (diff !== 0) throw new Error("CroakE2E: peer SPKI pin mismatch");
  }

          flushTLS(tunnel        , conn                  )                       {
    if (!conn.hasOut) return null;
    const buf = tunnel.outBuffer();
    const n = conn.drainTo(buf);
    return n > 0 ? tunnel.sendBuffered(buf, n) : null;
  }

  async writePlaintext(tunnel        , conn                  , bytes            )                {
    for (let off = 0; off < bytes.byteLength; ) {
      const n = conn.write(bytes.subarray(off));
      if (n > 0) {
        off += n;
        const flush = this.flushTLS(tunnel, conn);
        if (flush) await flush;
      } else if (n === 0) {
        const flush = this.flushTLS(tunnel, conn);
        if (flush) await flush;
        const step = conn.step();
        if (step < 0) throw new Error(`CroakE2E: TLS write failed: ${conn.error() || step}`);
      } else throw new Error(`CroakE2E: TLS write failed (${n}): ${conn.error()}`);
    }
    const flush = this.flushTLS(tunnel, conn);
    if (flush) await flush;
  }

  async writeWSMessage(tunnel        , conn                  , data            , opcode        )                {
    const cap = TLS_IO_CAP - 14;
    const len = data.byteLength;
    let off = 0;
    let first = true;
    for (;;) {
      const n = Math.min(cap, len - off);
      const last = off + n >= len;
      const ret = conn.writeWSFrame(data.subarray(off, off + n), first ? opcode : 0x0, last);
      if (ret <= 0) throw new Error(`CroakE2E: TLS write failed (${ret}): ${conn.error()}`);
      off += n;
      const flush = this.flushTLS(tunnel, conn);
      if (flush) await flush;
      if (last) break;
      first = false;
    }
  }

  async readPlaintext(tunnel        , conn                  )                             {
    for (;;) {
      const flush = this.flushTLS(tunnel, conn);
      if (flush) await flush;
      const r = conn.read();
      if (r.data) return r.data;
      if (r.eof) return null;
      const chunk = await tunnel.nextCiphertext();
      if (chunk === null) return null;
      conn.feed(chunk);
    }
  }

  async request(
    remote     ,
    method        ,
    body                 ,
    headers            ,
    signal                         ,
  )                                 {
    if (signal?.aborted) throw abortError();
    await this.init();
    if (remote.protocol !== "https:") {
      throw new Error("CroakE2E: request() requires https: (all tunnel traffic is TLS ciphertext)");
    }
    const host = remote.hostname.replace(/^\[|\]$/g, "");
    const port = Number(remote.port) || 443;
    const bodyBytes = await toBytes(body);
    if (signal?.aborted) throw abortError();
    const tunnel = this.openTunnel(host, port);
    const conn = this.createTLS(host);
    const session                 = { abort: () => tunnel.abort() };
    this.addSession(session);
    let controller                                                     = null;
    const onAbort = () => {
      try { controller?.error(abortError()); } catch {}
      session.abort();
    };
    signal?.addEventListener("abort", onAbort, { once: true });
    const cleanup = () => {
      this.removeSession(session);
      this.tunnels.delete(tunnel.id);
      conn.free();
      signal?.removeEventListener("abort", onAbort);
    };
    try {
      await this.handshake(tunnel, conn);
      this.checkPin(conn);
      const req = serializeHTTPRequest(remote, method, bodyBytes, headers);
      await this.writePlaintext(tunnel, conn, req);
      const reader = new HTTPResponseReader(
        () => this.readPlaintext(tunnel, conn),
        method.toUpperCase() === "HEAD",
      );
      const head = await reader.readHead();
      const stream = new ReadableStream            ({
        start: (c) => { controller = c; },
        pull: async (c) => {
          try {
            const chunk = await reader.readBody();
            if (chunk === null) {
              try { c.close(); } catch {}
              cleanup();
            } else c.enqueue(chunk);
          } catch (err) {
            try { c.error(err); } catch {}
            cleanup();
          }
        },
        cancel: () => { tunnel.abort(); cleanup(); },
      }, { highWaterMark: 1 });
      return {
        status: head.status,
        statusText: head.statusText,
        headers: rawResponseHeaders(head.headers),
        body: stream,
      };
    } catch (err) {
      cleanup();
      if (signal?.aborted) throw abortError();
      throw err;
    }
  }

  connect(
    url     ,
    protocols          ,
    requestHeaders            ,
    onopen                                                ,
    onmessage                                   ,
    onclose                                        ,
    onerror                         ,
  )                                                                              {
    const session = new E2EWSSession(
      this, url, protocols, requestHeaders, onopen, onmessage, onclose, onerror,
    );
    session.start();
    return [(data) => session.send(data), (code, reason) => session.close(code, reason)];
  }
}

export { CACERT_SHA256, CACERT_SIZE, CREDIT_STEP, CROAK_VERSION, Croak, CroakCore, CroakFullCore, E2ETLSConnection, E2ETLSContext, E2EWSSession, H3_FRAME_HEADERS, HEADER_BYTES, HTTPResponseReader, INITIAL_WINDOW, MAX_CHUNK, Op, TLS_IO_CAP, TUNNEL_CREDIT_BATCH, TUNNEL_SHARED_IN, TUNNEL_SHARED_OUT, TunnelCore, WISP_CLOSE, WISP_CLOSE_VOLUNTARY, WISP_CONNECT, WISP_CONTINUE, WISP_DATA, WISP_INFO, WISP_MAJOR, WISP_MINOR, WISP_STREAM_TCP, WSFrameParser, WispTunnel, abortError, computeWSAccept, decodeCredit, decodeFrame, decodeJSON, decodeWispClose, decodeWispConnect, decodeWispContinue, decodeWispPacket, encodeCredit, encodeFrame, encodeJSON, encodeWSFrame, encodeWispClose, encodeWispConnect, encodeWispContinue, encodeWispInfo, encodeWispPacket, fromBase64, loadCroakCore, loadCroakFullCore, rawResponseHeaders, serializeHTTPRequest, sha256Hex, toBase64, toBytes, verifyCABundle };
export default Croak;
