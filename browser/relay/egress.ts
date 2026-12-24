
import * as http from "node:http";
import * as https from "node:https";
import * as http2 from "node:http2";
import { randomBytes } from "node:crypto";
import { WSConnection, type WSMessage } from "./ws-server.ts";
import type { RawHeaders } from "../frame.ts";

const HOP_HEADERS = new Set([
  "host", "connection", "keep-alive", "transfer-encoding", "upgrade",
  "proxy-connection", "te", "trailer", "content-length",
]);

export type HTTPResult = {
  status: number;
  statusText: string;
  headers: RawHeaders;
  finalURL: string;
  redirected: boolean;
  body: AsyncIterable<Buffer>;
};

function filteredHeaders(headers: RawHeaders): RawHeaders {
  return headers.filter(([name]) => !HOP_HEADERS.has(name.toLowerCase()));
}

function toNodeHeaders(headers: RawHeaders): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [name, value] of headers) {
    const k = name.toLowerCase();
    if (out[k] !== undefined) out[k] += `, ${value}`;
    else out[k] = value;
  }
  return out;
}

function rawFromNodeHeaders(h: http.IncomingHttpHeaders | http2.IncomingHttpHeaders): RawHeaders {
  const out: RawHeaders = [];
  for (const [k, v] of Object.entries(h)) {
    if (v === undefined) continue;
    if (Array.isArray(v)) for (const item of v) out.push([k, item]);
    else out.push([k, String(v)]);
  }
  return out;
}

async function requestH2(
  url: URL,
  method: string,
  headers: RawHeaders,
  body: AsyncIterable<Buffer> | null,
  signal: AbortSignal,
): Promise<HTTPResult> {
  const session = http2.connect(url.origin);
  const sessionError = (err: Error) => stream.destroy(err);
  session.on("error", sessionError);
  const stream = session.request({
    ...toNodeHeaders(filteredHeaders(headers)),
    [http2.constants.HTTP2_HEADER_METHOD]: method,
    [http2.constants.HTTP2_HEADER_PATH]: url.pathname + url.search,
    [http2.constants.HTTP2_HEADER_AUTHORITY]: url.host,
    [http2.constants.HTTP2_HEADER_SCHEME]: url.protocol.slice(0, -1),
  });

  const abort = () => stream.close(http2.constants.NGHTTP2_CANCEL);
  signal.addEventListener("abort", abort, { once: true });
  const cleanup = () => {
    signal.removeEventListener("abort", abort);
    session.off("error", sessionError);
    session.close();
  };

  if (body) {
    for await (const chunk of body) {
      if (signal.aborted) break;
      if (!stream.write(chunk)) {
        await new Promise<void>((resolve) => stream.once("drain", resolve));
      }
    }
    stream.end();
  } else stream.end();

  const headersPromise = new Promise<http2.IncomingHttpHeaders>((resolve, reject) => {
    stream.once("response", resolve);
    stream.once("error", reject);
    stream.once("close", () => reject(new Error("CGT: H2 stream closed before response")));
  });
  const resHeaders = await headersPromise;
  stream.on("error", () => {});
  const status = Number(resHeaders[":status"] ?? 0);
  const statusText = http.STATUS_CODES[status] ?? "";
  const raw = rawFromNodeHeaders(resHeaders).filter(([k]) => !k.startsWith(":"));

  async function* chunks(): AsyncGenerator<Buffer> {
    try {
      for await (const chunk of stream) yield Buffer.from(chunk);
    } finally {
      cleanup();
    }
  }
  return {
    status,
    statusText,
    headers: raw,
    finalURL: url.href,
    redirected: false,
    body: chunks(),
  };
}

function requestH1(
  url: URL,
  method: string,
  headers: RawHeaders,
  body: AsyncIterable<Buffer> | null,
  signal: AbortSignal,
): Promise<HTTPResult> {
  return new Promise((resolve, reject) => {
    const mod = url.protocol === "https:" ? https : http;
    const req = mod.request(
      url,
      {
        method,
        headers: toNodeHeaders(filteredHeaders(headers)),
      },
      (res) => {
        resolve({
          status: res.statusCode ?? 0,
          statusText: res.statusMessage ?? http.STATUS_CODES[res.statusCode ?? 0] ?? "",
          headers: rawFromNodeHeaders(res.headers),
          finalURL: url.href,
          redirected: false,
          body: res,
        });
      },
    );
    const abort = () => req.destroy(new Error("CGT: request aborted"));
    signal.addEventListener("abort", abort, { once: true });
    req.once("error", reject);
    void (async () => {
      if (body) {
        for await (const chunk of body) {
          if (signal.aborted) break;
          if (!req.write(chunk)) {
            await new Promise<void>((r) => req.once("drain", r));
          }
        }
      }
      req.end();
    })().catch((err) => req.destroy(err));
  });
}

export async function fetchUpstream(
  urlStr: string,
  method: string,
  headers: RawHeaders,
  body: AsyncIterable<Buffer> | null,
  signal: AbortSignal,
): Promise<HTTPResult> {
  const current = new URL(urlStr);
  try {
    return current.protocol === "https:"
      ? await requestH2(current, method, headers, body, signal)
      : await requestH1(current, method, headers, body, signal);
  } catch (err) {
    if (current.protocol === "https:" && !signal.aborted) {
      return await requestH1(current, method, headers, body, signal);
    }
    throw err;
  }
}

export type UpstreamWS = {
  protocol: string;
  extensions: string;
  conn: WSConnection;
};

export function dialUpstreamWS(
  url: URL,
  protocols: string[],
  headers: RawHeaders,
  onMessage: (msg: WSMessage) => void,
  onClose: () => void,
): Promise<UpstreamWS> {
  return new Promise((resolve, reject) => {
    if (url.protocol !== "ws:" && url.protocol !== "wss:") {
      reject(new Error("CGT: WebSocket URL must be ws: or wss:"));
      return;
    }
    const mod = url.protocol === "wss:" ? https : http;
    const key = randomBytes(16).toString("base64");
    const h: Record<string, string> = {
      ...toNodeHeaders(filteredHeaders(headers)),
      Host: url.host,
      Upgrade: "websocket",
      Connection: "Upgrade",
      "Sec-WebSocket-Key": key,
      "Sec-WebSocket-Version": "13",
    };
    if (protocols.length > 0) h["Sec-WebSocket-Protocol"] = protocols.join(", ");
    const reqURL = new URL(url.href);
    reqURL.protocol = url.protocol === "wss:" ? "https:" : "http:";
    const req = mod.request(reqURL, { method: "GET", headers: h });
    req.once("upgrade", (res, socket) => {
      const conn = new WSConnection(socket, true, onMessage, onClose);
      resolve({
        protocol: String(res.headers["sec-websocket-protocol"] ?? ""),
        extensions: String(res.headers["sec-websocket-extensions"] ?? ""),
        conn,
      });
    });
    req.once("response", (res) => {
      reject(new Error(`CGT: upstream WebSocket handshake failed (${res.statusCode})`));
      res.resume();
    });
    req.once("error", reject);
    req.end();
  });
}
