import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { extname, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { server as wisp, logging } from "@mercuryworkshop/wisp-js/server";

const PORT = 8080;
const HOST = "127.0.0.1";
const WISP_PATH = "/wisp/";
const DEFAULT_STATIC_ROOT = fileURLToPath(new URL("../../../dist/", import.meta.url));
const STATIC_ROOT = resolve(process.argv[2] ?? DEFAULT_STATIC_ROOT);

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".wasm": "application/wasm",
  ".bin": "application/octet-stream",
  ".svg": "image/svg+xml",
};

logging.set_level(logging.WARN);

const server = createServer(async (request, response) => {
  const pathname = new URL(request.url ?? "/", `http://${request.headers.host ?? HOST}`).pathname;
  let relativePath;
  try {
    relativePath = decodeURIComponent(pathname).replace(/^\/+/, "") || "index.html";
  } catch {
    response.writeHead(400, { "Content-Type": "text/plain; charset=utf-8" });
    response.end("Bad request");
    return;
  }

  const filePath = resolve(STATIC_ROOT, relativePath);
  if (!filePath.startsWith(STATIC_ROOT + sep)) {
    response.writeHead(403, { "Content-Type": "text/plain; charset=utf-8" });
    response.end("Forbidden");
    return;
  }

  try {
    const body = await readFile(filePath);
    response.writeHead(200, {
      "Content-Type": MIME_TYPES[extname(filePath)] ?? "application/octet-stream",
      "Cross-Origin-Resource-Policy": "cross-origin",
    });
    response.end(body);
  } catch {
    response.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
    response.end("Not found");
  }
});

server.on("upgrade", (request, socket, head) => {
  const pathname = new URL(request.url ?? "/", `http://${request.headers.host ?? HOST}`).pathname;
  if (pathname !== WISP_PATH) {
    socket.write("HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n");
    socket.destroy();
    return;
  }
  wisp.routeRequest(request, socket, head);
});

server.listen(PORT, HOST, () => {
  console.log(`Static host: http://${HOST}:${PORT}/`);
  console.log(`Wisp v2 endpoint: ws://${HOST}:${PORT}${WISP_PATH}`);
  console.log(`Static root: ${STATIC_ROOT}`);
});
