
import http from "node:http";

function makeBody(len, seed = 0) {
  const b = Buffer.allocUnsafe(len);
  for (let i = 0; i < len; ++i) b[i] = (i * 31 + seed) & 0xff;
  return b;
}

export async function startUpstream(rng, listeners = 1) {
  const stats = { requests: 0, aborts: 0, bytesSent: 0 };
  const timers = new Set();
  const handler = (req, res) => {
    stats.requests++;
    const u = new URL(req.url, "http://127.0.0.1");
    const wait = Math.floor(rng() * 4);
    const send = () => {
      if (res.destroyed || res.writableEnded) return;
      const len = Math.max(0, Math.min(1 << 20, Number(u.searchParams.get("len")) || 0));
      if (u.pathname === "/post") {
        const parts = [];
        req.on("data", (c) => parts.push(c));
        req.on("end", () => {
          const body = Buffer.concat(parts);
          const echo = makeBody(Math.min(body.length, 65536), 7);
          const want = body.length ? (body[0] * 31 + 7) & 0xff : 0;
          const ok = body.length === 0 || (body.length <= 65536 && body.equals(echo));
          res.writeHead(ok ? 200 : 422, {
            "content-type": "application/octet-stream",
            "content-length": echo.length,
            "x-echo-len": String(body.length),
            "x-verified": ok ? "1" : "0",
            "x-via": "soak-upstream",
          });
          res.end(body.length <= 65536 ? echo : makeBody(65536, 7));
          stats.bytesSent += echo.length;
        });
        return;
      }
      if (u.pathname === "/slow") {
        const total = len || 128 * 1024;
        const chunks = 6;
        const chunkLen = Math.ceil(total / chunks);
        res.writeHead(200, {
          "content-type": "application/octet-stream",
          "content-length": total,
          "x-body-len": total,
          "x-via": "soak-upstream-slow",
        });
        let sent = 0;
        let i = 0;
        const step = () => {
          if (res.destroyed || res.writableEnded) return;
          const n = Math.min(chunkLen, total - sent);
          res.write(makeBody(n, sent & 0xff));
          stats.bytesSent += n;
          sent += n;
          if (sent >= total) { res.end(); timers.delete(t); return; }
          t = setTimeout(step, 8);
          timers.add(t);
        };
        let t = setTimeout(step, 15);
        timers.add(t);
        return;
      }
      if (u.pathname.startsWith("/status/")) {
        const status = Number(u.pathname.slice(8)) || 200;
        const body = makeBody(Math.min(len || 64, 65536), 3);
        res.writeHead(status, {
          "content-type": "application/octet-stream",
          "content-length": body.length,
          "x-body-len": body.length,
          "x-via": "soak-upstream",
        });
        res.end(body);
        stats.bytesSent += body.length;
        return;
      }
      const total = len || 1024;
      const body = makeBody(total, 1);
      res.writeHead(200, {
        "content-type": "application/octet-stream",
        "content-length": total,
        "x-body-len": total,
        "x-via": "soak-upstream",
      });
      res.end(body);
      stats.bytesSent += total;
    };
    if (wait > 0) {
      const t = setTimeout(send, wait);
      timers.add(t);
    } else {
      send();
    }
    res.on("close", () => { if (!res.writableEnded) stats.aborts++; });
  };
  const servers = [];
  for (let i = 0; i < listeners; ++i) {
    const server = http.createServer(handler);
    server.keepAliveTimeout = 15000;
    await new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", resolve);
    });
    servers.push(server);
  }
  const urls = servers.map((s) => `http://127.0.0.1:${s.address().port}`);
  return {
    port: servers[0].address().port,
    url: urls[0],
    urls,
    stats,
    close() {
      for (const t of timers) clearTimeout(t);
      timers.clear();
      for (const s of servers) {
        s.closeAllConnections?.();
        s.close();
      }
    },
  };
}
