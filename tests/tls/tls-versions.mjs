
import nodeAssert from "node:assert/strict";

let checks = 0;
const assert = new Proxy(nodeAssert, {
  get(target, prop, receiver) {
    const v = Reflect.get(target, prop, receiver);
    return typeof v === "function" ? (...args) => { checks++; return v(...args); } : v;
  },
});
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { randomFillSync } from "node:crypto";
import net from "node:net";
import tls from "node:tls";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const wasmBytes = readFileSync(resolve(root, "dist/croak-full.wasm"));
const webPkiBin = readFileSync(resolve(root, "dist/cacert.bin"));
const HOST = "tls-versions.croak.local";

let instance;
const wasi = {
  random_get(ptr, len) {
    randomFillSync(new Uint8Array(instance.exports.memory.buffer, ptr, len));
    return 0;
  },
  clock_time_get(_id, _precision, outPtr) {
    new DataView(instance.exports.memory.buffer)
      .setBigUint64(outPtr, BigInt(Date.now()) * 1000000n, true);
    return 0;
  },
};
instance = new WebAssembly.Instance(new WebAssembly.Module(wasmBytes), {
  wasi_snapshot_preview1: wasi,
});
const e = instance.exports;
const imports = WebAssembly.Module.imports(await WebAssembly.compile(wasmBytes));
assert.equal(imports.length, 2, "only two WASI imports");
assert.deepEqual(imports.map((i) => i.name).sort(), ["clock_time_get", "random_get"]);

const OUT_CAP = 65536;

function Alloc(exports) {
  this.e = exports;
  this.off = 65536;
  this.put = (buf) => {
    const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
    if (this.off + b.length > this.e.memory.buffer.byteLength) throw new Error("wasm memory exhausted");
    new Uint8Array(this.e.memory.buffer, this.off, b.length).set(b);
    const p = this.off;
    this.off += b.length + 16;
    return p;
  };
  this.zone = (size) => {
    const p = this.off;
    this.off += size + 16;
    if (this.off > this.e.memory.buffer.byteLength) throw new Error("wasm memory exhausted");
    return p;
  };
}
const a = new Alloc(e);
const outPtr = a.zone(OUT_CAP);
const inPtr = a.zone(OUT_CAP);
const readPtr = a.zone(OUT_CAP);
const spkiPtr = a.zone(2048);
const errPtr = a.zone(512);
const heap = (ptr, len) => Buffer.from(e.memory.buffer, ptr, len);
const connError = (conn) => heap(errPtr, e.croak_tls_conn_error(conn, errPtr, 512)).toString("utf8");

function makeFixtures() {
  const dir = mkdtempSync(join(tmpdir(), "croak-tls-versions-"));
  const p = (n) => join(dir, n);
  const conf = p("openssl.cnf");
  writeFileSync(conf, "openssl_conf=default_conf\n[default_conf]\n");
  const env = { ...process.env, OPENSSL_CONF: conf };
  const run = (args) => {
    const r = spawnSync("openssl", args, { cwd: dir, env, stdio: "pipe" });
    if (r.status !== 0) throw new Error(`openssl ${args[0]}: ${r.stderr.toString().trim()}`);
    return r.stdout;
  };
  try {
    const ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"];
    run(["req", "-x509", ...ec, "-keyout", "ca.key", "-out", "ca.pem", "-days", "3650",
      "-subj", "/CN=Croak Versions Test CA",
      "-addext", "basicConstraints=critical,CA:TRUE",
      "-addext", "keyUsage=critical,keyCertSign,cRLSign"]);
    run(["req", ...ec, "-keyout", "leaf.key", "-out", "leaf.csr", "-subj", `/CN=${HOST}`]);
    writeFileSync(p("leaf.ext"),
      "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n" +
      "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:" + HOST + "\n");
    run(["x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
      "-CAcreateserial", "-out", "leaf.pem", "-days", "30", "-sha256", "-extfile", "leaf.ext"]);
    const pemToDer = (s) => {
      const m = s.match(/-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----/);
      return Buffer.from(m[1].replace(/\s+/g, ""), "base64");
    };
    const caDer = pemToDer(readFileSync(p("ca.pem"), "utf8"));
    const bin = Buffer.alloc(20 + 4 + caDer.length + webPkiBin.length - 20);
    webPkiBin.copy(bin, 0, 0, 20);
    bin.writeUInt32LE(114, 8);
    bin.writeUInt32LE(webPkiBin.readUInt32LE(16) + caDer.length, 16);
    webPkiBin.copy(bin, 20, 20);
    let off = 20 + webPkiBin.length - 20;
    bin.writeUInt32LE(caDer.length, off);
    caDer.copy(bin, off + 4);
    return {
      dir,
      bundle: bin,
      caPem: readFileSync(p("ca.pem"), "utf8"),
      key: readFileSync(p("leaf.key")),
      cert: readFileSync(p("leaf.pem")),
    };
  } catch (err) {
    rmSync(dir, { recursive: true, force: true });
    throw err;
  }
}

function startServer(fixtures, version) {
  const reused = [];
  let protocol = "";
  let alpn = "";
  const server = tls.createServer({
    key: fixtures.key, cert: fixtures.cert,
    minVersion: version, maxVersion: version,
    ALPNProtocols: ["h2", "http/1.1"],
  }, (s) => {
    protocol = s.getProtocol();
    alpn = s.alpnProtocol;
    s.on("error", () => {});
    s.on("data", () => s.write("HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\ncroak-ok"));
  });
  server.on("tlsClientError", () => {});
  server.on("secureConnection", (s) => reused.push(s.isSessionReused()));
  return new Promise((res) => server.listen(0, "127.0.0.1", () => res({
    port: server.address().port,
    info: () => ({ protocol, alpn, reused: reused.slice() }),
    close: () => new Promise((done) => server.close(done)),
  })));
}

function driveHandshake(ctx, port, host, expectOk = true) {
  return new Promise((resolve, reject) => {
    const started = performance.now();
    const raw = net.connect(port, "127.0.0.1");
    const hostBuf = Buffer.from(host, "utf8");
    const alpnBuf = Buffer.from("h2,http/1.1", "utf8");
    const conn = e.croak_tls_conn_new(ctx, a.put(hostBuf), hostBuf.length,
                                      a.put(alpnBuf), alpnBuf.length);
    if (!conn) { raw.destroy(); reject(new Error("conn_new failed")); return; }
    let handshaken = false;
    let settled = false;
    let serverBytes = 0;
    let plain = "";
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      raw.destroy();
      e.croak_tls_conn_free(conn);
      reject(new Error("timeout: " + connError(conn)));
    }, 5000);
    const finish = (obj) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      raw.removeAllListeners();
      raw.destroy();
      e.croak_tls_conn_free(conn);
      resolve(obj);
    };
    const step = () => {
      for (;;) {
        const s = e.croak_tls_conn_step(conn);
        let produced = false;
        let n;
        while ((n = e.croak_tls_conn_out(conn, outPtr, OUT_CAP)) > 0) {
          raw.write(Buffer.from(e.memory.buffer, outPtr, n));
          produced = true;
        }
        if (s === 1) {
          if (!expectOk) { finish({ ok: false, error: "unexpectedly handshook" }); return; }
          if (!handshaken) {
            handshaken = true;
            const req = Buffer.from(`GET / HTTP/1.1\r\nHost: ${host}\r\nConnection: close\r\n\r\n`);
            const w = e.croak_tls_conn_write(conn, a.put(req), req.length);
            if (w !== req.length) { finish({ ok: false, error: connError(conn) || "write failed" }); return; }
            let on;
            while ((on = e.croak_tls_conn_out(conn, outPtr, OUT_CAP)) > 0) {
              raw.write(Buffer.from(e.memory.buffer, outPtr, on));
            }
          }
          return;
        }
        if (s < 0) {
          finish({ ok: false, error: connError(conn) || `step ${s}` });
          return;
        }
        if (!produced) return;
      }
    };
    raw.on("data", (chunk) => {
      if (!handshaken) serverBytes += chunk.length;
      if (e.croak_tls_conn_in(conn, a.put(chunk), chunk.length) !== 1) {
        finish({ ok: false, error: "conn_in rejected ciphertext" });
        return;
      }
      step();
      if (handshaken) {
        for (;;) {
          const r = e.croak_tls_conn_read(conn, readPtr, 4096);
          if (r <= 0) break;
          plain += heap(readPtr, r).toString("utf8");
        }
        if (plain.includes("croak-ok")) {
          const spkiLen = e.croak_tls_conn_peer_spki(conn, spkiPtr, 2048);
          finish({ ok: true, plain, spki: heap(spkiPtr, spkiLen), ms: performance.now() - started,
                   serverBytes });
        }
      }
    });
    raw.on("error", () => {});
    raw.once("connect", step);
  });
}

const fixtures = makeFixtures();
try {
  for (const version of ["TLSv1.2", "TLSv1.3"]) {
    const server = await startServer(fixtures, version);
    try {
      const ctx = e.croak_tls_ctx_new();
      assert.ok(ctx, `${version}: ctx_new`);
      assert.equal(e.croak_tls_ctx_set_ca(ctx, a.put(fixtures.bundle), fixtures.bundle.length), 1,
                   `${version}: DER CA bundle load`);
      assert.equal(e.croak_tls_ctx_set_verify(ctx, 1), 1);
      const first = await driveHandshake(ctx, server.port, HOST);
      assert.equal(first.ok, true, `${version} first handshake: ${first.error}`);
      assert.equal(server.info().protocol, version, `${version} negotiated protocol`);
      assert.ok(server.info().alpn === "h2" || server.info().alpn === "http/1.1", "ALPN negotiated");
      assert.equal(first.plain, "HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\ncroak-ok");
      assert.ok(first.spki.length > 50, "peer SPKI present");
      const second = await driveHandshake(ctx, server.port, HOST);
      assert.equal(second.ok, true, `${version} second handshake: ${second.error}`);
      assert.equal(server.info().protocol, version, `${version} resumed protocol`);
      const wrongHost = await driveHandshake(ctx, server.port, "wrong.tls-versions.croak.local", false);
      assert.equal(wrongHost.ok, false, `${version}: wrong hostname must be rejected`);
      assert.ok(/CERTIFICATE_VERIFY_FAILED|HOSTNAME_MISMATCH|hostname/i.test(wrongHost.error),
                `${version}: wrong host error reason: ${wrongHost.error}`);
      e.croak_tls_ctx_free(ctx);
      console.log(`PASS tls-versions: ${version} verify+hostname+roundtrip ` +
                  `(${first.ms.toFixed(2)} ms, SPKI ${first.spki.length} B, ALPN ${server.info().alpn}), ` +
                  `resume=${server.info().reused[1]} (server flight ${first.serverBytes} -> ${second.serverBytes} B), ` +
                  `wrong-host rejected (${wrongHost.error.slice(0, 90)})`);
    } finally {
      await server.close();
    }
  }
  const pemCtx = e.croak_tls_ctx_new();
  assert.equal(e.croak_tls_ctx_set_ca(pemCtx, a.put(fixtures.caPem), Buffer.byteLength(fixtures.caPem)), 1);
  e.croak_tls_ctx_free(pemCtx);
  console.log("PASS tls-versions: PEM loader backward compatibility");
} finally {
  rmSync(fixtures.dir, { recursive: true, force: true });
}
console.log(`croak_tls_versions: OK (${checks}/${checks} assertions passed)`);
