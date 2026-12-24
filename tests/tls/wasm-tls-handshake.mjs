
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import net from "node:net";
import { randomFillSync, createHash, X509Certificate } from "node:crypto";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import tls from "node:tls";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const bytes = readFileSync(resolve(root, "dist/croak-full.wasm"));
const HOST = "test.croak.local";
const WORK = resolve(root, "build-wasm-full-work");

function openssl(args, cwd) {
  const r = spawnSync("openssl", args, {
    cwd, encoding: "utf8",
    env: { ...process.env, OPENSSL_CONF: resolve(cwd, "openssl.cnf") },
  });
  if (r.status !== 0) throw new Error(`openssl ${args[0]} failed: ${r.stderr}`);
}

function makeCerts() {
  mkdirSync(WORK, { recursive: true });
  const dir = mkdtempSync(resolve(WORK, "tls-certs-"));
  writeFileSync(resolve(dir, "openssl.cnf"),
    "[req]\nprompt = no\ndistinguished_name = dn\n[dn]\nCN = placeholder\n");
  const pem = (n) => readFileSync(resolve(dir, n), "utf8");
  const ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"];
  openssl(["req", "-x509", ...ec, "-keyout", "ca.key", "-out", "ca.pem",
           "-days", "3650", "-subj", "/CN=Croak Test CA",
           "-addext", "basicConstraints=critical,CA:TRUE",
           "-addext", "keyUsage=critical,keyCertSign,cRLSign"], dir);
  openssl(["req", "-x509", ...ec, "-keyout", "rogue.key", "-out", "rogue.pem",
           "-days", "3650", "-subj", "/CN=Croak Rogue CA",
           "-addext", "basicConstraints=critical,CA:TRUE",
           "-addext", "keyUsage=critical,keyCertSign,cRLSign"], dir);
  for (const [name, ca, key] of [["server", "ca", "ca"], ["rogue-server", "rogue", "rogue"]]) {
    openssl(["req", ...ec, "-keyout", `${name}.key`, "-out", `${name}.csr`,
             "-subj", `/CN=${HOST}`], dir);
    writeFileSync(resolve(dir, `${name}.ext`),
      "basicConstraints=critical,CA:FALSE\n" +
      "keyUsage=critical,digitalSignature\n" +
      "extendedKeyUsage=serverAuth\n" +
      `subjectAltName=DNS:${HOST}\n`);
    openssl(["x509", "-req", "-in", `${name}.csr`, "-CA", `${ca}.pem`,
             "-CAkey", `${key}.key`, "-CAcreateserial", "-out", `${name}.pem`,
             "-days", "3650", "-sha256", "-extfile", `${name}.ext`], dir);
  }
  openssl(["req", "-x509", ...ec, "-keyout", "self.key", "-out", "self.pem",
           "-days", "3650", "-subj", `/CN=${HOST}`,
           "-addext", `subjectAltName=DNS:${HOST}`], dir);
  return {
    dir,
    ca: pem("ca.pem"),
    chain: {
      valid: { cert: pem("server.pem"), key: pem("server.key") },
      self: { cert: pem("self.pem"), key: pem("self.key") },
      rogue: { cert: pem("rogue-server.pem") + pem("rogue.pem"), key: pem("rogue-server.key") },
    },
  };
}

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
({ instance } = await WebAssembly.instantiate(bytes, { wasi_snapshot_preview1: wasi }));
const e = instance.exports;
const imports = WebAssembly.Module.imports(await WebAssembly.compile(bytes));
assert.equal(imports.length, 2, "only two WASI imports");
assert.deepEqual(imports.map((i) => i.name).sort(), ["clock_time_get", "random_get"]);

let off = 65536;
function put(buf) {
  const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
  if (off + b.length > e.memory.buffer.byteLength) throw new Error("wasm memory exhausted");
  new Uint8Array(e.memory.buffer, off, b.length).set(b);
  const p = off;
  off += b.length + 16;
  return p;
}
const heap = (ptr, len) => Buffer.from(e.memory.buffer, ptr, len);
const bufPtr = put(new Uint8Array(65536));
const spkiPtr = put(new Uint8Array(2048));
const errPtr = put(new Uint8Array(512));
const connError = (conn) => {
  const n = e.croak_tls_conn_error(conn, errPtr, 512);
  return heap(errPtr, n).toString("utf8");
};

function startServer(material) {
  let lastProtocol = "";
  let lastAlpn = "";
  const server = tls.createServer({
    key: material.key,
    cert: material.cert,
    minVersion: "TLSv1.3",
    maxVersion: "TLSv1.3",
    ALPNProtocols: ["h2", "http/1.1"],
  }, (socket) => {
    lastProtocol = socket.getProtocol();
    lastAlpn = socket.alpnProtocol;
    socket.on("error", () => {});
    socket.on("data", (chunk) => {
      if (socket.encrypted) socket.write(Buffer.concat([Buffer.from("ECHO:"), chunk]));
    });
  });
  return new Promise((resolveServer) => {
    server.listen(0, "127.0.0.1", () => resolveServer({
      port: server.address().port,
      close: () => new Promise((done) => server.close(done)),
      info: () => ({ protocol: lastProtocol, alpn: lastAlpn }),
    }));
  });
}

async function runCase({ server, caPem, host, verify = 1, payload = "hello-tls-13" }) {
  const ctx = e.croak_tls_ctx_new();
  assert.ok(ctx, "ctx_new");
  if (caPem) {
    const caBuf = Buffer.from(caPem, "utf8");
    assert.equal(e.croak_tls_ctx_set_ca(ctx, put(caBuf), caBuf.length), 1, "set_ca");
  }
  assert.equal(e.croak_tls_ctx_set_verify(ctx, verify), 1, "set_verify");
  const hostBuf = Buffer.from(host, "utf8");
  const alpnBuf = Buffer.from("h2,http/1.1", "utf8");
  const conn = e.croak_tls_conn_new(ctx, put(hostBuf), hostBuf.length,
                                    put(alpnBuf), alpnBuf.length);
  assert.ok(conn, "conn_new");

  const sock = net.connect(server.port, "127.0.0.1");
  const tunnel = [];
  const collected = [];
  let failure = null;
  let handshaken = false;
  let resolveHandshake, rejectHandshake;
  const hs = new Promise((res, rej) => { resolveHandshake = res; rejectHandshake = rej; });
  let resolveRead, rejectRead;
  const readable = new Promise((res, rej) => { resolveRead = res; rejectRead = rej; });
  hs.catch(() => {});
  readable.catch(() => {});

  const flush = () => {
    for (;;) {
      const n = e.croak_tls_conn_out(conn, bufPtr, 65536);
      if (n <= 0) break;
      const chunk = heap(bufPtr, n);
      tunnel.push(Buffer.from(chunk));
      sock.write(chunk);
    }
  };
  const step = () => {
    const r = e.croak_tls_conn_step(conn);
    flush();
    if (r === 1 && !handshaken) { handshaken = true; resolveHandshake(); }
    if (r < 0 && !failure) {
      failure = connError(conn) || `step returned ${r}`;
      if (!handshaken) rejectHandshake(new Error(failure));
      else rejectRead(new Error(failure));
    }
    return r;
  };
  const readPlain = () => {
    for (;;) {
      const n = e.croak_tls_conn_read(conn, bufPtr, 65536);
      if (n > 0) {
        collected.push(Buffer.from(heap(bufPtr, n)));
        resolveRead();
      } else if (n === 0 || n === -1) break;
      else {
        failure = connError(conn) || `read returned ${n}`;
        rejectRead(new Error(failure));
        break;
      }
    }
  };
  sock.on("data", (data) => {
    tunnel.push(Buffer.from(data));
    const p = put(data);
    if (e.croak_tls_conn_in(conn, p, data.length) !== 1) {
      failure = "conn_in failed";
      rejectHandshake(new Error(failure));
      return;
    }
    step();
    readPlain();
  });
  sock.on("close", () => {
    if (!handshaken) rejectHandshake(new Error(failure || "closed before handshake"));
    else rejectRead(new Error(failure || "closed before plaintext"));
  });
  sock.on("error", () => {});

  await new Promise((res, rej) => {
    sock.once("connect", res);
    sock.once("error", rej);
  });
  step();

  let result;
  try {
    await hs;
    result = { ok: true, spki: heap(spkiPtr, e.croak_tls_conn_peer_spki(conn, spkiPtr, 2048)),
               tunnel: Buffer.concat(tunnel) };
    const plainBuf = Buffer.from(payload, "utf8");
    const written = e.croak_tls_conn_write(conn, put(plainBuf), plainBuf.length);
    assert.equal(written, plainBuf.length, "SSL_write length");
    flush();
    const got = await readable;
    result.plaintext = Buffer.concat(collected);
    result.readReturn = got;
  } catch (err) {
    result = { ok: false, error: String(err.message || err),
               connError: connError(conn), tunnel: Buffer.concat(tunnel) };
  } finally {
    sock.destroy();
    e.croak_tls_conn_free(conn);
    e.croak_tls_ctx_free(ctx);
  }
  return result;
}

const certs = makeCerts();
const server = await startServer(certs.chain.valid);
try {
  const ok = await runCase({ server, caPem: certs.ca, host: HOST });
  assert.equal(ok.ok, true, `valid handshake failed: ${ok.error}`);
  assert.equal(server.info().protocol, "TLSv1.3", "negotiated protocol must be TLS 1.3");
  assert.ok(server.info().alpn === "h2" || server.info().alpn === "http/1.1", "ALPN negotiated");
  assert.equal(ok.plaintext.toString(), `ECHO:hello-tls-13`, "plaintext round-trip");
  assert.equal(ok.tunnel[0], 0x16, "tunnel begins with TLS handshake record");
  assert.equal(ok.tunnel.includes(Buffer.from("hello-tls-13")), false,
               "no plaintext in tunnel ciphertext");
  assert.ok(ok.spki.length > 50, "peer SPKI DER present");
  const expectedSpki = new X509Certificate(readFileSync(resolve(certs.dir, "server.pem")))
    .publicKey.export({ type: "spki", format: "der" });
  assert.deepEqual(ok.spki, expectedSpki, "peer SPKI DER matches server certificate");
  console.log(`  SPKI pin sha256: ${createHash("sha256").update(ok.spki).digest("hex")}`);
  console.log(`  valid TLS 1.3: OK (${server.info().protocol}, ALPN ${server.info().alpn}, ` +
              `SPKI ${ok.spki.length} B, echo ${ok.plaintext.length} B)`);

  const bundle = await runCase({ server, caPem: certs.ca + certs.rogue, host: HOST });
  assert.equal(bundle.ok, true, `CA bundle handshake failed: ${bundle.error}`);
  assert.equal(bundle.plaintext.toString(), "ECHO:hello-tls-13");
  console.log("  multi-cert CA bundle: OK");

  const noCa = await runCase({ server, caPem: null, host: HOST });
  assert.equal(noCa.ok, false, "default verify=1 without CA must fail");
  console.log(`  default verify without CA: rejected (${noCa.connError.slice(0, 90)})`);

  const wrongHost = await runCase({ server, caPem: certs.ca, host: "wrong.croak.local" });
  assert.equal(wrongHost.ok, false, "wrong host must fail");
  assert.ok(wrongHost.connError.length > 0, "wrong host must report error");
  console.log(`  wrong host: rejected (${wrongHost.connError.slice(0, 90)})`);

  const selfSignedServer = await startServer(certs.chain.self);
  try {
    const self = await runCase({ server: selfSignedServer, caPem: certs.ca, host: HOST });
    assert.equal(self.ok, false, "self-signed cert must fail");
    assert.ok(self.connError.length > 0, "self-signed must report error");
    console.log(`  self-signed: rejected (${self.connError.slice(0, 90)})`);

    const optedOut = await runCase({ server: selfSignedServer, caPem: certs.ca,
                                     host: HOST, verify: 0 });
    assert.equal(optedOut.ok, true, `verify=0 opt-in failed: ${optedOut.error}`);
    assert.equal(optedOut.plaintext.toString(), "ECHO:hello-tls-13");
    console.log("  verify=0 opt-in: OK");
  } finally {
    await selfSignedServer.close();
  }

  const rogueServer = await startServer(certs.chain.rogue);
  try {
    const untrusted = await runCase({ server: rogueServer, caPem: certs.ca, host: HOST });
    assert.equal(untrusted.ok, false, "untrusted CA must fail");
    assert.ok(untrusted.connError.length > 0, "untrusted CA must report error");
    console.log(`  untrusted CA: rejected (${untrusted.connError.slice(0, 90)})`);
  } finally {
    await rogueServer.close();
  }

  const perfCtx = e.croak_tls_ctx_new();
  const caBuf = Buffer.from(certs.ca, "utf8");
  assert.equal(e.croak_tls_ctx_set_ca(perfCtx, put(caBuf), caBuf.length), 1);
  const hostBuf = Buffer.from(HOST, "utf8");
  const alpnBuf = Buffer.from("h2,http/1.1", "utf8");
  const hostPtr = put(hostBuf), alpnPtr = put(alpnBuf);
  const handshakeOnly = () => new Promise((res, rej) => {
    const started = performance.now();
    const sock = net.connect(server.port, "127.0.0.1");
    const conn = e.croak_tls_conn_new(perfCtx, hostPtr, hostBuf.length,
                                      alpnPtr, alpnBuf.length);
    if (!conn) { sock.destroy(); rej(new Error("perf conn_new")); return; }
    let settled = false;
    const done = (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      sock.removeAllListeners();
      sock.destroy();
      e.croak_tls_conn_free(conn);
      if (err) rej(err);
      else res(performance.now() - started);
    };
    const timer = setTimeout(() => done(new Error("perf handshake timeout")), 5000);
    const step = () => {
      for (;;) {
        const r = e.croak_tls_conn_step(conn);
        let produced = false, n;
        while ((n = e.croak_tls_conn_out(conn, bufPtr, 65536)) > 0) {
          sock.write(Buffer.from(heap(bufPtr, n)));
          produced = true;
        }
        if (r === 1) { done(null); return; }
        if (r < 0) { done(new Error(connError(conn) || `step ${r}`)); return; }
        if (!produced) return;
      }
    };
    sock.on("data", (chunk) => {
      if (e.croak_tls_conn_in(conn, put(chunk), chunk.length) !== 1) {
        done(new Error("perf conn_in")); return;
      }
      step();
    });
    sock.on("error", () => {});
    sock.once("connect", step);
  });
  const serial = [];
  for (let i = 0; i < 20; ++i) serial.push(await handshakeOnly());
  const batch = [];
  for (let i = 0; i < 20; ++i) batch.push(handshakeOnly());
  const concurrent = await Promise.all(batch);
  const mean = (xs) => xs.reduce((s, x) => s + x, 0) / xs.length;
  console.log(`  event-driven perf: serial ${mean(serial).toFixed(2)} ms, ` +
              `20 concurrent ${mean(concurrent).toFixed(2)} ms`);
  e.croak_tls_ctx_free(perfCtx);
} finally {
  await server.close();
  rmSync(certs.dir, { recursive: true, force: true });
}
console.log("croak_wasm_tls_handshake: OK");
