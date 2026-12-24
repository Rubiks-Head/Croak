
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash, randomFillSync, timingSafeEqual } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import tls from "node:tls";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const caPath = resolve(root, "dist/cacert.pem");
const caDerPath = resolve(root, "dist/cacert.bin");
const wasmPath = resolve(root, "dist/croak-full.wasm");
const TEST_HOST = "croak-test.example";
const OUT_CAP = 32768;
const REQUIRED_EXPORTS = [
  "croak_tls_ctx_new", "croak_tls_ctx_set_ca", "croak_tls_ctx_set_verify",
  "croak_tls_ctx_free", "croak_tls_conn_new", "croak_tls_conn_free",
  "croak_tls_conn_in", "croak_tls_conn_out", "croak_tls_conn_step",
  "croak_tls_conn_write", "croak_tls_conn_read", "croak_tls_conn_error",
  "croak_tls_conn_peer_spki", "croak_scratch_alloc", "croak_scratch_free",
];
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function openssl(args, cwd, env) {
  const r = spawnSync("openssl", args, { cwd, env, stdio: "pipe" });
  if (r.status !== 0) throw new Error(`openssl ${args[0]}: ${r.stderr.toString().trim()}`);
  return r.stdout;
}

function makeFixtures() {
  const dir = mkdtempSync(join(tmpdir(), "croak-tls-verify-"));
  const p = (n) => join(dir, n);
  const conf = p("openssl.cnf");
  writeFileSync(conf, "openssl_conf=default_conf\n[default_conf]\n");
  const env = { ...process.env, OPENSSL_CONF: conf };
  const run = (args) => openssl(args, dir, env);
  const base = dir.split("\\").join("/");
  const makeExt = (name, host) => writeFileSync(p(name),
    `[v3]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n` +
    `extendedKeyUsage=serverAuth\nsubjectAltName=DNS:${host}\n`);
  try {
    run(["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
      "-nodes", "-keyout", "root.key", "-out", "root.pem", "-days", "3650",
      "-subj", "/CN=Croak E2E Test Root CA",
      "-addext", "basicConstraints=critical,CA:TRUE",
      "-addext", "keyUsage=critical,keyCertSign,cRLSign"]);
    for (const [name, cn] of [["leaf", TEST_HOST], ["other", "other.example"], ["self", TEST_HOST]]) {
      run(["req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-nodes", "-keyout", `${name}.key`, "-out", `${name}.csr`, "-subj", `/CN=${cn}`]);
    }
    makeExt("leaf.ext", TEST_HOST);
    makeExt("other.ext", "other.example");
    const caCnf = `[ca]\ndefault_ca=default_ca\n[default_ca]\ndir=${base}\n` +
      `database=${base}/index.txt\nnew_certs_dir=${base}/newcerts\n` +
      `certificate=${base}/root.pem\nprivate_key=${base}/root.key\nserial=${base}/serial\n` +
      `default_md=sha256\npolicy=policy_any\nx509_extensions=v3_leaf\nunique_subject=no\n` +
      `[policy_any]\ncommonName=optional\n[v3_leaf]\nbasicConstraints=critical,CA:FALSE\n` +
      `keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n` +
      `subjectAltName=DNS:${TEST_HOST}\n`;
    writeFileSync(p("ca.cnf"), caCnf);
    mkdirSync(p("newcerts"), { recursive: true });
    writeFileSync(p("index.txt"), "");
    writeFileSync(p("serial"), "1000");
    run(["x509", "-req", "-in", "leaf.csr", "-CA", "root.pem", "-CAkey", "root.key",
      "-CAcreateserial", "-out", "valid.pem", "-days", "30", "-extfile", "leaf.ext", "-extensions", "v3"]);
    run(["x509", "-req", "-in", "other.csr", "-CA", "root.pem", "-CAkey", "root.key",
      "-CAcreateserial", "-out", "wrong.pem", "-days", "30", "-extfile", "other.ext", "-extensions", "v3"]);
    run(["ca", "-batch", "-config", "ca.cnf", "-startdate", "20200101000000Z",
      "-enddate", "20210101000000Z", "-in", "leaf.csr", "-out", "expired.pem"]);
    run(["req", "-x509", "-key", "self.key", "-in", "self.csr", "-out", "self.pem", "-days", "30",
      "-addext", "basicConstraints=critical,CA:FALSE", "-addext", `subjectAltName=DNS:${TEST_HOST}`]);
    const validDer = pemToDer(readFileSync(p("valid.pem"), "utf8"));
    validDer[validDer.length - 1] ^= 0x01;
    writeFileSync(p("tampered.pem"), derToPem(validDer));
    writeFileSync(p("pub.pem"), run(["x509", "-in", "valid.pem", "-pubkey", "-noout"]));
    const spki = run(["pkey", "-pubin", "-in", "pub.pem", "-outform", "DER"]);
    const verify = (f) => spawnSync("openssl", ["verify", "-CAfile", "root.pem", f],
      { cwd: dir, env, stdio: "pipe" }).status === 0;
    assert.equal(verify("valid.pem"), true, "valid fixture must verify");
    assert.equal(verify("wrong.pem"), true, "wrong-host fixture chain must verify");
    assert.equal(verify("self.pem"), false, "self-signed fixture must be untrusted");
    assert.equal(verify("expired.pem"), false, "expired fixture must fail verification");
    assert.equal(verify("tampered.pem"), false, "tampered fixture must fail verification");
    assert.equal(run(["x509", "-in", "valid.pem", "-noout", "-checkend", "0"]).length >= 0, true);
    return {
      dir, env, spki,
      keyValid: readFileSync(p("leaf.key")),
      keyWrong: readFileSync(p("other.key")),
      keySelf: readFileSync(p("self.key")),
      root: readFileSync(p("root.pem")),
      valid: readFileSync(p("valid.pem")),
      wrong: readFileSync(p("wrong.pem")),
      expired: readFileSync(p("expired.pem")),
      self: readFileSync(p("self.pem")),
      tampered: readFileSync(p("tampered.pem")),
    };
  } catch (e) {
    rmSync(dir, { recursive: true, force: true });
    throw e;
  }
}

function pemToDer(pem) {
  const m = pem.match(/-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----/);
  if (!m) throw new Error("invalid cert PEM");
  return Buffer.from(m[1].replace(/\s+/g, ""), "base64");
}

function derToPem(der) {
  const b64 = der.toString("base64").match(/.{1,64}/g).join("\n");
  return `-----BEGIN CERTIFICATE-----\n${b64}\n-----END CERTIFICATE-----\n`;
}

function loadWasm() {
  assert.ok(existsSync(wasmPath), "missing dist/croak-full.wasm (TLS contract requires full WASM)");
  const bytes = readFileSync(wasmPath);
  const mod = new WebAssembly.Module(bytes);
  const imports = WebAssembly.Module.imports(mod);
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
  const onlyWasi = imports.every((i) => i.module === "wasi_snapshot_preview1" &&
    (i.name === "random_get" || i.name === "clock_time_get"));
  instance = new WebAssembly.Instance(mod, onlyWasi ? { wasi_snapshot_preview1: wasi } : {});
  return { bytes, imports, onlyWasi, exports: instance.exports, instance };
}

class Alloc {
  constructor(e) { this.e = e; this.off = 65536; }
  put(buf) {
    const b = Buffer.isBuffer(buf) ? buf : Buffer.from(buf);
    if (this.off + b.length > this.e.memory.buffer.byteLength) throw new Error("wasm memory exhausted");
    new Uint8Array(this.e.memory.buffer, this.off, b.length).set(b);
    const ptr = this.off;
    this.off += b.length + 16;
    return ptr;
  }
  zone(size) {
    const ptr = this.off;
    this.off += size + 16;
    if (this.off > this.e.memory.buffer.byteLength) throw new Error("wasm memory exhausted");
    return ptr;
  }
}

function errText(e, a, conn) {
  const ptr = a.zone(512);
  const n = e.croak_tls_conn_error(conn, ptr, 512);
  return Buffer.from(e.memory.buffer, ptr, n).toString("utf8");
}

async function runHandshake(e, a, caPem, certPem, keyPem, host, opts = {}) {
  const server = tls.createServer({ key: keyPem, cert: certPem }, (s) => {
    s.on("error", () => {});
    s.on("data", () => {
      s.write("HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\ncroak-ok");
    });
  });
  server.on("tlsClientError", () => {});
  await new Promise((res, rej) => {
    server.once("error", rej);
    server.listen(0, "127.0.0.1", res);
  });
  const raw = net.connect(server.address().port, "127.0.0.1");
  raw.on("error", () => {});
  await new Promise((res, rej) => {
    raw.once("connect", res);
    raw.once("error", rej);
  });
  let queued = Buffer.alloc(0);
  raw.on("data", (d) => { queued = Buffer.concat([queued, d]); });
  const ctx = e.croak_tls_ctx_new();
  const outPtr = a.zone(OUT_CAP);
  const readPtr = a.zone(4096);
  const spkiPtr = a.zone(2048);
  let conn = 0;
  try {
    assert.ok(ctx !== 0, "croak_tls_ctx_new failed");
    assert.equal(e.croak_tls_ctx_set_ca(ctx, a.put(caPem), caPem.length), 1, "set_ca failed");
    assert.equal(e.croak_tls_ctx_set_verify(ctx, 1), 1, "set_verify(1) failed");
    conn = e.croak_tls_conn_new(ctx, a.put(host), host.length, a.put("h2,http/1.1"), 11);
    assert.ok(conn !== 0, "croak_tls_conn_new failed");
    const deadline = Date.now() + 4000;
    let result = "timeout waiting for handshake";
    for (;;) {
      const step = e.croak_tls_conn_step(conn);
      const outLen = e.croak_tls_conn_out(conn, outPtr, OUT_CAP);
      if (outLen > 0) raw.write(Buffer.from(e.memory.buffer, outPtr, outLen));
      if (step === 1) { result = ""; break; }
      if (step < 0) { result = errText(e, a, conn) || `step error ${step}`; break; }
      if (queued.length) {
        const chunk = queued.subarray(0, 16384);
        queued = queued.subarray(chunk.length);
        if (!e.croak_tls_conn_in(conn, a.put(chunk), chunk.length)) {
          result = errText(e, a, conn) || "conn_in rejected ciphertext";
          break;
        }
      }
      if (raw.destroyed || Date.now() > deadline) {
        result = errText(e, a, conn) || result;
        break;
      }
      await sleep(2);
    }
    if (result || !opts.expectOk) return { ok: !result, error: result };
    const req = Buffer.from(`GET / HTTP/1.1\r\nHost: ${host}\r\nConnection: close\r\n\r\n`);
    const w = e.croak_tls_conn_write(conn, a.put(req), req.length);
    if (w <= 0) return { ok: false, error: errText(e, a, conn) || `write returned ${w}` };
    const sendLen = e.croak_tls_conn_out(conn, outPtr, OUT_CAP);
    if (sendLen > 0) raw.write(Buffer.from(e.memory.buffer, outPtr, sendLen));
    let plain = "";
    for (;;) {
      if (queued.length) {
        const chunk = queued.subarray(0, 16384);
        queued = queued.subarray(chunk.length);
        if (!e.croak_tls_conn_in(conn, a.put(chunk), chunk.length)) break;
      }
      const r = e.croak_tls_conn_read(conn, readPtr, 4096);
      if (r > 0) {
        plain += Buffer.from(e.memory.buffer, readPtr, r).toString("utf8");
        if (plain.includes("croak-ok")) break;
      } else if (r === -1 || r < -1 || Date.now() > deadline) break;
      await sleep(2);
    }
    if (!plain.includes("croak-ok")) return { ok: false, error: "HTTP plaintext roundtrip failed" };
    const spkiLen = e.croak_tls_conn_peer_spki(conn, spkiPtr, 2048);
    const spki = spkiLen > 0 ? Buffer.from(e.memory.buffer, spkiPtr, spkiLen) : Buffer.alloc(0);
    return { ok: true, error: "", spki };
  } finally {
    if (conn) e.croak_tls_conn_free(conn);
    e.croak_tls_ctx_free(ctx);
    raw.destroy();
    await new Promise((res) => server.close(res));
  }
}

async function main() {
  const caPem = readFileSync(caPath, "utf8");
  const count = (caPem.match(/-----BEGIN CERTIFICATE-----/g) || []).length;
  const sha = createHash("sha256").update(caPem).digest("hex");
  assert.ok(count >= 100, `WebPKI bundle has only ${count} certificates`);
  console.log(`PASS preflight: dist/cacert.pem ${Buffer.byteLength(caPem)} B, ${count} certs, sha256=${sha}`);

  const { bytes, imports, onlyWasi, exports: e } = loadWasm();
  console.log(`PASS preflight: ${basename(wasmPath)} ${bytes.byteLength} B loaded ` +
    `(${Object.keys(e).length} exports, imports: ${imports.map((i) => i.name).join(",") || "none"})`);
  if (imports.length) assert.equal(onlyWasi, true, "non-allowlisted WASM import present");

  const fixtures = makeFixtures();
  console.log(`PASS preflight: local test CA + 6 leaf fixtures verified with OpenSSL (${TEST_HOST})`);

  const missing = REQUIRED_EXPORTS.filter((n) => typeof e[n] !== "function");
  assert.deepEqual(missing, [], `croak-full.wasm missing TLS contract exports: ${missing.join(", ")}`);

  const a = new Alloc(e);
  assert.ok(existsSync(caDerPath), "missing dist/cacert.bin DER WebPKI CA bundle");
  const derBundle = readFileSync(caDerPath);
  {
    const ctx = e.croak_tls_ctx_new();
    const t0 = performance.now();
    const ok = ctx !== 0 && e.croak_tls_ctx_set_ca(ctx, a.put(derBundle), derBundle.length) === 1;
    const ms = performance.now() - t0;
    e.croak_tls_ctx_free(ctx);
    assert.equal(ok, true, "DER WebPKI CA bundle must load into X509_STORE");
    assert.ok(ms < 200, `DER CA bundle load too slow: ${ms.toFixed(2)} ms (limit 200 ms)`);
    console.log(`PASS timing: DER CA bundle load ${ms.toFixed(2)} ms (< 200 ms)`);
    const badCtx = e.croak_tls_ctx_new();
    assert.equal(e.croak_tls_ctx_set_ca(badCtx, a.put(derBundle.subarray(0, 40)), 40), 0,
                 "truncated DER bundle must be rejected");
    e.croak_tls_ctx_free(badCtx);
  }
  {
    const statsPtr = a.zone(16);
    const readStats = () => {
      e.croak_alloc_stats(statsPtr, 16);
      const dv = new DataView(e.memory.buffer, statsPtr, 16);
      return [dv.getUint32(0, true), dv.getUint32(4, true), dv.getUint32(8, true), dv.getUint32(12, true)];
    };
    const makeBundle = (count, total, entries) => {
      const size = 20 + entries.length * 4 + entries.reduce((s, d) => s + d.length, 0);
      const b = Buffer.alloc(size);
      b.write("CRKD", 0, "ascii");
      b.writeUInt32LE(1, 4);
      b.writeUInt32LE(count, 8);
      b.writeUInt32LE(0, 12);
      b.writeUInt32LE(total, 16);
      let off = 20;
      for (const d of entries) {
        b.writeUInt32LE(d.length, off);
        off += 4;
        d.copy(b, off);
        off += d.length;
      }
      return b;
    };
    const certDer = pemToDer(fixtures.root.toString("utf8"));
    const crafted = makeBundle(1, 0, [certDer]);
    {
      const ctx = e.croak_tls_ctx_new();
      assert.ok(ctx !== 0, "croak_tls_ctx_new failed for negative DER test");
      const before = readStats();
      const res = e.croak_tls_ctx_set_ca(ctx, a.put(crafted), crafted.length);
      const after = readStats();
      assert.equal(res, 0, "crafted CRKD derTotal=0 bundle with large cert must be rejected");
      assert.deepEqual(after, before, "crafted CRKD derTotal=0 bundle must leave croak_alloc_stats unchanged (no OOB write)");
      e.croak_tls_ctx_free(ctx);
    }
    const hugeLen = makeBundle(1, certDer.length, [certDer]);
    hugeLen.writeUInt32LE(certDer.length + 64, 20);
    const malformed = [
      ["derTotal mismatch", makeBundle(1, certDer.length + 1, [certDer])],
      ["zero-length cert", makeBundle(1, 0, [Buffer.alloc(0)])],
      ["cert length exceeds derTotal", hugeLen],
      ["count=0 with trailing DER bytes", makeBundle(0, 1, [])],
    ];
    for (const [label, bundle] of malformed) {
      const ctx = e.croak_tls_ctx_new();
      assert.ok(ctx !== 0, "croak_tls_ctx_new failed for negative DER test");
      const before = readStats();
      const res = e.croak_tls_ctx_set_ca(ctx, a.put(bundle), bundle.length);
      const after = readStats();
      assert.equal(res, 0, `crafted CRKD bundle (${label}) must be rejected`);
      assert.equal(after[2], before[2], `crafted CRKD bundle (${label}) must not grow heap brk`);
      assert.ok(after[0] - before[0] <= 64, `crafted CRKD bundle (${label}) must not allocate unbounded memory`);
      e.croak_tls_ctx_free(ctx);
    }
    console.log(`PASS negative: crafted CRKD derTotal=0 + ${certDer.length} B cert rejected with alloc stats unchanged, plus ${malformed.length} malformed bundles rejected`);
  }
  const cases = [
    { id: "webpkibundle-load", expect: "pass" },
    { id: "valid-chain-hostmatch", expect: "pass", cert: "valid", key: "keyValid", host: TEST_HOST },
    { id: "self-signed", expect: "fail", cert: "self", key: "keySelf", host: TEST_HOST },
    { id: "wrong-hostname", expect: "fail", cert: "wrong", key: "keyWrong", host: TEST_HOST },
    { id: "expired", expect: "fail", cert: "expired", key: "keyValid", host: TEST_HOST },
    { id: "tampered-signature", expect: "fail", cert: "tampered", key: "keyValid", host: TEST_HOST },
    { id: "spki-pin", expect: "pass", cert: "valid", key: "keyValid", host: TEST_HOST, pin: true },
  ];
  let passed = 0;
  try {
    for (const c of cases) {
      let detail = "";
      if (c.id === "webpkibundle-load") {
        const ctx = e.croak_tls_ctx_new();
        const ok = ctx !== 0 && e.croak_tls_ctx_set_ca(ctx, a.put(caPem), caPem.length) === 1;
        e.croak_tls_ctx_free(ctx);
        assert.equal(ok, true, "WebPKI CA bundle must load into X509_STORE");
      } else {
        const r = await runHandshake(e, a, fixtures.root, fixtures[c.cert], fixtures[c.key], c.host,
          { expectOk: c.expect === "pass" });
        detail = r.error;
        if (c.expect === "fail") {
          assert.equal(r.ok, false, `${c.id}: invalid cert was accepted`);
          assert.ok(!/timeout|key values mismatch/i.test(detail),
            `${c.id}: failed for wrong reason: ${detail}`);
        } else {
          assert.equal(r.ok, true, `${c.id}: expected success, got ${r.error}`);
          if (c.pin) {
            assert.equal(r.spki.length > 0, true, "croak_tls_conn_peer_spki returned empty");
            assert.equal(timingSafeEqual(r.spki, fixtures.spki), true, "SPKI pin mismatch");
            const wrong = Buffer.from(fixtures.spki);
            wrong[wrong.length - 1] ^= 0x01;
            assert.equal(timingSafeEqual(
              createHash("sha256").update(r.spki).digest(),
              createHash("sha256").update(wrong).digest()), false, "negative pin check must reject");
          }
        }
      }
      passed++;
      console.log(`PASS tls-contract: ${c.id}${detail ? ` (${detail.slice(0, 120)})` : ""}`);
    }
  } finally {
    rmSync(fixtures.dir, { recursive: true, force: true });
  }
  console.log(`CROAK TLS VERIFY: ${passed}/${cases.length} contract assertions passed`);
}

function basename(p) { return p.split(/[\\/]/).pop(); }

await main();
