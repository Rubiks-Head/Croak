
import assert from "node:assert/strict";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const pemPath = resolve(root, "dist/cacert.pem");
const outPath = resolve(root, "dist/cacert.bin");

export const MAGIC = "CRKD";
export const VERSION = 1;
export const HEADER_BYTES = 20;

export function buildCaBundle(pem, out = outPath) {
  const blocks = [...pem.matchAll(
    /-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----/g,
  )];
  assert.ok(blocks.length > 0, "no certificates found in cacert.pem");
  const ders = blocks.map((m) => Buffer.from(m[1].replace(/\s+/g, ""), "base64"));
  const derTotal = ders.reduce((s, d) => s + d.length, 0);
  const outBuf = Buffer.allocUnsafe(HEADER_BYTES + ders.length * 4 + derTotal);
  outBuf.write(MAGIC, 0, "ascii");
  outBuf.writeUInt32LE(VERSION, 4);
  outBuf.writeUInt32LE(ders.length, 8);
  outBuf.writeUInt32LE(0, 12);
  outBuf.writeUInt32LE(derTotal, 16);
  let off = HEADER_BYTES;
  for (const d of ders) {
    outBuf.writeUInt32LE(d.length, off);
    off += 4;
    d.copy(outBuf, off);
    off += d.length;
  }
  assert.equal(off, outBuf.length);
  if (out) writeFileSync(out, outBuf);
  return outBuf;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  assert.ok(existsSync(pemPath), `missing ${pemPath}`);
  const buf = buildCaBundle(readFileSync(pemPath, "utf8"));
  console.log(`dist/cacert.bin: ${buf.length} B (${buf.readUInt32LE(8)} DER certs)`);
}
