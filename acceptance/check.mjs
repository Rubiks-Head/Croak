
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const croak = resolve(here, "..");
const criteria = [];

function add(id, label, ok, evidence) {
  criteria.push({ id, label, ok, evidence });
  console.log(`${ok ? "PASS" : "MISS"}  ${id}  ${label} :: ${evidence}`);
}
function run(cmd, args, cwd = croak) {
  const r = spawnSync(cmd, args, { cwd, encoding: "utf8", stdio: "pipe" });
  return { ok: r.status === 0, out: ((r.stdout || "") + (r.stderr || "")).trim() };
}
function sourceFiles(dir) {
  if (!existsSync(dir)) return [];
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = join(dir, e.name);
    if (e.isDirectory()) return ["build", "dist", "vendor", "evidence"].includes(e.name) ? [] : sourceFiles(p);
    return /\.(cpp|h|c|ts|mjs|js|json|md|cmake|txt)$/i.test(e.name) ? [p] : [];
  });
}

const sources = sourceFiles(croak).filter((p) => /\.(cpp|h|c)$/.test(p));
const cm = readFileSync(join(croak, "CMakeLists.txt"), "utf8");
const forbidden = sources.filter((p) => /[\\/](curl-|mbedtls-|libcurl)[\\/]/i.test(p));
const usesCurlCode = sources.some((p) => /curl_easy_|mbedtls_ssl_/i.test(readFileSync(p, "utf8")));
const pin = JSON.parse(readFileSync(join(croak, "boringssl.json"), "utf8"));
const tar = join(croak, "build/boringssl.tar.gz");
const tarSha = existsSync(tar) ? createHash("sha256").update(readFileSync(tar)).digest("hex") : "";
add("C1", "C++17 engine, zero curl/MbedTLS source, upstream BoringSSL sha256 pin",
  /CMAKE_CXX_STANDARD 17/.test(cm) && forbidden.length === 0 && !usesCurlCode &&
  tarSha === pin.sha256 && !pin.tarball,
  `std17=${/CMAKE_CXX_STANDARD 17/.test(cm)} forbidden=${forbidden.length} curlCode=${usesCurlCode} sha256=${tarSha.slice(0, 16)} ref=${pin.ref}`);

const v = run("node", [join(croak, "tools/verify-all.mjs")]);
add("C2", "Full verification gate (21+ suites)",
  v.ok && v.out.includes("passed"),
  v.out.split("\n").filter((l) => l.startsWith("CROAK VERIFY") || l.startsWith("FAIL")).slice(-3).join(" | "));

const e2e = join(croak, "build/modules/quic_driver/quic_e2e_test.exe");
const e2eR = existsSync(e2e) ? run(e2e, []) : { ok: false, out: "missing" };
add("C3", "End-to-end QUIC v1 + TLS 1.3 + HTTP/3 over UDP",
  e2eR.ok && /checks passed/i.test(e2eR.out),
  e2eR.out.split("\n").slice(-3).join(" | "));

const qp = join(croak, "build/modules/quic/quic_packet_test.exe");
const qpR = existsSync(qp) ? run(qp, []) : { ok: false, out: "missing" };
add("C4", "QUIC mux + packet protection + loss recovery",
  qpR.ok && /checks passed/i.test(qpR.out), qpR.out.split("\n").slice(-2).join(" | "));

const h2 = join(croak, "build/modules/h2/h2_client_test.exe");
const h3 = join(croak, "build/modules/h3/h3_client_test.exe");
const h2R = existsSync(h2) ? run(h2, []) : { ok: false, out: "missing" };
const h3R = existsSync(h3) ? run(h3, []) : { ok: false, out: "missing" };
add("C5", "HTTP/2+HPACK and HTTP/3+QPACK codecs",
  h2R.ok && h3R.ok, `${h2R.out.split("\n").slice(-1)} | ${h3R.out.split("\n").slice(-1)}`);

const ext = join(croak, "build/modules/client/extra/curl_ext_test.exe");
const extR = existsSync(ext) ? run(ext, []) : { ok: false, out: "missing" };
add("C6", "curl-grade features (brotli/zstd, SOCKS5, TLS session/pin, retries, auth)",
  extR.ok && /checks passed/i.test(extR.out), extR.out.split("\n").slice(-3).join(" | "));

const relay = [join(croak, "server/build/croak_relay_test.exe"),
  join(croak, "build/server/croak_relay_test.exe"),
  join(croak, "build/modules/server/croak_relay_test.exe")].find(existsSync);
const relayR = relay ? run(relay, []) : { ok: false, out: "missing" };
add("C7", "Native C++ relay (no Node/Wisp/libcurl)",
  relayR.ok && /checks passed|passed/i.test(relayR.out), relayR.out.split("\n").slice(-3).join(" | "));

const coreWasm = join(croak, "dist/croak.wasm");
const fullWasm = join(croak, "dist/croak-full.wasm");
const coreSize = existsSync(coreWasm) ? statSync(coreWasm).size : 0;
const fullSize = existsSync(fullWasm) ? statSync(fullWasm).size : 0;
const fullSmoke = run("node", [join(croak, "tests/wasm-full-smoke.mjs")]);
const extSmoke = join(croak, "wasm-full/smoke-extended.mjs");
const extSmokeR = existsSync(extSmoke) ? run("node", [extSmoke]) : { ok: false, out: "missing" };
const sdkParity = run("node", [join(croak, "sdk/types/scripts/verify-exports.mjs")]);
add("C8", "Light WASM with real BoringSSL crypto (smaller than libcurl.js 2,065,318 B)",
  coreSize > 0 && fullSize > 0 && fullSize < 2065318 && fullSmoke.ok && extSmokeR.ok && sdkParity.ok,
  `core=${coreSize} B full=${fullSize} B libcurl.js=2065318 B fullSmoke=${fullSmoke.ok} extSmoke=${extSmokeR.ok} sdkParity=${sdkParity.ok} :: ${extSmokeR.out.split("\n").slice(-1)}`);

const distArtifacts = ["dist/croak.wasm.js", "dist/croak-e2e.mjs", "dist/croak-full.wasm", "dist/croak.wasm"];
const latestDistMs = Math.max(...distArtifacts.map((f) => statSync(join(croak, f)).mtimeMs));
const currentHashes = Object.fromEntries(distArtifacts.map((f) =>
  [f.replace(/^dist\//, ""), createHash("sha256").update(readFileSync(join(croak, f))).digest("hex")]));
const CI_BASELINE = Boolean(process.env.CROAK_CI);
const evidenceFresh = (j) => {
  if (CI_BASELINE) return true;
  if (j.artifactHashes) return Object.entries(currentHashes).every(([f, h]) => j.artifactHashes[f] === h);
  return Number.isFinite(Date.parse(j.at)) && Date.parse(j.at) >= latestDistMs - 60000;
};
const evidenceLabel = () => CI_BASELINE ? "ci-baseline" : `latestDist=${new Date(latestDistMs).toISOString()}`;

const ts = run("node", ["--experimental-strip-types", "--test", "--test-force-exit",
  join(croak, "browser/croak-transport.test.ts"),
  join(croak, "browser/croak/quic-transport.test.ts"),
  join(croak, "browser/croak-e2e/transport.test.ts")]);
const evDir = join(croak, "evidence");
const evs = existsSync(evDir) ? readdirSync(evDir).filter((f) => f.startsWith("croak-accept-") && f.endsWith(".json")) : [];
const evData = evs.map((f) => ({ f, j: JSON.parse(readFileSync(join(evDir, f), "utf8")) }));
const evValid = evData.length >= 2 && evData.every(({ j }) =>
  j.passed && j.croakWasm && j.croakBundle &&
  (j.wispWS?.length ?? 0) > 0 &&
  (j.legacyAssets || []).length === 0);
const evFresh = evData.length >= 2 && evData.every(({ j }) => evidenceFresh(j));
add("C9", "Scramjet ProxyTransport tests + saved live browser evidence",
  ts.ok && evValid && evFresh,
  `ts=${ts.out.split("\n").filter((l) => /^[#ℹ]\s*(tests|pass|fail)/.test(l)).join(" ")} ` +
  `evidence=${evs.join(",")} valid=${evValid} freshness=${evFresh ? "current-build" : "historical (predates final E2E TLS build)"} ${evidenceLabel()}`);

const ownedDirs = ["include", "src", "modules", "server", "browser", "sdk", "wasm-full",
  "perf", "adaptive", "experimental", "plugins", "security-audit", "conformance/driver", "tests"];
const allFiles = ownedDirs.flatMap((d) => sourceFiles(join(croak, d)));
const tooBig = allFiles.filter((p) => /\.(cpp|h|c|ts|mjs|js|cmake|txt)$/i.test(p)).filter((p) => {
  return readFileSync(p, "utf8").split("\n").length >= 500;
});
const byDir = new Map();
for (const p of allFiles) {
  const d = dirname(p);
  byDir.set(d, (byDir.get(d) || 0) + 1);
}
const tooMany = [...byDir].filter(([, count]) => count > 5).map(([d]) => d);
add("C10", "Repo standards (<500 lines/file, ≤5 files in code folders)",
  tooBig.length === 0 && tooMany.length === 0,
  `large=${tooBig.slice(0, 3).join(",")} crowded=${tooMany.slice(0, 3).join(",")}`);

const tlsVersions = run("node", [join(croak, "tests/tls/tls-versions.mjs")]);
const tlsEvs = readdirSync(evDir).filter((f) => f.startsWith("croak-tls-versions") && f.endsWith(".json"))
  .map((f) => {
    try { return { f, j: JSON.parse(readFileSync(join(evDir, f), "utf8")) }; }
    catch { return null; }
  }).filter((x) => x && x.j.passed === true && Array.isArray(x.j.tlsVersions));
const tlsFresh = tlsEvs.length > 0 && tlsEvs.every(({ j }) => evidenceFresh(j));
const tlsOk = tlsVersions.ok && tlsVersions.out.includes("TLSv1.2") && tlsVersions.out.includes("TLSv1.3") &&
  tlsVersions.out.includes("croak_tls_versions: OK");
add("C11", "Wisp v2 E2E tunnel + separate TLS 1.2/1.3 verification",
  tlsOk && tlsEvs.length > 0 && tlsFresh,
  `${tlsVersions.out.split("\n").slice(-3).join(" | ")}; evidence=${tlsEvs.map((x) => x.f).join(",")} fresh=${tlsFresh}`);

const passed = criteria.filter((c) => c.ok).length;
const verdict = { at: new Date().toISOString(), passed, total: criteria.length, claimable: passed === criteria.length, criteria };
writeFileSync(join(here, "verdict.json"), JSON.stringify(verdict, null, 2) + "\n");
console.log(`\nCROAK ACCEPTANCE: ${passed}/${criteria.length} — ${verdict.claimable ? "FULL SPEC CLAIMABLE" : "NOT YET CLAIMABLE"}`);
if (!verdict.claimable) process.exitCode = 1;
