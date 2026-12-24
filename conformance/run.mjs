#!/usr/bin/env node

import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const croak = resolve(here, "..");
const buildDir = join(here, "build");
const reportPath = join(here, "report.json");
const vectorsJson = join(buildDir, "vectors.json");
const exePath = join(buildDir, process.platform === "win32" ? "conformance_vectors.exe" : "conformance_vectors");

const RFC_ORDER = [
  "RFC 9001", "RFC 9002", "RFC 9000", "RFC 7541", "RFC 9204",
  "RFC 9114", "RFC 7540/9113", "RFC 6455", "RFC 6265", "HTTP/1.1 (RFC 9112)",
];

const KNOWN_GAPS = [
  {
    id: "GAP-EXTERNAL-INTEROP",
    area: "tooling",
    detail: "No external h2spec, quic-interop-runner, Autobahn Testsuite, or curl/http3-test interop harness is bundled or executed; conformance here is exact RFC wire-vector + loopback/C++ suite verification against Croak's own codecs. See docs/gaps/PROTOCOL_GAPS.md for all 6 gap dispositions (5 fixed, 1 documented external-tooling limit).",
  },
];

const EXE_RFCS = {
  "croak_test": ["HTTP/1.1 (RFC 9112)", "RFC 9000", "RFC 9114", "RFC 9204"],
  "quic_packet_test": ["RFC 9001", "RFC 9002", "RFC 9000"],
  "h2_client_test": ["RFC 7541", "RFC 7540/9113"],
  "h3_client_test": ["RFC 9114", "RFC 9204", "RFC 7541"],
  "quic_e2e_test": ["RFC 9000", "RFC 9001", "RFC 9114", "RFC 9204"],
  "client_parity_test": ["RFC 6265", "HTTP/1.1 (RFC 9112)"],
  "curl_ext_test": ["RFC 6265", "HTTP/1.1 (RFC 9112)"],
  "croak_relay_test": ["RFC 6455", "RFC 7540/9113", "HTTP/1.1 (RFC 9112)"],
  "webtransport_relay_test": ["RFC 9000", "RFC 9114"],
  "h3_datagram_test": ["RFC 9114", "RFC 9221"],
  "pqtls_test": ["RFC 8446"],
  "cert_validation_test": ["RFC 5280", "RFC 8446"],
  "ws_masking_test": ["RFC 6455"],
};

function run(cmd, args, cwd = croak, timeoutMs = 300000) {
  const t0 = Date.now();
  const r = spawnSync(cmd, args, { cwd, encoding: "utf8", stdio: "pipe", timeout: timeoutMs });
  return {
    ok: r.status === 0 && !r.error,
    status: r.status,
    out: ((r.stdout || "") + (r.stderr || "")).trim(),
    ms: Date.now() - t0,
  };
}

function parseChecks(out) {
  const patterns = [
    /RESULT:?\s*(\d+)\/(\d+)\s+checks passed/i,
    /(\d+)\s+checks,\s*(\d+)\s+passed\s*,\s*(\d+)\s+failed/i,
    /RESULT\s+checks=(\d+)\s+failures=(\d+)/i,
    /\b(\d+)\s+passed,\s*(\d+)\s+failed\b/i,
    /(\d+)\s+checks passed/i,
    /^PASS:\s*(\d+)\s+checks/mi,
    /^PASS\s+\w+\s+\((\d+)\s+checks\)/m,
    /^croak_tls_versions:\s*OK\s+\((\d+)\/(\d+)\s+assertions passed\)/m,
    /^CROAK TLS VERIFY:\s*(\d+)\/(\d+)\s+contract assertions passed/m,
  ];
  for (const re of patterns) {
    const m = out.match(re);
    if (m) return Number(m[1]);
  }
  const passLines = out.split(/\r?\n/).filter((l) => /^PASS \[\d+\]/.test(l)).length;
  return passLines > 0 ? passLines : null;
}

function walk(dir, filter, out = []) {
  if (!existsSync(dir)) return out;
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    if (e.name === "CMakeFiles" || e.name === "_deps" || e.name === "vendor" ||
        e.name === "wasm-full-boringssl" || e.name === "node_modules") continue;
    const p = join(dir, e.name);
    if (e.isDirectory()) walk(p, filter, out);
    else if (filter(p, e.name)) out.push(p);
  }
  return out;
}

function compilerPath() {
  const cache = join(croak, "build/croak/CMakeCache.txt");
  if (existsSync(cache)) {
    const line = readFileSync(cache, "utf8").split(/\r?\n/)
      .find((l) => l.startsWith("CMAKE_CXX_COMPILER:FILEPATH="));
    if (line) {
      const p = line.slice("CMAKE_CXX_COMPILER:FILEPATH=".length).trim().replace(/\\/g, "/");
      if (existsSync(p)) return p;
    }
  }
  return process.platform === "win32" ? "g++" : "g++";
}

function systemZlibPaths(compiler) {
  const prefix = resolve(dirname(compiler), "..");
  const include = join(prefix, "include");
  const lib = join(prefix, "lib", process.platform === "win32" ? "libz.a" : "libz.a");
  return {
    include: existsSync(include) ? include : "",
    lib: existsSync(lib) ? lib : (process.platform === "win32" ? "" : "-lz"),
  };
}

function buildDriver() {
  mkdirSync(buildDir, { recursive: true });
  const bsRootFile = join(croak, "build/vendor/boringssl-root.txt");
  const bsRoot = existsSync(bsRootFile)
    ? readFileSync(bsRootFile, "utf8").trim()
    : join(croak, "build/vendor/boringssl-main");
  const bsBuild = join(croak, "build/boringssl");
  const vendorCmake = join(croak, "build/vendor/codec-vendor.cmake");
  const vendor = existsSync(vendorCmake) ? readFileSync(vendorCmake, "utf8") : "";
  const cmakeVal = (key) => {
    const m = vendor.match(new RegExp(`${key}\\s+"([^"]+)"`));
    return m ? m[1].replace(/\\/g, "/") : "";
  };

  const toolchain = systemZlibPaths(compilerPath());
  const includes = [
    join(croak, "include"), join(croak, "modules"), join(croak, "modules/quic"),
    join(croak, "modules/h2"), join(croak, "modules/h3"), join(croak, "modules/client"),
    join(croak, "server"), join(here, "driver"), join(bsRoot, "include"),
    cmakeVal("CROAK_EXT_BROTLI_INCLUDE"), cmakeVal("CROAK_EXT_ZSTD_INCLUDE"),
    toolchain.include,
  ].filter(Boolean);

  const sources = [
    "conformance/driver/main.cpp", "conformance/driver/quic.cpp",
    "conformance/driver/compression.cpp", "conformance/driver/framing.cpp",
    "src/quic.cpp", "src/http.cpp",
    "modules/quic/quic_packet_crypto.cpp", "modules/quic/quic_recovery.cpp",
    "modules/h2/hpack/hpack.cpp", "modules/h2/h2_client.cpp",
    "modules/h2/detail/h2_handlers.cpp",
    "modules/h3/h3_client.cpp", "modules/h3/h3_control.cpp",
    "modules/h3/qpack/qpack_table.cpp", "modules/h3/qpack/qpack_codec.cpp",
    "modules/h3/qpack/huffman.cpp",
    "server/detail/ws/ws.cpp", "server/detail/net/common.cpp",
    "server/detail/net/doh.cpp",
  ].map((p) => join(croak, p));

  const libs = [
    join(croak, "build/modules/client/libcroak_client.a"),
    join(croak, "build/croak/libcroak_core.a"),
    join(bsBuild, "libssl.a"), join(bsBuild, "libcrypto.a"),
    ...cmakeVal("CROAK_EXT_BROTLI_LIBS").split(";").filter(Boolean),
    cmakeVal("CROAK_EXT_ZSTD_LIBS"), toolchain.lib,
  ].filter((p) => !p || p === "-lz" || existsSync(p));

  const args = [
    "-std=c++17", "-DCROAK_WITH_BORINGSSL=1", "-DCROAK_WITH_EXT_CODECS=1",
    ...includes.map((p) => `-I${p.replace(/\\/g, "/")}`),
    ...sources.map((p) => p.replace(/\\/g, "/")),
    ...libs.map((p) => p.replace(/\\/g, "/")),
  ];
  if (process.platform === "win32") args.push("-lws2_32", "-lcrypt32");
  args.push("-o", exePath.replace(/\\/g, "/"));

  const watch = [...sources, join(here, "driver/vectors.h"), ...libs.filter(Boolean),
    join(croak, "build/croak/libcroak_core.a")];
  const fresh = existsSync(exePath) && watch.every((p) => !existsSync(p) || statSync(p).mtimeMs <= statSync(exePath).mtimeMs);
  if (!fresh) {
    const c = run(compilerPath(), args, croak, 600000);
    if (!c.ok) throw new Error(`vector driver build failed:\n${c.out.slice(-4000)}`);
  }
  return run(exePath, [vectorsJson], croak, 180000);
}

function runExecutables() {
  const all = walk(join(croak, "build"), (p, name) => /_test(\.exe)?$/.test(name))
    .concat(walk(join(croak, "server"), (p, name) => /_test(\.exe)?$/.test(name)));
  const byName = new Map();
  for (const p of all) {
    const name = basename(p).replace(/\.exe$/, "");
    const prev = byName.get(name);
    if (!prev || statSync(p).mtimeMs > statSync(prev).mtimeMs) byName.set(name, p);
  }
  const duplicatesSkipped = all.length - byName.size;
  const results = [];
  for (const [name, p] of [...byName.entries()].sort(([a], [b]) => a.localeCompare(b))) {
    let r = run(p, [], croak, 180000);
    const attempts = 1;
    let firstFailureTail = "";

    if (!r.ok) {
      firstFailureTail = r.out.split(/\r?\n/).slice(-3).join(" | ");
      r = run(p, [], croak, 180000);
    }
    results.push({
      name,
      path: relative(croak, p).replace(/\\/g, "/"),
      ok: r.ok,
      attempts: attempts + (firstFailureTail ? 1 : 0),
      firstFailureTail,
      exitCode: r.status,
      checks: parseChecks(r.out),
      durationMs: r.ms,
      rfcs: EXE_RFCS[name] || ["unmapped"],
      tail: r.out.split(/\r?\n/).slice(-2).join(" | "),
    });
  }
  return { results, duplicatesSkipped };
}

function basename(p) {
  return p.split(/[\\/]/).pop();
}

function runAdditionalSuites() {
  const suites = [
    ["wasm-smoke", "node", [join(croak, "tests/wasm-smoke.mjs")]],
    ["wasm-full-smoke", "node", [join(croak, "tests/wasm-full-smoke.mjs")]],
    ["wasm-extended-abi", "node", [join(croak, "wasm-full/smoke-extended.mjs")]],
    ["tls-verify", "node", [join(croak, "tests/tls-verify.mjs")]],
    ["tls-versions", "node", [join(croak, "tests/tls/tls-versions.mjs")]],
    ["sdk-verify-exports", "node", [join(croak, "sdk/types/scripts/verify-exports.mjs")]],
  ];
  const tsFiles = [
    join(croak, "browser/client.test.ts"),
    join(croak, "browser/relay/server.test.ts"),
    join(croak, "browser/croak-transport.test.ts"),
    join(croak, "browser/croak/quic-transport.test.ts"),
    join(croak, "browser/croak-e2e/transport.test.ts"),
    ...walk(join(croak, "sdk"), (p, n) => n.endsWith(".test.ts")).sort(),
  ];
  for (const f of tsFiles) {
    suites.push([relative(croak, f).replace(/\\/g, "/"), "node",
      ["--experimental-strip-types", "--test", "--test-force-exit", f]]);
  }
  const results = [];
  for (const [label, cmd, args] of suites) {
    const scriptPath = args[args.length - 1];
    if (!existsSync(scriptPath)) {
      results.push({ label, ok: false, checks: null, passed: 0, failed: 0, durationMs: 0,
        tail: `missing suite: ${relative(croak, scriptPath).replace(/\\/g, "/")}` });
      continue;
    }
    const r = run(cmd, args, croak, 180000);
    const isTestRunner = args.includes("--test");
    const passed = Number((r.out.match(/^[ℹ#]\s*pass\s+(\d+)$/m) || [])[1] || 0);
    const failed = Number((r.out.match(/^[ℹ#]\s*fail\s+(\d+)$/m) || [])[1] || 0);
    const tests = Number((r.out.match(/^[ℹ#]\s*tests\s+(\d+)$/m) || [])[1] || 0);
    const checks = isTestRunner
      ? (tests > 0 ? tests : null)
      : parseChecks(r.out);
    const ok = r.ok && (isTestRunner
      ? tests > 0 && failed === 0
      : checks !== null ? checks > 0 : /(?::\s*OK\b|^PASS:)/m.test(r.out));
    results.push({
      label, ok, checks, passed, failed,
      durationMs: r.ms,
      tail: isTestRunner
        ? r.out.split(/\r?\n/).filter((l) => /^[ℹ#]\s*(tests|pass|fail)\s/.test(l)).slice(-3).join(" | ")
        : r.out.split(/\r?\n/).slice(-1).join(""),
    });
  }
  return results;
}

function main() {
  const vectorRun = buildDriver();
  if (!existsSync(vectorsJson)) throw new Error("vector driver did not produce vectors.json");
  const vectors = JSON.parse(readFileSync(vectorsJson, "utf8"));
  const exec = runExecutables();
  const additional = runAdditionalSuites();

  const rfcs = {};
  for (const key of RFC_ORDER) {
    rfcs[key] = {
      vectorChecks: 0, vectorPass: 0, vectorFail: 0, negativeChecks: 0,
      suites: [], executableChecks: 0, executables: [], ok: true,
    };
  }
  for (const s of vectors.suites) {
    const bucket = rfcs[s.rfc] || (rfcs[s.rfc] = {
      vectorChecks: 0, vectorPass: 0, vectorFail: 0, negativeChecks: 0,
      suites: [], executableChecks: 0, executables: [], ok: true,
    });
    bucket.vectorChecks += s.checks;
    bucket.vectorPass += s.pass;
    bucket.vectorFail += s.fail;
    bucket.negativeChecks += s.negative;
    bucket.suites.push(s);
    if (s.fail > 0) bucket.ok = false;
  }
  for (const e of exec.results) {
    for (const rfc of e.rfcs) {
      const bucket = rfcs[rfc] || (rfcs[rfc] = {
        vectorChecks: 0, vectorPass: 0, vectorFail: 0, negativeChecks: 0,
        suites: [], executableChecks: 0, executables: [], ok: true,
      });
      bucket.executableChecks += e.checks;
      bucket.executables.push({ name: e.name, checks: e.checks, ok: e.ok });
      if (!e.ok) bucket.ok = false;
    }
  }

  const vectorChecks = vectors.checks;
  const vectorPass = vectors.pass;
  const vectorFail = vectors.fail;
  const executableChecks = exec.results.reduce((a, e) => a + (e.checks || 0), 0);
  const executablePass = exec.results.filter((e) => e.ok).length;
  const suiteChecks = additional.reduce((a, s) => a + (s.checks || 0), 0);
  const suitePass = additional.filter((s) => s.ok).length;
  const conformanceVerdict = vectorRun.ok && vectorFail === 0;
  const allPassed = conformanceVerdict &&
    executablePass === exec.results.length && suitePass === additional.length;

  const report = {
    tool: "croak-conformance",
    project: "Croak v0.50.0-alpha",
    at: new Date().toISOString(),
    vectorDriver: {
      command: relative(croak, exePath).replace(/\\/g, "/"),
      ok: vectorRun.ok,
      checks: vectorChecks,
      pass: vectorPass,
      fail: vectorFail,
      negativeChecks: vectors.negative,
      negativeCaseLabels: vectors.negativeChecks || [],
      suites: vectors.suites,
    },
    executables: {
      count: exec.results.length,
      duplicatesSkipped: exec.duplicatesSkipped,
      passed: executablePass,
      checks: executableChecks,
      results: exec.results,
    },
    additionalSuites: {
      count: additional.length,
      passed: suitePass,
      checks: suiteChecks,
      results: additional,
    },
    rfcs,
    knownGaps: KNOWN_GAPS,
    conformanceVerdict,
    summary: {
      conformanceVerdict,
      failingExecutables: exec.results.filter((e) => !e.ok).map((e) => e.path),
      failingAdditionalSuites: additional.filter((s) => !s.ok).map((s) => s.label),
      rfcVectorSuitesWithChecks: Object.values(rfcs).filter((r) => r.vectorChecks > 0).length,
      rfcSuites: vectors.suites.length,
      vectorChecks, vectorPass, vectorFail,
      negativeChecks: vectors.negative,
      testExecutables: exec.results.length,
      testExecutableChecks: executableChecks,
      executablesWithoutNumericCount: exec.results.filter((e) => e.checks === null).map((e) => e.path),
      additionalSuites: additional.length,
      additionalSuiteChecks: suiteChecks,
      additionalSuitesWithoutNumericCount: additional.filter((s) => s.ok && s.checks === null).map((s) => s.label),
      totalChecks: vectorChecks + executableChecks + suiteChecks,
      knownGaps: KNOWN_GAPS.length,
      allPassed,
    },
  };
  writeFileSync(reportPath, JSON.stringify(report, null, 2) + "\n");
  console.log(`RFC vector checks: ${vectorPass}/${vectorChecks} (${vectors.negative} negative cases)`);
  console.log(`Test executables: ${executablePass}/${exec.results.length}, ${executableChecks} checks` +
    (exec.results.some((e) => e.checks === null) ? ` (+${exec.results.filter((e) => e.checks === null).length} exit-code-only)` : ""));
  console.log(`Additional WASM/TS suites: ${suitePass}/${additional.length}, ${suiteChecks} subtests`);
  console.log(`RFC CONFORMANCE VERDICT: ${conformanceVerdict ? "PASS" : "FAIL"}; full gate (incl. all executables): ${allPassed ? "PASS" : "FAIL"}`);
  console.log(`CROAK CONFORMANCE: ${vectorChecks + executableChecks + suiteChecks} total checks, ${vectors.negative} negative cases, ${KNOWN_GAPS.length} documented gaps`);
  console.log(`report: ${relative(croak, reportPath).replace(/\\/g, "/")}`);
  for (const e of exec.results.filter((x) => !x.ok)) console.log(`  FAILED exe: ${e.path} :: ${e.tail.slice(0, 200)}`);
  for (const s of additional.filter((x) => !x.ok)) console.log(`  FAILED suite: ${s.label} :: ${s.tail.slice(0, 200)}`);
  if (!allPassed) process.exitCode = 1;
}

try {
  main();
} catch (err) {
  console.error("CROAK CONFORMANCE ERROR:", err.message || err);
  process.exitCode = 1;
}
