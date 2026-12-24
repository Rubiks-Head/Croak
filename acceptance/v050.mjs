
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const croak = resolve(here, "..");
const bsBuild = join(croak, "build/boringssl");
const rootFile = join(croak, "build/vendor/boringssl-root.txt");
const bsRoot = existsSync(rootFile) ? readFileSync(rootFile, "utf8").trim() : join(croak, "build/vendor/boringssl-main");
const coreLib = join(croak, "build/croak/libcroak_core.a");
const results = [];

function run(label, cmd, args, cwd = croak, timeoutMs = 240000) {
  const t0 = Date.now();
  const r = spawnSync(cmd, args, { cwd, encoding: "utf8", stdio: "pipe", timeout: timeoutMs });
  const out = ((r.stdout || "") + (r.stderr || "")).trim();
  const portable = out.replaceAll(croak.replace(/\\/g, "/"), "<CROAK>")
                      .replaceAll(croak.replace(/\\/g, "\\\\"), "<CROAK>");
  const ok = r.status === 0;
  results.push({ label, ok, ms: Date.now() - t0, tail: portable.split("\n").slice(-3).join(" | ") });
  console.log(`${ok ? "PASS" : "FAIL"}  ${label}  (${Date.now() - t0} ms)`);
  if (!ok) console.log(out.split("\n").slice(-15).join("\n"));
  return ok;
}

function walkCMake(dir, out = []) {
  if (!existsSync(dir)) return out;
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    if (e.name === "build" || e.name === "dist" || e.name === "vendor" || e.name === "node_modules") continue;
    const p = join(dir, e.name);
    if (e.isDirectory()) walkCMake(p, out);
    else if (e.name === "CMakeLists.txt" && p !== join(croak, "CMakeLists.txt")) out.push(dirname(p));
  }
  return out;
}
function walkTS(dir, out = []) {
  if (!existsSync(dir)) return out;
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    if (e.name === "build" || e.name === "dist" || e.name === "node_modules") continue;
    const p = join(dir, e.name);
    if (e.isDirectory()) walkTS(p, out);
    else if (e.name.endsWith(".test.ts")) out.push(p);
  }
  return out;
}

for (const dir of walkCMake(croak).sort()) {
  const rel = dir.replace(croak + "\\", "").replace(croak + "/", "");
  const bdir = join(croak, "build/v050", rel);
  if (!run(`cmake ${rel}`, "cmake", ["-S", dir, "-B", bdir, "-G", "Ninja",
    `-DCROAK_ROOT=${croak.replace(/\\/g, "/")}`,
    `-DCROAK_CORE=${coreLib.replace(/\\/g, "/")}`,
    `-DCROAK_BORINGSSL_BUILD=${bsBuild.replace(/\\/g, "/")}`,
    `-DCROAK_BORINGSSL_ROOT=${bsRoot.replace(/\\/g, "/")}`])) continue;
  if (!run(`ninja ${rel}`, "ninja", ["-C", bdir])) continue;
  const tests = readdirSync(bdir).filter((f) =>
    f.endsWith("_test.exe") || f === "croak_fuzz.exe" ||
    (!f.endsWith(".exe") && (f.endsWith("_test") || f === "croak_fuzz")));
  if (tests.length === 0) { results.push({ label: `tests ${rel}`, ok: false, ms: 0, tail: "no *_test executable" }); console.log(`FAIL  tests ${rel}: no *_test executable`); }
  for (const t of tests) run(`test ${rel}/${t}`, join(bdir, t), []);
}

for (const f of walkTS(join(croak, "sdk")).sort()) {
  run(`ts ${f.replace(croak + "\\", "")}`, "node",
    ["--experimental-strip-types", "--test", "--test-force-exit", f], croak);
}

const runners = [
  ["conformance", join(croak, "conformance/run.mjs")],
  ["fuzz", join(croak, "fuzz/run.mjs")],
  ["bench", join(croak, "bench/bench.mjs")],
  ["stability", join(croak, "stability/soak.mjs")],
  ["size", join(croak, "perf/size/run.mjs")],
  ["simd", join(croak, "perf/simd/smoke.mjs")],
];
for (const [label, p] of runners) if (existsSync(p)) run(`report ${label}`, "node", [p], croak);

run("acceptance/check.mjs", "node", [join(here, "check.mjs")], croak);

const failed = results.filter((r) => !r.ok);
writeFileSync(join(here, "v050-report.json"), JSON.stringify({
  at: new Date().toISOString(), passed: results.length - failed.length,
  total: results.length, results,
}, null, 2) + "\n");
console.log(`\nCROAK v0.50.0-alpha VERIFY: ${results.length - failed.length}/${results.length} passed`);
if (failed.length) {
  for (const f of failed) console.log(`  FAILED: ${f.label} :: ${f.tail.slice(0, 180)}`);
  process.exitCode = 1;
}
