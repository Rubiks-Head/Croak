
import { spawnSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const croak = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const bsBuild = join(croak, "build/boringssl");
const bsRootFile = join(croak, "build/vendor/boringssl-root.txt");
const bsRoot = existsSync(bsRootFile) ? readFileSync(bsRootFile, "utf8").trim()
                                     : join(croak, "build/vendor/boringssl-main");
const coreBuild = join(croak, "build/croak");

const results = [];
function run(label, cmd, args, cwd = croak) {
  const t0 = Date.now();
  const r = spawnSync(cmd, args, { cwd, stdio: "pipe", encoding: "utf8" });
  const out = ((r.stdout || "") + (r.stderr || "")).trim();
  const ok = r.status === 0;
  results.push({ label, ok, ms: Date.now() - t0, tail: out.split("\n").slice(-4).join(" | ") });
  console.log(`${ok ? "PASS" : "FAIL"}  ${label}  (${Date.now() - t0} ms)`);
  if (!ok) {
    console.log(out.split("\n").slice(-20).join("\n"));
    throw new Error(`verification failed: ${label}`);
  }
}

if (existsSync(bsBuild) && existsSync(join(bsBuild, "libssl.a"))) {
  run("core: cmake", "cmake", ["-S", croak, "-B", coreBuild, "-G", "Ninja",
    `-DCROAK_BORINGSSL_BUILD=${bsBuild.replace(/\\/g, "/")}`,
    `-DCROAK_BORINGSSL_ROOT=${bsRoot.replace(/\\/g, "/")}`]);
  run("core: ninja", "ninja", ["-C", coreBuild]);
  run("core: croak_test", join(coreBuild, process.platform === "win32" ? "croak_test.exe" : "croak_test"), []);
} else {
  results.push({ label: "core: BoringSSL libs missing", ok: false, ms: 0, tail: "run tools/build.mjs first" });
  console.log("FAIL  core: BoringSSL libs missing — run tools/build.mjs first");
}

const coreLib = join(coreBuild, process.platform === "win32" ? "libcroak_core.a" : "libcroak_core.a");
const modulesDir = join(croak, "modules");
const moduleDirs = [];
if (existsSync(modulesDir)) {
  for (const name of readdirSync(modulesDir).sort()) {
    const mdir = join(modulesDir, name);
    if (existsSync(join(mdir, "CMakeLists.txt"))) moduleDirs.push([name, mdir, join(croak, "build/modules", name)]);
    if (existsSync(mdir)) {
      for (const sub of readdirSync(mdir).sort()) {
        const sdir = join(mdir, sub);
        if (existsSync(join(sdir, "CMakeLists.txt"))) moduleDirs.push([`${name}/${sub}`, sdir, join(croak, "build/modules", name, sub)]);
      }
    }
  }
}
const wtDir = join(croak, "server/webtransport");
if (existsSync(join(wtDir, "CMakeLists.txt"))) {
  moduleDirs.push(["server/webtransport", wtDir, join(croak, "build/modules/server/webtransport")]);
}
if (moduleDirs.length === 0) {
  results.push({ label: "modules: discovery", ok: false, ms: 0, tail: "no module CMakeLists.txt found" });
  console.log("FAIL  modules: discovery — no module CMakeLists.txt found");
}
for (const [name, mdir, bdir] of moduleDirs) {
  run(`module ${name}: cmake`, "cmake", ["-S", mdir, "-B", bdir, "-G", "Ninja",
    `-DCROAK_ROOT=${croak.replace(/\\/g, "/")}`,
    `-DCROAK_CORE=${coreLib.replace(/\\/g, "/")}`,
    `-DCROAK_BORINGSSL_BUILD=${bsBuild.replace(/\\/g, "/")}`,
    `-DCROAK_BORINGSSL_ROOT=${bsRoot.replace(/\\/g, "/")}`]);
  if (existsSync(join(bdir, "build.ninja"))) run(`module ${name}: ninja`, "ninja", ["-C", bdir]);
  const tests = readdirSync(bdir).filter((f) => f.endsWith("_test.exe") || (!f.endsWith(".exe") && f.endsWith("_test")));
  if (tests.length === 0) {
    results.push({ label: `module ${name}: test executable`, ok: false, ms: 0, tail: "no *_test executable found" });
    console.log(`FAIL  module ${name}: no *_test executable found`);
  }
  for (const t of tests) run(`module ${name}: ${t}`, join(bdir, t), []);
}

run("wasm: core", "node", [join(croak, "tools/build-wasm.mjs")]);
run("wasm: smoke", "node", [join(croak, "tests/wasm-smoke.mjs")]);
run("wasm: full build", "node", [join(croak, "tools/build-wasm-full.mjs")]);
run("wasm: full smoke", "node", [join(croak, "tests/wasm-full-smoke.mjs")]);
run("wasm: extended ABI + alloc stress", "node", [join(croak, "wasm-full/smoke-extended.mjs")]);
run("wasm: tls verify", "node", [join(croak, "tests/tls-verify.mjs")]);
run("wasm: tls versions", "node", [join(croak, "tests/tls/tls-versions.mjs")]);
run("sdk: export parity", "node", [join(croak, "sdk/types/scripts/verify-exports.mjs")]);
run("cgt: node tests", "node", ["--experimental-strip-types", "--test", "--test-force-exit",
  join(croak, "browser/client.test.ts"),
  join(croak, "browser/relay/server.test.ts"),
  join(croak, "browser/croak-transport.test.ts"),
  join(croak, "browser/croak/quic-transport.test.ts"),
  join(croak, "browser/croak-e2e/transport.test.ts")]);

const failed = results.filter((r) => !r.ok);
console.log(`\nCROAK VERIFY: ${results.length - failed.length}/${results.length} passed`);
if (failed.length) {
  for (const f of failed) console.log(`  FAILED: ${f.label} :: ${f.tail.slice(0, 200)}`);
  process.exit(1);
}
