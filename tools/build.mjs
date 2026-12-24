
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(fileURLToPath(new URL("..", import.meta.url)));
const build = resolve(root, "build/croak");
const bsBuild = resolve(root, "build/boringssl");

function run(cmd, args) {
  const r = spawnSync(cmd, args, { stdio: "inherit" });
  if (r.status !== 0) process.exit(r.status ?? 1);
}

run("node", [resolve(root, "tools/update-boringssl.mjs")]);
const rootFile = resolve(root, "build/vendor/boringssl-root.txt");
const bsRoot = existsSync(rootFile) ? readFileSync(rootFile, "utf8").trim()
                                   : resolve(root, "build/vendor/boringssl-main");
run("cmake", ["-S", root, "-B", build, "-G", "Ninja",
  "-DCMAKE_BUILD_TYPE=Release",
  `-DCROAK_BORINGSSL_BUILD=${bsBuild.replace(/\\/g, "/")}`,
  `-DCROAK_BORINGSSL_ROOT=${bsRoot.replace(/\\/g, "/")}`]);
run("ninja", ["-C", build]);
run(resolve(build, process.platform === "win32" ? "croak_test.exe" : "croak_test"), []);
run("node", [resolve(root, "tools/build-wasm.mjs")]);
run("node", [resolve(root, "tests/wasm-smoke.mjs")]);
