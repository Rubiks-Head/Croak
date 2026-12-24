
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const pin = JSON.parse(readFileSync(resolve(root, "boringssl.json"), "utf8"));
const buildDir = resolve(root, "build");
const tarball = resolve(buildDir, "boringssl.tar.gz");
const vendorDir = resolve(buildDir, "vendor");
const sslBuild = resolve(buildDir, "boringssl");

function run(cmd, args) {
  const r = spawnSync(cmd, args, { stdio: "inherit" });
  if (r.status !== 0) throw new Error(`${cmd} failed (${r.status})`);
}

function download(url, dest) {
  if (process.platform === "win32") {
    const r = spawnSync("curl.exe", ["--ssl-no-revoke", "-fsSL", "--retry", "3",
      "--max-time", "300", "-o", dest, url], { stdio: "inherit" });
    if (r.status === 0) return;
  }
  const r = spawnSync("curl", ["-fsSL", "--retry", "3", "--max-time", "300",
    "-o", dest, url], { stdio: "inherit" });
  if (r.status !== 0) throw new Error(`download failed: ${url}`);
}

if (process.argv.includes("--check")) {
  const out = resolve(buildDir, "boringssl-head.json");
  mkdirSync(buildDir, { recursive: true });
  download("https://api.github.com/repos/google/boringssl/commits/main", out);
  const j = JSON.parse(readFileSync(out, "utf8"));
  console.log(`upstream BoringSSL main: ${j.sha.slice(0, 12)} (${j.commit.committer.date})`);
  console.log(`pinned ref: ${pin.ref}, sha256: ${pin.sha256.slice(0, 16)}...`);
  process.exit(0);
}

const url = pin.tarball ?? `https://codeload.github.com/google/boringssl/tar.gz/${pin.ref}`;
mkdirSync(buildDir, { recursive: true });
const cachedSha = existsSync(tarball)
  ? createHash("sha256").update(readFileSync(tarball)).digest("hex")
  : "";
if (cachedSha !== pin.sha256) {
  if (cachedSha) console.log(`cached tarball pin changed (${cachedSha.slice(0, 12)} -> ${pin.sha256.slice(0, 12)}), re-fetching`);
  console.log(`fetching ${url}`);
  rmSync(tarball, { force: true });
  download(url, tarball);
}
const sha = createHash("sha256").update(readFileSync(tarball)).digest("hex");
if (sha !== pin.sha256) {
  rmSync(tarball, { force: true });
  throw new Error(`sha256 mismatch: got ${sha}, pinned ${pin.sha256}`);
}
console.log(`verified sha256 ${sha} (ref: ${pin.ref})`);

rmSync(vendorDir, { recursive: true, force: true });
mkdirSync(vendorDir, { recursive: true });
run("tar", ["-xzf", tarball, "-C", vendorDir]);
const extracted = readdirSync(vendorDir).filter((d) =>
  statSync(resolve(vendorDir, d)).isDirectory() && existsSync(resolve(vendorDir, d, "CMakeLists.txt")));
if (extracted.length !== 1) throw new Error(`expected 1 extracted BoringSSL source tree, found ${extracted.length}`);
const src = resolve(vendorDir, extracted[0]);
const cacheFile = resolve(sslBuild, "CMakeCache.txt");
if (existsSync(cacheFile)) {
  const cached = readFileSync(cacheFile, "utf8").match(/^CMAKE_HOME_DIRECTORY:INTERNAL=(.+)$/m)?.[1];
  const norm = (s) => s.replace(/\\/g, "/").replace(/\/+$/, "").toLowerCase();
  if (!cached || norm(cached) !== norm(src)) {
    console.log("BoringSSL source changed; clearing stale CMake cache");
    rmSync(sslBuild, { recursive: true, force: true });
  }
}
run("cmake", ["-S", src, "-B", sslBuild, "-G", "Ninja",
  "-DCMAKE_BUILD_TYPE=Release", "-DOPENSSL_NO_ASM=ON"]);
run("ninja", ["-C", sslBuild, "ssl", "crypto"]);
writeFileSync(resolve(buildDir, "vendor/boringssl-root.txt"), src.replace(/\\/g, "/") + "\n");
console.log(`BoringSSL ready: ${sslBuild} (source: ${src})`);
