
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const extra = dirname(fileURLToPath(import.meta.url));
const croak = resolve(extra, "..", "..", "..");
const vendor = resolve(croak, "build", "vendor");
const manifest = JSON.parse(readFileSync(join(extra, "vendor.json"), "utf8"));

function run(cmd, args) {
  const r = spawnSync(cmd, args, { stdio: "inherit" });
  if (r.status !== 0) throw new Error(`${cmd} ${args.join(" ")} failed (${r.status})`);
}

function download(url, dest) {
  const args = ["-fsSL", "--retry", "3", "--max-time", "300", "-o", dest, url];
  if (process.platform === "win32") {
    const r = spawnSync("curl.exe", ["--ssl-no-revoke", ...args], { stdio: "inherit" });
    if (r.status === 0) return;
  }
  const r = spawnSync("curl", args, { stdio: "inherit" });
  if (r.status !== 0) throw new Error(`download failed: ${url}`);
}

function sha256File(path) {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function findLibs(dir, names) {
  const found = [];
  for (const name of names) {
    const candidate = join(dir, name);
    if (existsSync(candidate)) found.push(candidate);
  }
  return found;
}

mkdirSync(join(vendor, "cache"), { recursive: true });
const cmakeVars = [];

for (const dep of manifest.deps) {
  const tarball = join(vendor, "cache", `${dep.name}-${dep.sha256.slice(0, 16)}.tar.gz`);
  const src = join(vendor, dep.sourceDir);
  const build = join(vendor, dep.buildDir);
  const stamp = join(build, ".croak-vendor-sha256");

  if (!existsSync(tarball)) {
    console.log(`fetching ${dep.project} ${dep.ref} -> ${tarball}`);
    rmSync(tarball, { force: true });
    download(dep.url, tarball);
  }
  const sha = sha256File(tarball);
  if (sha !== dep.sha256) {
    rmSync(tarball, { force: true });
    throw new Error(`${dep.name} sha256 mismatch: got ${sha}, pinned ${dep.sha256}`);
  }
  console.log(`${dep.name}: verified sha256 ${sha}`);

  if (!existsSync(join(src, dep.cmakeSource === "." ? "CMakeLists.txt" : dep.cmakeSource))) {

    const stage = join(vendor, "extract", dep.name);
    rmSync(stage, { recursive: true, force: true });
    mkdirSync(stage, { recursive: true });
    const excludes = (dep.extractExclude || []).map((p) => `--exclude=${p}`);
    run("tar", ["-xzf", tarball, "-C", stage, ...excludes]);
    const entries = readdirSync(stage);
    let root = stage;
    if (entries.length === 1 && statSync(join(stage, entries[0])).isDirectory()) {
      root = join(stage, entries[0]);
    }
    rmSync(src, { recursive: true, force: true });
    mkdirSync(dirname(src), { recursive: true });
    renameSync(root, src);
    rmSync(stage, { recursive: true, force: true });
  }

  const cached = existsSync(stamp) && readFileSync(stamp, "utf8").trim() === dep.sha256;
  const libDir = join(build, dep.libSubdir || ".");
  const existing = findLibs(libDir, dep.libs);
  if (!cached || existing.length < (dep.requiredLibs ?? 1)) {
    rmSync(build, { recursive: true, force: true });
    mkdirSync(build, { recursive: true });
    const cmakeArgs = ["-S", join(src, dep.cmakeSource), "-B", build, "-G", "Ninja",
      "-DCMAKE_BUILD_TYPE=Release", ...dep.cmakeArgs];
    run("cmake", cmakeArgs);
    run("ninja", ["-C", build, ...dep.targets]);
    writeFileSync(stamp, dep.sha256 + "\n");
  }
  const libs = findLibs(libDir, dep.libs);
  if (libs.length === 0) throw new Error(`${dep.name}: static libraries not found in ${build}`);
  const tag = dep.name.toUpperCase();
  cmakeVars.push(`set(CROAK_EXT_${tag}_INCLUDE "${join(src, dep.includeDir).replace(/\\/g, "/")}")`);
  cmakeVars.push(`set(CROAK_EXT_${tag}_LIBS "${libs.map((p) => p.replace(/\\/g, "/")).join(";")}")`);
  console.log(`${dep.name}: ready ${libs.join(", ")}`);
}

const fragment = join(vendor, "codec-vendor.cmake");
writeFileSync(fragment, cmakeVars.join("\n") + "\n");
console.log(`wrote ${fragment}`);
