
import { spawn, spawnSync } from "node:child_process";
import { existsSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const fuzzDir = dirname(fileURLToPath(import.meta.url));

function parseArgs(argv) {
  const o = {
    iterations: 100000,
    seed: 802977,
    timeoutMs: 500,
    watchdogMs: 30000,
    target: "",
    bin: "",
  };
  for (const a of argv) {
    if (a.startsWith("--iterations=")) o.iterations = Number(a.slice(13));
    else if (a.startsWith("--seed=")) o.seed = Number(a.slice(7));
    else if (a.startsWith("--timeout-ms=")) o.timeoutMs = Number(a.slice(13));
    else if (a.startsWith("--watchdog-ms=")) o.watchdogMs = Number(a.slice(14));
    else if (a.startsWith("--target=")) o.target = a.slice(9);
    else if (a.startsWith("--bin=")) o.bin = a.slice(6);
  }
  return o;
}

function findBinary(explicit) {
  if (explicit) return resolve(explicit);
  const candidates = [
    join(fuzzDir, "build", process.platform === "win32" ? "croak_fuzz.exe" : "croak_fuzz"),
    join(fuzzDir, "build", "Release", process.platform === "win32" ? "croak_fuzz.exe" : "croak_fuzz"),
  ];
  for (const c of candidates) if (existsSync(c)) return c;
  return "";
}

function ensureBuilt(bin) {
  if (bin) return true;
  const cmake = spawnSync("cmake", [
    "-S", fuzzDir, "-B", join(fuzzDir, "build"), "-G", "Ninja",
    "-DCMAKE_BUILD_TYPE=Release",
  ], { stdio: "inherit" });
  if (cmake.status !== 0) return false;
  const ninja = spawnSync("ninja", ["-C", join(fuzzDir, "build")], { stdio: "inherit" });
  return ninja.status === 0;
}

const opts = parseArgs(process.argv.slice(2));
const bin = findBinary(opts.bin);
if (!ensureBuilt(bin)) {
  console.error("croak_fuzz build failed");
  process.exit(2);
}
const exe = bin || findBinary("");
if (!exe) {
  console.error("croak_fuzz binary not found");
  process.exit(2);
}

const args = [
  `--iterations=${opts.iterations}`,
  `--seed=${opts.seed}`,
  `--timeout-ms=${opts.timeoutMs}`,
];
if (opts.target) args.push(`--target=${opts.target}`);

const startedAt = Date.now();
let lastProgress = startedAt;
let summary = null;
let hung = false;
let timedOut = false;
const crashSamples = [];
const progressLines = [];

console.log(`[fuzz] ${relative(process.cwd(), exe)} ${args.join(" ")}`);
const child = spawn(exe, args, { stdio: ["ignore", "pipe", "pipe"] });

function onLine(line) {
  const text = line.trim();
  if (!text) return;
  if (text.startsWith("FUZZ_JSON:")) {
    try {
      summary = JSON.parse(text.slice("FUZZ_JSON:".length));
    } catch (e) {
      console.error(`[fuzz] failed to parse FUZZ_JSON: ${e.message}`);
    }
  } else if (text.startsWith("CRASH ")) {
    const m = /^CRASH iter=(\d+) target=(\S+) code=(0x[0-9a-f]+) input_hex=([0-9a-f]*)$/.exec(text);
    if (m) {
      crashSamples.push({
        iteration: Number(m[1]),
        target: m[2],
        code: m[3],
        input_hex: m[4],
      });
    }
  } else if (text.startsWith("PROGRESS ")) {
    progressLines.push(text);
    lastProgress = Date.now();
  }
  console.log(text);
}

function feed(stream, isStderr) {
  let buf = "";
  stream.setEncoding("utf8");
  stream.on("data", (chunk) => {
    lastProgress = Date.now();
    buf += chunk;
    let idx;
    while ((idx = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, idx);
      buf = buf.slice(idx + 1);
      onLine(isStderr ? `[stderr] ${line}` : line);
    }
  });
  stream.on("end", () => {
    if (buf) onLine(isStderr ? `[stderr] ${buf}` : buf);
  });
}
feed(child.stdout, false);
feed(child.stderr, true);

const watchdog = setInterval(() => {
  if (Date.now() - lastProgress > opts.watchdogMs) {
    hung = true;
    timedOut = true;
    console.error(`[fuzz] watchdog: no progress for ${opts.watchdogMs} ms, terminating`);
    try {
      if (process.platform === "win32") {
        spawnSync("taskkill", ["/PID", String(child.pid), "/F"], { stdio: "ignore" });
      } else {
        child.kill("SIGKILL");
      }
    } catch (e) {
      console.error(`[fuzz] kill failed: ${e.message}`);
    }
  }
}, 1000);

function writeReport(exitCode, signal) {
  const elapsedMs = Date.now() - startedAt;
  const report = {
    version: "0.50.0-alpha",
    binary: relative(process.cwd(), exe).replace(/\\/g, "/"),
    seed: opts.seed,
    iterations: summary ? summary.iterations : opts.iterations,
    requested_iterations: opts.iterations,
    crashes: summary ? summary.crashes : crashSamples.length,
    hangs: hung ? 1 : 0,
    timeouts: (summary ? summary.timeouts : 0) + (timedOut ? 1 : 0),
    exceptions: summary ? summary.exceptions : 0,
    elapsed_ms: summary ? summary.elapsed_ms : elapsedMs,
    wall_ms: elapsedMs,
    targets_covered: summary ? summary.targets_covered : [],
    targets: summary ? summary.targets : {},
    crash_samples: crashSamples,
    progress_checkpoints: progressLines.length,
    completed: Boolean(summary) && !hung,
    status: (summary && summary.crashes === 0 && !hung) ? "pass" : "fail",
    exit_code: exitCode,
    signal: signal || null,
  };
  const outPath = join(fuzzDir, "report.json");
  writeFileSync(outPath, JSON.stringify(report, null, 2) + "\n");
  console.log(`[fuzz] wrote ${relative(process.cwd(), outPath).replace(/\\/g, "/")} (${report.status})`);
  return report;
}

child.on("close", (code, signal) => {
  clearInterval(watchdog);
  const report = writeReport(code ?? 1, signal);
  if (!report.completed || report.crashes > 0) process.exitCode = 1;
});
