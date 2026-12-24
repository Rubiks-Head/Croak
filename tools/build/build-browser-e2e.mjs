
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const arg = (name, fallback) => {
  const hit = process.argv.find((a) => a.startsWith(`--${name}=`));
  return hit ? hit.slice(name.length + 3) : fallback;
};

const sources = [
  "browser/frame.ts",
  "browser/croak/wasm.ts",
  "browser/croak/full-wasm.ts",
  "browser/croak-e2e/http.ts",
  "browser/croak-e2e/tls.ts",
  "browser/croak-e2e/tunnel/common.ts",
  "browser/croak-e2e/tunnel/wisp.ts",
  "browser/croak-e2e/tunnel/ws-session.ts",
  "browser/croak-e2e/transport.ts",
];

const outDir = resolve(root, arg("out-dir", "dist"));
const outFile = resolve(outDir, "croak-e2e.mjs");
const wasmSource = resolve(root, "dist/croak-full.wasm");
const wasmTarget = resolve(outDir, "croak-full.wasm");

const exported = new Set();
const parts = [];

for (const rel of sources) {
  const path = resolve(root, rel);
  const js = stripTypeScriptTypes(readFileSync(path, "utf8"), { mode: "strip" });
  for (const m of js.matchAll(/^export\s+(?:async\s+)?(?:function|class|const|let|var)\s+([A-Za-z_$][\w$]*)/gm)) {
    exported.add(m[1]);
  }
  const body = js
    .replace(/^\s*RawOp(?:en|ened)?:\s*0x0[cd],\s*$/gm, "")
    .replace(/^\s*import\s+[^;]*?\s+from\s+["'][^"']+["'];?\s*$/gm, "")
    .replace(/^export\s+default\s+[A-Za-z_$][\w$]*;?\s*$/gm, "")
    .replace(/^export\s+(?=(?:async\s+)?(?:function|class|const|let|var)\b)/gm, "");
  parts.push(body.trim());
}

const bundle = parts.join("\n\n") + `\n\nexport { ${[...exported].sort().join(", ")} };\nexport default Croak;\n`;
mkdirSync(outDir, { recursive: true });
writeFileSync(outFile, bundle);

const check = spawnSync(process.execPath, ["--check", outFile], { encoding: "utf8" });
if (check.status !== 0) {
  console.error(check.stderr);
  process.exit(check.status ?? 1);
}

if (resolve(wasmSource) !== resolve(wasmTarget)) {
  copyFileSync(wasmSource, wasmTarget);
} else if (!readFileSync(wasmSource).length) {
  throw new Error(`missing WASM artifact: ${wasmSource}`);
}

console.log(`croak-e2e.mjs: ${statSync(outFile).size} bytes (${sources.length} modules, node --check OK)`);
console.log(`croak-full.wasm: ${statSync(wasmSource).size} bytes at ${wasmTarget}`);
