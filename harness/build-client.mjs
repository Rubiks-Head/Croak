
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const out = process.argv[2] ?? resolve(root, "dist/global-transport.mjs");

function strip(rel) {
  const src = readFileSync(resolve(root, rel), "utf8");
  return stripTypeScriptTypes(src, { mode: "strip" });
}

const frame = strip("browser/frame.ts")
  .replace(/^export /gm, "")
  .trim();
const client = strip("browser/client.ts")
  .replace(/^import \{[\s\S]*?\} from "\.\/frame\.ts";/m, "")
  .replace(/^export /gm, "")
  .trim();

const bundle = `// CGT/1 GlobalTransport — generated from src/frame.ts + src/client.ts\n${frame}\n\n${client}\n\nexport { GlobalTransport };\nexport default GlobalTransport;\n`;
mkdirSync(dirname(out), { recursive: true });
writeFileSync(out, bundle);
console.log(`built ${out} (${Buffer.byteLength(bundle)} bytes)`);
