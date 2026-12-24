import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { basename, dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const fix = process.argv.includes("--fix");
const allScope = process.argv.includes("--all");
const skipDirs = new Set(["build", "build-wasm-full-work", "vendor", "dist", "evidence", "node_modules", ".git", "CMakeFiles"]);
const cExt = new Set([".c", ".cpp", ".cc", ".cxx", ".h", ".hpp", ".hxx", ".m", ".mm"]);
const jsExt = new Set([".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".tsx", ".jsx"]);
const ownedDirs = new Set(["include", "src", "modules", "server", "browser", "sdk", "wasm-full", "perf", "adaptive", "experimental", "plugins", "security-audit", "conformance/driver", "tests"]);
const regexWords = new Set(["return", "throw", "case", "delete", "void", "typeof", "instanceof", "in", "of", "new", "await", "yield", "else", "do", "if", "while", "for", "with"]);
const markerRe = /TO\u0044O|FI\u0058ME|^[\t ]*#[\t ]*if[\t ]+0\b/m;
const violations = [];
const files = [];

function inScope(rel) {
  if (allScope) return true;
  return rel === "CMakeLists.txt" || rel === "tools/lint-repo.mjs" || isOwned(rel);
}

function collect(dir) {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (skipDirs.has(entry.name)) continue;
    const full = join(dir, entry.name);
    const rel = relative(root, full).replace(/\\/g, "/");
    if (entry.isDirectory()) {
      if (allScope || isOwned(rel)) collect(full);
    } else if (entry.isFile() && inScope(rel)) files.push(full);
  }
}

function spaces(text) {
  return text.replace(/[^\r\n]/g, " ");
}

function regexAllowed(last) {
  if (last === "" || regexWords.has(last)) return true;
  if (/^[A-Za-z_$0-9]/.test(last)) return false;
  return !/[)\]}]/.test(last) && last !== "update";
}

function isIdentStart(ch) {
  return /[A-Za-z_$]/.test(ch);
}

function isIdentPart(ch) {
  return /[A-Za-z_$0-9]/.test(ch);
}

function stripCLike(src, isJs) {
  let out = "";
  let i = 0;
  const n = src.length;
  let line = 1;
  let brace = 0;
  let last = "";
  let mode = "code";
  const tmpl = [];
  const comments = [];
  const emit = (text) => {
    out += text;
    for (let k = 0; k < text.length; k++) if (text[k] === "\n") line++;
  };
  const comment = (startLine, pos, text) => {
    comments.push({ line: startLine, text: text.slice(0, 70).replace(/\s+/g, " ") });
    const lineStart = src.lastIndexOf("\n", pos - 1) + 1;
    const nl = src.indexOf("\n", pos + text.length);
    const lineEnd = nl < 0 ? n : nl;
    const before = src.slice(lineStart, pos);
    const after = src.slice(pos + text.length, lineEnd);
    if (/^[\t \r]*$/.test(before) && /^[\t \r]*$/.test(after)) {
      out = out.slice(0, out.length - before.length);
      return "";
    }
    return spaces(text);
  };
  if (src.startsWith("#!")) {
    const eol = src.indexOf("\n");
    if (eol < 0) return { out: src, comments };
    emit(src.slice(0, eol + 1));
    i = eol + 1;
  }
  while (i < n) {
    const start = i;
    const startLine = line;
    const ch = src[i];
    const next = src[i + 1];
    if (mode === "lineComment") {
      while (i < n && src[i] !== "\n") i++;
      emit(comment(startLine, start - 2, src.slice(start - 2, i)));
      mode = "code";
      continue;
    }
    if (mode === "blockComment") {
      while (i < n && !(src[i] === "*" && src[i + 1] === "/")) i++;
      if (i < n) i += 2;
      emit(comment(startLine, start - 2, src.slice(start - 2, i)));
      mode = "code";
      continue;
    }
    if (mode === "string" || mode === "char" || mode === "regex") {
      const stop = mode === "regex" ? "/" : mode === "string" ? '"' : "'";
      let cls = false;
      while (i < n) {
        const c = src[i];
        if (c === "\\" && i + 1 < n) {
          i += 2;
          continue;
        }
        if (mode === "regex") {
          if (c === "[") cls = true;
          else if (c === "]") cls = false;
          else if (c === "/" && !cls) {
            i++;
            while (i < n && /[A-Za-z]/.test(src[i])) i++;
            break;
          } else if (c === "\n") break;
        } else if (c === stop || c === "\n") {
          if (c === stop) i++;
          break;
        }
        i++;
      }
      emit(src.slice(start, i));
      mode = "code";
      last = "literal";
      continue;
    }
    if (mode === "template") {
      let nextMode = "template";
      while (i < n) {
        const c = src[i];
        if (c === "\\" && i + 1 < n) {
          i += 2;
          continue;
        }
        if (c === "`") {
          i++;
          nextMode = "code";
          break;
        }
        if (c === "$" && src[i + 1] === "{") {
          i += 2;
          tmpl.push(brace);
          brace++;
          last = "";
          nextMode = "code";
          break;
        }
        i++;
      }
      emit(src.slice(start, i));
      mode = nextMode;
      if (last !== "") last = "literal";
      continue;
    }
    if (ch === "/" && next === "/") {
      i += 2;
      mode = "lineComment";
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      mode = "blockComment";
      continue;
    }
    if (!isJs && ch === "R" && next === '"') {
      const r = /^R"([^\s()\\]{0,16})\(/.exec(src.slice(i));
      if (r) {
        const close = ")" + r[1] + '"';
        const end = src.indexOf(close, i + r[0].length);
        i = end < 0 ? n : end + close.length;
        emit(src.slice(start, i));
        last = "literal";
        continue;
      }
    }
    if (ch === '"' || ch === "'") {
      emit(ch);
      i++;
      mode = ch === '"' ? "string" : "char";
      continue;
    }
    if (ch === "`") {
      emit(ch);
      i++;
      mode = "template";
      continue;
    }
    if (ch === "/" && isJs && regexAllowed(last)) {
      emit(ch);
      i++;
      mode = "regex";
      continue;
    }
    if (isIdentStart(ch)) {
      while (i < n && isIdentPart(src[i])) i++;
      last = src.slice(start, i);
      emit(last);
      continue;
    }
    if (/[0-9]/.test(ch)) {
      while (i < n && /[A-Za-z0-9_.]/.test(src[i])) i++;
      emit(src.slice(start, i));
      last = "literal";
      continue;
    }
    if (/\s/.test(ch)) {
      while (i < n && /\s/.test(src[i])) i++;
      emit(src.slice(start, i));
      continue;
    }
    i++;
    emit(ch);
    if (ch === "+" && next === "+") {
      i++;
      emit("+");
      last = "update";
      continue;
    }
    if (ch === "-" && next === "-") {
      i++;
      emit("-");
      last = "update";
      continue;
    }
    if (ch === "{") brace++;
    if (ch === "}") {
      brace--;
      if (tmpl.length && brace === tmpl[tmpl.length - 1]) {
        tmpl.pop();
        mode = "template";
      }
    }
    last = ch;
  }
  return { out, comments };
}

function stripCMake(src) {
  let out = "";
  let inQuote = false;
  let brClose = "";
  const comments = [];
  const lines = src.split(/(\r?\n)/);
  let line = 1;
  for (let k = 0; k < lines.length; k += 2) {
    const text = lines[k];
    const nl = lines[k + 1] || "";
    if (line === 1 && text.startsWith("#!")) {
      out += text + nl;
      line++;
      continue;
    }
    let lineOut = "";
    let i = 0;
    while (i < text.length) {
      if (brClose) {
        if (text.startsWith(brClose, i)) {
          lineOut += brClose;
          i += brClose.length;
          brClose = "";
        } else {
          lineOut += " ";
          i++;
        }
        continue;
      }
      const c = text[i];
      if (inQuote) {
        lineOut += c;
        if (c === "\\" && i + 1 < text.length) {
          lineOut += text[i + 1];
          i += 2;
          continue;
        }
        if (c === '"') inQuote = false;
        i++;
        continue;
      }
      if (c === "\\" && i + 1 < text.length) {
        lineOut += text.slice(i, i + 2);
        i += 2;
        continue;
      }
      if (c === '"') {
        inQuote = true;
        lineOut += c;
        i++;
        continue;
      }
      if (c === "#") {
        const m = /^#\[(=*)\[/.exec(text.slice(i));
        if (m) {
          brClose = "]" + m[1] + "]";
          lineOut += spaces(m[0]);
          i += m[0].length;
          comments.push({ line, text: text.slice(i, i + 70) });
          continue;
        }
        if (/^[\t ]*$/.test(lineOut)) lineOut = "";
        comments.push({ line, text: text.slice(i, i + 70) });
        break;
      }
      lineOut += c;
      i++;
    }
    out += lineOut + nl;
    line++;
  }
  return { out, comments };
}

function isCodeFile(name) {
  return cExt.has(name.slice(name.lastIndexOf("."))) || jsExt.has(name.slice(name.lastIndexOf(".")));
}

function isOwned(rel) {
  for (const d of ownedDirs) if (rel === d || rel.startsWith(d + "/")) return true;
  return false;
}

collect(root);
const folders = new Map();
for (const full of files) {
  const name = basename(full);
  const dir = dirname(full);
  const rel = relative(root, full).replace(/\\/g, "/");
  const code = isCodeFile(name);
  const cmake = name === "CMakeLists.txt";
  if (!code && !cmake) continue;
  const src = readFileSync(full, "utf8");
  const result = cmake ? stripCMake(src) : stripCLike(src, jsExt.has(name.slice(name.lastIndexOf("."))));
  for (const c of result.comments) violations.push(`COMMENT ${rel}:${c.line} ${c.text}`);
  if (code && src.split(/\r?\n/).length >= 500) violations.push(`LINES ${rel} ${src.split(/\r?\n/).length}`);
  if (code && markerRe.test(result.out)) violations.push(`MARKER ${rel}`);
  if (fix && isOwned(rel) && result.out !== src) writeFileSync(full, result.out, "utf8");
  if (!folders.has(dir)) folders.set(dir, []);
  folders.get(dir).push(name);
}
for (const [dir, names] of folders) {
  const rel = relative(root, dir).replace(/\\/g, "/") || ".";
  if (names.length > 5 && rel !== "tools") violations.push(`FILES ${rel} ${names.length}`);
  const seen = new Set();
  for (const name of names) {
    const key = name.toLowerCase();
    if (seen.has(key)) violations.push(`DUPNAME ${rel}/${name}`);
    seen.add(key);
  }
}
for (const v of violations) console.log(v);
console.log(`${violations.length} violations across ${files.length} files`);
if (violations.length) process.exit(1);
