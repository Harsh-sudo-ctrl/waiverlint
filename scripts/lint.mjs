#!/usr/bin/env node
/**
 * Zero-dependency static linter for waiverlint.
 * Checks:
 *  - JavaScript syntax via `node --check` on every source, bin, script, and test file
 *  - No trailing whitespace or tabs
 *  - Trailing newline at EOF
 *  - No `console.log` left in `src/` or `bin/`
 *  - No dangerous dynamic execution APIs (`eval`, `new Function`, `child_process.exec`) in `src/` or `bin/`
 *  - Zero runtime dependencies in package.json
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const ROOT = path.resolve(import.meta.dirname, "..");
const SCAN_DIRS = ["bin", "src", "scripts", "test"];
const JS_EXTS = new Set([".js", ".mjs", ".cjs"]);

function collectJsFiles(dir) {
  const results = [];
  if (!fs.existsSync(dir)) return results;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectJsFiles(full));
    } else if (entry.isFile() && JS_EXTS.has(path.extname(entry.name))) {
      results.push(full);
    }
  }
  return results.sort();
}

const errors = [];
const files = SCAN_DIRS.flatMap((d) => collectJsFiles(path.join(ROOT, d)));

for (const file of files) {
  const rel = path.relative(ROOT, file).split(path.sep).join("/");
  const isProd = rel.startsWith("src/") || rel.startsWith("bin/");

  // 1. Syntax check via Node itself
  try {
    execFileSync(process.execPath, ["--check", file], { stdio: "pipe" });
  } catch (err) {
    errors.push(`${rel}: syntax error\n${err.stderr?.toString() || err.message}`);
    continue;
  }

  const content = fs.readFileSync(file, "utf8");
  if (content.length > 0 && !content.endsWith("\n")) {
    errors.push(`${rel}: missing trailing newline at EOF`);
  }

  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const lineNo = i + 1;

    if (/[ \t]+$/.test(line)) {
      errors.push(`${rel}:${lineNo}: trailing whitespace`);
    }
    if (line.includes("\t")) {
      errors.push(`${rel}:${lineNo}: tab character found (use 2 spaces)`);
    }
    if (isProd && /\bconsole\.log\s*\(/.test(line)) {
      errors.push(`${rel}:${lineNo}: avoid console.log in production code`);
    }
    if (isProd && /\beval\s*\(/.test(line)) {
      errors.push(`${rel}:${lineNo}: forbidden eval() call`);
    }
    if (isProd && /\bnew\s+Function\s*\(/.test(line)) {
      errors.push(`${rel}:${lineNo}: forbidden new Function() call`);
    }
    if (isProd && /\bchild_process\b/.test(line)) {
      errors.push(`${rel}:${lineNo}: unexpected child_process import in production code`);
    }
  }
}

// Verify package.json keeps zero runtime dependencies
const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));
if (pkg.dependencies && Object.keys(pkg.dependencies).length > 0) {
  errors.push("package.json: expected zero runtime dependencies");
}

if (errors.length > 0) {
  process.stderr.write(`${errors.join("\n")}\n\nlint failed with ${errors.length} issue(s).\n`);
  process.exitCode = 1;
} else {
  process.stdout.write(`lint passed (${files.length} JS file(s) checked).\n`);
}
