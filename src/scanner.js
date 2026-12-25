/**
 * File-system and string scanner for waivers and suppressions.
 *
 * Security invariants:
 * - Never follows symlinks outside the scan root.
 * - Skips binary files and files larger than `maxFileSizeBytes`.
 * - Produces deterministic, sorted output.
 */

import fs from "node:fs";
import path from "node:path";
import { scanOsvScannerToml, scanSourceLine, scanTrivyIgnore } from "./adapters.js";

export const DEFAULT_EXTENSIONS = Object.freeze([
  ".js", ".mjs", ".cjs", ".jsx",
  ".ts", ".mts", ".cts", ".tsx",
  ".py", ".pyi",
  ".go",
  ".rs",
  ".sh", ".bash", ".zsh",
  ".rb",
  ".yaml", ".yml",
  ".toml",
  ".tf", ".hcl",
  ".java", ".kt", ".cs", ".c", ".h", ".cpp", ".hpp",
]);

export const DEFAULT_IGNORE_PATTERNS = Object.freeze([
  ".git/**",
  "node_modules/**",
  "dist/**",
  "build/**",
  "coverage/**",
  "vendor/**",
  ".venv/**",
  "__pycache__/**",
  "target/**",
]);

const DEFAULT_MAX_FILE_SIZE = 2 * 1024 * 1024; // 2 MiB
const BINARY_CHECK_BYTES = 8192;

/**
 * Normalize a path to forward slashes for deterministic output and matching.
 *
 * @param {string} p
 * @returns {string}
 */
export function toPosixPath(p) {
  return p.split(path.sep).join("/").replace(/\\/g, "/");
}

/**
 * Compile a simple glob pattern (`**`, `*`, `?`) to a RegExp safely without ReDoS risk.
 *
 * @param {string} pattern
 * @returns {RegExp}
 */
export function compileGlob(pattern) {
  const normalized = toPosixPath(pattern).replace(/^\.\//, "");
  let source = "^";
  for (let i = 0; i < normalized.length; i += 1) {
    const ch = normalized[i];
    if (ch === "*") {
      if (normalized[i + 1] === "*") {
        i += 1;
        if (normalized[i + 1] === "/") {
          i += 1;
          source += "(?:.*/)?";
        } else {
          source += ".*";
        }
      } else {
        source += "[^/]*";
      }
    } else if (ch === "?") {
      source += "[^/]";
    } else if (/[.+^${}()|[\]\\]/.test(ch)) {
      source += `\\${ch}`;
    } else {
      source += ch;
    }
  }
  source += "$";
  return new RegExp(source);
}

/**
 * Check whether a relative POSIX path matches any compiled glob.
 *
 * @param {string} relPath
 * @param {RegExp[]} globs
 * @returns {boolean}
 */
function matchesAnyGlob(relPath, globs) {
  const normalized = toPosixPath(relPath).replace(/^\.\//, "");
  return globs.some((re) => re.test(normalized));
}

/**
 * Detect whether a Buffer likely contains binary data (null byte in prefix).
 *
 * @param {Buffer} buffer
 * @returns {boolean}
 */
function isBinaryBuffer(buffer) {
  const len = Math.min(buffer.length, BINARY_CHECK_BYTES);
  for (let i = 0; i < len; i += 1) {
    if (buffer[i] === 0) return true;
  }
  return false;
}

/**
 * Determine whether a file path is a supported suppression file or source file.
 *
 * @param {string} filePath
 * @param {Set<string>} extensions
 * @returns {"trivyignore" | "osv-scanner" | "source" | null}
 */
export function classifyFile(filePath, extensions) {
  const base = path.basename(filePath).toLowerCase();
  if (base === ".trivyignore" || base === "trivyignore" || base.endsWith(".trivyignore")) {
    return "trivyignore";
  }
  if (base === "osv-scanner.toml" || base === ".osv-scanner.toml") {
    return "osv-scanner";
  }
  const ext = path.extname(base);
  if (extensions.has(ext)) {
    return "source";
  }
  return null;
}

/**
 * Pure function to scan a string's contents for waivers.
 *
 * @param {string} content
 * @param {string} filePath
 * @param {{
 *   includeTools?: string[],
 *   excludeTools?: string[]
 * }} [options]
 * @returns {Array<object>}
 */
export function scanContent(content, filePath, options = {}) {
  const normalizedPath = toPosixPath(filePath);
  const base = path.basename(normalizedPath).toLowerCase();
  const ext = path.extname(base);

  let rawWaivers = [];
  if (base === ".trivyignore" || base === "trivyignore" || base.endsWith(".trivyignore")) {
    rawWaivers = scanTrivyIgnore(content, normalizedPath);
  } else if (base === "osv-scanner.toml" || base === ".osv-scanner.toml") {
    rawWaivers = scanOsvScannerToml(content, normalizedPath);
  } else {
    const lines = content.split(/\r?\n/);
    let inBlockComment = false;
    for (let idx = 0; idx < lines.length; idx += 1) {
      const line = lines[idx];
      const found = scanSourceLine(line, idx + 1, normalizedPath, ext, inBlockComment);
      if (found.length > 0) {
        rawWaivers.push(...found);
      }

      // Simple block comment tracking for C-style files (`/* ... */`).
      if (!inBlockComment) {
        const openIdx = line.indexOf("/*");
        if (openIdx !== -1) {
          const closeIdx = line.indexOf("*/", openIdx + 2);
          if (closeIdx === -1) inBlockComment = true;
        }
      } else if (line.includes("*/")) {
        inBlockComment = false;
      }
    }
  }

  const includeSet =
    options.includeTools && options.includeTools.length > 0
      ? new Set(options.includeTools)
      : null;
  const excludeSet =
    options.excludeTools && options.excludeTools.length > 0
      ? new Set(options.excludeTools)
      : null;

  return rawWaivers.filter((w) => {
    if (includeSet && !includeSet.has(w.tool)) return false;
    if (excludeSet && excludeSet.has(w.tool)) return false;
    return true;
  });
}

/**
 * Compare two waivers deterministically.
 */
function compareWaivers(a, b) {
  if (a.file !== b.file) return a.file.localeCompare(b.file);
  if (a.line !== b.line) return a.line - b.line;
  if (a.column !== b.column) return a.column - b.column;
  if (a.tool !== b.tool) return a.tool.localeCompare(b.tool);
  return a.rules.join(",").localeCompare(b.rules.join(","));
}

/**
 * Scan one or more files/directories for waivers and suppressions.
 *
 * @param {string | string[]} targets
 * @param {{
 *   cwd?: string,
 *   ignore?: string[],
 *   extensions?: string[],
 *   maxFileSizeBytes?: number,
 *   includeTools?: string[],
 *   excludeTools?: string[]
 * }} [options]
 * @returns {{
 *   filesScanned: number,
 *   waivers: Array<object>,
 *   skipped: Array<{ file: string, reason: string }>
 * }}
 */
export function scanPath(targets, options = {}) {
  const cwd = path.resolve(options.cwd || process.cwd());
  const targetList = Array.isArray(targets) ? targets : [targets];
  const extensions = new Set(
    (options.extensions || DEFAULT_EXTENSIONS).map((ext) =>
      ext.startsWith(".") ? ext.toLowerCase() : `.${ext.toLowerCase()}`
    )
  );
  const maxFileSizeBytes = options.maxFileSizeBytes ?? DEFAULT_MAX_FILE_SIZE;
  const ignorePatterns = options.ignore
    ? [...DEFAULT_IGNORE_PATTERNS, ...options.ignore]
    : [...DEFAULT_IGNORE_PATTERNS];
  const ignoreGlobs = ignorePatterns.map(compileGlob);

  const visitedDirs = new Set();
  const seenFiles = new Set();
  const waivers = [];
  const skipped = [];
  let filesScanned = 0;

  const rootRealCache = new Map();

  function isWithinRoot(candidateReal, rootReal) {
    return (
      candidateReal === rootReal ||
      candidateReal.startsWith(rootReal + path.sep)
    );
  }

  function scanFile(absPath, displayRoot) {
    const realPath = fs.realpathSync(absPath);
    if (seenFiles.has(realPath)) return;
    seenFiles.add(realPath);

    const relPath = toPosixPath(path.relative(displayRoot, absPath)) || path.basename(absPath);
    const kind = classifyFile(absPath, extensions);
    if (!kind) return;

    const stat = fs.statSync(realPath);
    if (stat.size > maxFileSizeBytes) {
      skipped.push({ file: relPath, reason: "exceeds-max-size" });
      return;
    }

    const buffer = fs.readFileSync(realPath);
    if (isBinaryBuffer(buffer)) {
      skipped.push({ file: relPath, reason: "binary-file" });
      return;
    }

    const content = buffer.toString("utf8");
    const found = scanContent(content, relPath, {
      includeTools: options.includeTools,
      excludeTools: options.excludeTools,
    });
    filesScanned += 1;
    waivers.push(...found);
  }

  function walkDir(dirPath, rootReal, displayRoot) {
    const realDir = fs.realpathSync(dirPath);
    if (!isWithinRoot(realDir, rootReal)) {
      skipped.push({
        file: toPosixPath(path.relative(displayRoot, dirPath)),
        reason: "symlink-outside-root",
      });
      return;
    }
    if (visitedDirs.has(realDir)) return;
    visitedDirs.add(realDir);

    const entries = fs.readdirSync(dirPath, { withFileTypes: true }).sort((a, b) =>
      a.name.localeCompare(b.name)
    );

    for (const entry of entries) {
      const fullPath = path.join(dirPath, entry.name);
      const relPath = toPosixPath(path.relative(displayRoot, fullPath));

      if (matchesAnyGlob(relPath, ignoreGlobs) || matchesAnyGlob(`${relPath}/`, ignoreGlobs)) {
        continue;
      }

      if (entry.isSymbolicLink()) {
        let targetStat;
        try {
          const targetReal = fs.realpathSync(fullPath);
          if (!isWithinRoot(targetReal, rootReal)) {
            skipped.push({ file: relPath, reason: "symlink-outside-root" });
            continue;
          }
          targetStat = fs.statSync(targetReal);
        } catch {
          skipped.push({ file: relPath, reason: "broken-symlink" });
          continue;
        }
        if (targetStat.isDirectory()) {
          walkDir(fullPath, rootReal, displayRoot);
        } else if (targetStat.isFile()) {
          scanFile(fullPath, displayRoot);
        }
        continue;
      }

      if (entry.isDirectory()) {
        walkDir(fullPath, rootReal, displayRoot);
      } else if (entry.isFile()) {
        scanFile(fullPath, displayRoot);
      }
    }
  }

  for (const target of targetList) {
    const absTarget = path.resolve(cwd, target);
    if (!fs.existsSync(absTarget)) {
      throw new Error(`Target path does not exist: ${target}`);
    }
    const stat = fs.statSync(absTarget);
    if (stat.isDirectory()) {
      const rootReal = rootRealCache.get(absTarget) ?? fs.realpathSync(absTarget);
      rootRealCache.set(absTarget, rootReal);
      walkDir(absTarget, rootReal, absTarget);
    } else if (stat.isFile()) {
      const displayRoot = cwd;
      scanFile(absTarget, displayRoot);
    }
  }

  waivers.sort(compareWaivers);

  return { filesScanned, waivers, skipped };
}
