/**
 * Built-in tool adapters for inline suppression comments and security ignore files.
 *
 * Each adapter defines its tool id, category ("security" | "type" | "lint" | "coverage"),
 * and line/file extraction behavior. All regular expressions are linear-time.
 */

import { extractMetadata, stripTrailingCommentChars } from "./metadata.js";
import { parseIsoDate } from "./dates.js";
import { parseOsvIgnoredVulns } from "./toml.js";

/**
 * Metadata list for documentation, validation, and CLI filtering.
 */
export const TOOL_ADAPTERS = Object.freeze([
  { id: "eslint", category: "lint", description: "ESLint disable comments" },
  { id: "typescript", category: "type", description: "TypeScript @ts-ignore / @ts-expect-error / @ts-nocheck" },
  { id: "biome", category: "lint", description: "Biome ignore comments" },
  { id: "oxlint", category: "lint", description: "Oxlint disable comments" },
  { id: "coverage", category: "coverage", description: "c8 / istanbul / v8 coverage ignore comments" },
  { id: "noqa", category: "lint", description: "Ruff / Flake8 # noqa comments" },
  { id: "type-ignore", category: "type", description: "mypy / pyright # type: ignore comments" },
  { id: "bandit", category: "security", description: "Bandit # nosec comments" },
  { id: "pylint", category: "lint", description: "Pylint # pylint: disable comments" },
  { id: "semgrep", category: "security", description: "Semgrep nosemgrep / nosem comments" },
  { id: "gitleaks", category: "security", description: "Gitleaks gitleaks:allow comments" },
  { id: "codeql", category: "security", description: "CodeQL codeql[...] / lgtm[...] inline suppressions" },
  { id: "go-nolint", category: "lint", description: "golangci-lint //nolint comments" },
  { id: "rust-allow", category: "lint", description: "Rust #[allow(...)] / #![allow(...)] attributes" },
  { id: "trivyignore", category: "security", description: "Trivy .trivyignore files" },
  { id: "osv-scanner", category: "security", description: "OSV-Scanner osv-scanner.toml [[IgnoredVulns]]" },
]);

export const KNOWN_TOOLS = new Set(TOOL_ADAPTERS.map((adapter) => adapter.id));

const JS_TS_EXTS = new Set([".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx"]);
const PY_EXTS = new Set([".py", ".pyi"]);
const GO_EXTS = new Set([".go"]);
const RS_EXTS = new Set([".rs"]);
const HASH_COMMENT_EXTS = new Set([
  ".py", ".pyi", ".sh", ".bash", ".zsh", ".rb", ".yaml", ".yml", ".toml", ".tf", ".hcl",
]);

/**
 * Split a comma-separated rule list into trimmed non-empty identifiers.
 *
 * @param {string} raw
 * @returns {string[]}
 */
function splitRuleList(raw) {
  return raw
    .split(",")
    .map((part) => part.trim())
    .filter(Boolean);
}

/**
 * Split a rule prefix (like `no-eval, no-console`) from trailing comment prose.
 *
 * @param {string} raw
 * @returns {{ rules: string[], trailing: string }}
 */
function splitRulesAndTrailing(raw) {
  const cleaned = stripTrailingCommentChars(raw);
  if (!cleaned) return { rules: [], trailing: "" };

  const dashIdx = cleaned.indexOf("--");
  let ruleSection = cleaned;
  let trailing = "";

  if (dashIdx !== -1) {
    ruleSection = cleaned.slice(0, dashIdx).trim();
    trailing = cleaned.slice(dashIdx).trim();
  } else {
    // Handle `rule1, rule2 exp:2026-12-31 reason...` or `rule1 # reason`
    const metaMatch = /\s+(?=(?:exp|expires|expiry|expiration|until|owner|reason|ticket)\s*[:=]|#|@[A-Za-z]|--)/i.exec(cleaned);
    if (metaMatch) {
      ruleSection = cleaned.slice(0, metaMatch.index).trim();
      trailing = cleaned.slice(metaMatch.index).trim();
    }
  }

  if (!ruleSection) return { rules: [], trailing };

  const parts = ruleSection.split(",").map((p) => p.trim()).filter(Boolean);
  const rules = [];
  for (let i = 0; i < parts.length; i += 1) {
    const part = parts[i];
    // Rule IDs look like `no-eval`, `@typescript-eslint/no-explicit-any`, `E501`, `B101`, `sql-injection`.
    const tokens = part.split(/\s+/);
    const first = tokens[0];
    if (/^@?[A-Za-z0-9_.:/-]+$/.test(first) && !/^(?:reason|exp|expires|expiry|until|owner|ticket)[:=]/i.test(first)) {
      rules.push(first);
      if (tokens.length > 1) {
        trailing = `${tokens.slice(1).join(" ")} ${trailing}`.trim();
        const restParts = parts.slice(i + 1);
        if (restParts.length > 0) {
          trailing = `${trailing}, ${restParts.join(", ")}`.trim();
        }
        break;
      }
    } else {
      trailing = `${parts.slice(i).join(", ")} ${trailing}`.trim();
      break;
    }
  }

  return { rules, trailing };
}

/**
 * Locate the start of a line or block comment on a single line, skipping quoted strings
 * for common C-like and `#` comment languages.
 *
 * @param {string} line
 * @param {"c" | "hash" | "both"} style
 * @returns {{ index: number, text: string, marker: string } | null}
 */
export function findCommentOnLine(line, style) {
  let quote = null;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    const next = line[i + 1];

    if (quote) {
      if (ch === "\\") {
        i += 1;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }

    if (ch === '"' || ch === "'" || (style === "c" && ch === "`")) {
      quote = ch;
      continue;
    }

    if (style === "c" || style === "both") {
      if (ch === "/" && next === "/") {
        return { index: i, text: line.slice(i + 2), marker: "//" };
      }
      if (ch === "/" && next === "*") {
        return { index: i, text: line.slice(i + 2), marker: "/*" };
      }
    }

    if ((style === "hash" || style === "both") && ch === "#") {
      // Avoid Rust attributes like `#[allow(...)]` or `#![allow(...)]` being mistaken for hash comments.
      if (next === "[" || (next === "!" && line[i + 2] === "[")) continue;
      return { index: i, text: line.slice(i + 1), marker: "#" };
    }
  }
  return null;
}

/**
 * Build a normalized waiver record.
 */
function makeWaiver({
  file,
  line,
  column,
  tool,
  category,
  directive,
  rules,
  isFileWide = false,
  rawMetaText = "",
  rawLine = "",
  overrideMeta = null,
}) {
  const meta = overrideMeta ?? extractMetadata(rawMetaText);
  return {
    file,
    line,
    column,
    tool,
    category,
    directive,
    rules,
    isBlanket: rules.length === 0,
    isFileWide,
    expires: meta.expires,
    rawExpiry: meta.rawExpiry,
    expiryValid: meta.expiryValid,
    ticket: meta.ticket,
    owner: meta.owner,
    reason: meta.reason,
    rawLine: rawLine.trim(),
  };
}

/**
 * Parse a `.trivyignore` file.
 *
 * @param {string} content
 * @param {string} filePath
 * @returns {Array<object>}
 */
export function scanTrivyIgnore(content, filePath) {
  const lines = content.split(/\r?\n/);
  const waivers = [];

  for (let idx = 0; idx < lines.length; idx += 1) {
    const rawLine = lines[idx];
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;

    // Trivy lines: `CVE-2023-1234 exp:2026-12-31 # reason text`
    const hashIdx = trimmed.indexOf("#");
    const body = (hashIdx === -1 ? trimmed : trimmed.slice(0, hashIdx)).trim();
    const comment = hashIdx === -1 ? "" : trimmed.slice(hashIdx + 1).trim();

    const parts = body.split(/\s+/).filter(Boolean);
    if (parts.length === 0) continue;

    const id = parts[0];
    const rest = [...parts.slice(1), comment].filter(Boolean).join(" ");
    const isWildcard = id === "*" || id.endsWith("*");

    waivers.push(
      makeWaiver({
        file: filePath,
        line: idx + 1,
        column: 1,
        tool: "trivyignore",
        category: "security",
        directive: "trivyignore",
        rules: isWildcard ? [] : [id],
        isFileWide: false,
        rawMetaText: rest,
        rawLine,
      })
    );
  }

  return waivers;
}

/**
 * Parse an `osv-scanner.toml` / `.osv-scanner.toml` file.
 *
 * @param {string} content
 * @param {string} filePath
 * @returns {Array<object>}
 */
export function scanOsvScannerToml(content, filePath) {
  const entries = parseOsvIgnoredVulns(content);
  return entries.map((entry) => {
    const rawExpiry = entry.ignoreUntil;
    const datePart = rawExpiry ? rawExpiry.replace(/T.*$/, "") : null;
    const expiryValid = datePart ? parseIsoDate(datePart) !== null : true;
    const expires = datePart && expiryValid ? datePart : null;
    const extracted = extractMetadata(entry.reason || "");
    const reason = entry.reason && entry.reason.trim().length >= 3 ? entry.reason.trim() : null;

    return makeWaiver({
      file: filePath,
      line: entry.line,
      column: 1,
      tool: "osv-scanner",
      category: "security",
      directive: "IgnoredVulns",
      rules: entry.id ? [entry.id] : [],
      rawLine: entry.rawLine,
      overrideMeta: {
        expires,
        rawExpiry,
        expiryValid,
        ticket: extracted.ticket,
        owner: extracted.owner,
        reason,
      },
    });
  });
}

/**
 * Scan a single line of source code for inline suppression directives.
 *
 * @param {string} rawLine
 * @param {number} lineNo
 * @param {string} filePath
 * @param {string} ext
 * @param {boolean} inBlockComment
 * @returns {Array<object>}
 */
export function scanSourceLine(rawLine, lineNo, filePath, ext, inBlockComment = false) {
  const waivers = [];

  // Rust attributes are not comments: `#[allow(dead_code)] // reason exp:...`
  if (RS_EXTS.has(ext)) {
    const rustAttr = /^\s*(#!?)?\[allow\(([^)]*)\)\]/.exec(rawLine);
    if (rustAttr) {
      const isFileWide = rustAttr[1] === "#!";
      const rules = splitRuleList(rustAttr[2]);
      const comment = findCommentOnLine(rawLine.slice(rustAttr[0].length), "c");
      waivers.push(
        makeWaiver({
          file: filePath,
          line: lineNo,
          column: rustAttr.index + 1,
          tool: "rust-allow",
          category: "lint",
          directive: isFileWide ? "#![allow]" : "#[allow]",
          rules,
          isFileWide,
          rawMetaText: comment ? comment.text : "",
          rawLine,
        })
      );
      return waivers;
    }
  }

  let style = "both";
  if (JS_TS_EXTS.has(ext) || GO_EXTS.has(ext) || RS_EXTS.has(ext)) style = "c";
  else if (PY_EXTS.has(ext) || HASH_COMMENT_EXTS.has(ext)) style = "hash";

  let commentText = null;
  let commentCol = 1;

  if (inBlockComment) {
    commentText = rawLine.replace(/^\s*\*\s?/, "");
    commentCol = 1;
  } else {
    const comment = findCommentOnLine(rawLine, style);
    if (!comment) return waivers;
    commentText = comment.text;
    commentCol = comment.index + 1;
  }

  const trimmed = commentText.trim();

  // ESLint
  const eslintMatch = /^(eslint-disable(?:-next-line|-line)?)\b(.*)$/.exec(trimmed);
  if (eslintMatch) {
    const directive = eslintMatch[1];
    const { rules, trailing } = splitRulesAndTrailing(eslintMatch[2]);
    waivers.push(
      makeWaiver({
        file: filePath,
        line: lineNo,
        column: commentCol,
        tool: "eslint",
        category: "lint",
        directive,
        rules,
        isFileWide: directive === "eslint-disable" && lineNo <= 5,
        rawMetaText: trailing,
        rawLine,
      })
    );
    return waivers;
  }

  // Oxlint
  const oxlintMatch = /^(oxlint-disable(?:-next-line|-line)?)\b(.*)$/.exec(trimmed);
  if (oxlintMatch) {
    const directive = oxlintMatch[1];
    const { rules, trailing } = splitRulesAndTrailing(oxlintMatch[2]);
    waivers.push(
      makeWaiver({
        file: filePath,
        line: lineNo,
        column: commentCol,
        tool: "oxlint",
        category: "lint",
        directive,
        rules,
        isFileWide: directive === "oxlint-disable" && lineNo <= 5,
        rawMetaText: trailing,
        rawLine,
      })
    );
    return waivers;
  }

  // Biome
  const biomeMatch = /^(biome-ignore(?:-all)?)\b(.*)$/.exec(trimmed);
  if (biomeMatch) {
    const directive = biomeMatch[1];
    const rest = stripTrailingCommentChars(biomeMatch[2]).trim();
    const colonIdx = rest.indexOf(":");
    const rulePart = colonIdx === -1 ? rest : rest.slice(0, colonIdx).trim();
    const trailing = colonIdx === -1 ? "" : rest.slice(colonIdx + 1).trim();
    const rules = rulePart && /^lint\/|^format\/|^assist\/|^[A-Za-z0-9_/-]+$/.test(rulePart)
      ? [rulePart]
      : [];
    waivers.push(
      makeWaiver({
        file: filePath,
        line: lineNo,
        column: commentCol,
        tool: "biome",
        category: "lint",
        directive,
        rules,
        isFileWide: directive === "biome-ignore-all",
        rawMetaText: trailing,
        rawLine,
      })
    );
    return waivers;
  }

  // TypeScript directives
  const tsMatch = /^(@ts-ignore|@ts-expect-error|@ts-nocheck)\b(.*)$/.exec(trimmed);
  if (tsMatch) {
    const directive = tsMatch[1];
    const trailing = stripTrailingCommentChars(tsMatch[2]);
    waivers.push(
      makeWaiver({
        file: filePath,
        line: lineNo,
        column: commentCol,
        tool: "typescript",
        category: "type",
        directive,
        rules: [directive],
        isFileWide: directive === "@ts-nocheck",
        rawMetaText: trailing,
        rawLine,
      })
    );
    return waivers;
  }

  // Coverage directives (c8 / istanbul / v8)
  const covMatch = /^((?:c8|istanbul|v8)\s+ignore\s+(?:next|start|stop|file|if|else))\b(.*)$/.exec(trimmed);
  if (covMatch) {
    const directive = covMatch[1].replace(/\s+/g, " ");
    const trailing = stripTrailingCommentChars(covMatch[2]);
    waivers.push(
      makeWaiver({
        file: filePath,
        line: lineNo,
        column: commentCol,
        tool: "coverage",
        category: "coverage",
        directive,
        rules: [directive],
        isFileWide: directive.endsWith(" file"),
        rawMetaText: trailing,
        rawLine,
      })
    );
    return waivers;
  }

  // Semgrep
  const semgrepMatch = /^(nosemgrep|nosem)\b(?:\s*:\s*|\s*)(.*)$/i.exec(trimmed);
  if (semgrepMatch) {
    const directive = semgrepMatch[1].toLowerCase();
    const { rules, trailing } = splitRulesAndTrailing(semgrepMatch[2]);
    waivers.push(
      makeWaiver({
        file: filePath,
        line: lineNo,
        column: commentCol,
        tool: "semgrep",
        category: "security",
        directive,
        rules,
        rawMetaText: trailing,
        rawLine,
      })
    );
    return waivers;
  }

  // Gitleaks
  const gitleaksMatch = /^(gitleaks:allow)\b(.*)$/i.exec(trimmed);
  if (gitleaksMatch) {
    const trailing = stripTrailingCommentChars(gitleaksMatch[2]);
    waivers.push(
      makeWaiver({
        file: filePath,
        line: lineNo,
        column: commentCol,
        tool: "gitleaks",
        category: "security",
        directive: "gitleaks:allow",
        rules: [],
        rawMetaText: trailing,
        rawLine,
      })
    );
    return waivers;
  }

  // CodeQL / LGTM (require bracket syntax like `codeql[js/sql-injection]` or `lgtm[...]`)
  const codeqlMatch = /^(codeql|lgtm)\[([^\]]*)\](.*)$/i.exec(trimmed);
  if (codeqlMatch) {
    const directive = codeqlMatch[1].toLowerCase();
    const rules = codeqlMatch[2] ? splitRuleList(codeqlMatch[2]) : [];
    const trailing = stripTrailingCommentChars(codeqlMatch[3]);
    waivers.push(
      makeWaiver({
        file: filePath,
        line: lineNo,
        column: commentCol,
        tool: "codeql",
        category: "security",
        directive,
        rules,
        rawMetaText: trailing,
        rawLine,
      })
    );
    return waivers;
  }

  // Go nolint
  const nolintMatch = /^(nolint)(?:\s*:\s*([^/\s-]+(?:,[^/\s-]+)*))?(.*)$/.exec(trimmed);
  if (nolintMatch) {
    const rules = nolintMatch[2] ? splitRuleList(nolintMatch[2]) : [];
    const trailing = stripTrailingCommentChars(nolintMatch[3]);
    waivers.push(
      makeWaiver({
        file: filePath,
        line: lineNo,
        column: commentCol,
        tool: "go-nolint",
        category: "lint",
        directive: "nolint",
        rules,
        rawMetaText: trailing,
        rawLine,
      })
    );
    return waivers;
  }

  // Python `# noqa`
  const noqaMatch = /^(noqa)(?:\s*:\s*)?(.*)$/i.exec(trimmed);
  if (noqaMatch && (style === "hash" || style === "both")) {
    const { rules, trailing } = splitRulesAndTrailing(noqaMatch[2]);
    waivers.push(
      makeWaiver({
        file: filePath,
        line: lineNo,
        column: commentCol,
        tool: "noqa",
        category: "lint",
        directive: "noqa",
        rules,
        rawMetaText: trailing,
        rawLine,
      })
    );
    return waivers;
  }

  // Python `# type: ignore`
  const pyTypeMatch = /^(type:\s*ignore)(?:\[([^\]]*)\])?(.*)$/i.exec(trimmed);
  if (pyTypeMatch) {
    const rules = pyTypeMatch[2] ? splitRuleList(pyTypeMatch[2]) : [];
    const trailing = stripTrailingCommentChars(pyTypeMatch[3]);
    waivers.push(
      makeWaiver({
        file: filePath,
        line: lineNo,
        column: commentCol,
        tool: "type-ignore",
        category: "type",
        directive: "type: ignore",
        rules,
        rawMetaText: trailing,
        rawLine,
      })
    );
    return waivers;
  }

  // Python Bandit `# nosec`
  const nosecMatch = /^(nosec)\b(?:\s*:\s*|\s*)(.*)$/i.exec(trimmed);
  if (nosecMatch) {
    const { rules, trailing } = splitRulesAndTrailing(nosecMatch[2]);
    waivers.push(
      makeWaiver({
        file: filePath,
        line: lineNo,
        column: commentCol,
        tool: "bandit",
        category: "security",
        directive: "nosec",
        rules,
        rawMetaText: trailing,
        rawLine,
      })
    );
    return waivers;
  }

  // Python Pylint `# pylint: disable=...`
  const pylintMatch = /^(pylint:\s*disable)\s*=\s*(.*)$/i.exec(trimmed);
  if (pylintMatch) {
    const { rules, trailing } = splitRulesAndTrailing(pylintMatch[2]);
    waivers.push(
      makeWaiver({
        file: filePath,
        line: lineNo,
        column: commentCol,
        tool: "pylint",
        category: "lint",
        directive: "pylint: disable",
        rules,
        rawMetaText: trailing,
        rawLine,
      })
    );
    return waivers;
  }

  return waivers;
}
