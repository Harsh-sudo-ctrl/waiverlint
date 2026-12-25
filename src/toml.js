/**
 * Focused, zero-dependency parser for [[IgnoredVulns]] entries in osv-scanner.toml.
 * Intentionally limited to the exact TOML subset used by OSV-Scanner ignore blocks.
 */

/**
 * Unquote a TOML basic or literal string value.
 *
 * @param {string} raw
 * @returns {string}
 */
function parseTomlValue(raw) {
  const trimmed = raw.trim();
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    return trimmed.slice(1, -1).trim();
  }
  return trimmed;
}

/**
 * Strip an inline `# comment` outside of quoted strings.
 *
 * @param {string} line
 * @returns {string}
 */
function stripInlineComment(line) {
  let quote = null;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (quote) {
      if (ch === "\\" && quote === '"') {
        i += 1;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === "#") {
      return line.slice(0, i);
    }
  }
  return line;
}

/**
 * Parse [[IgnoredVulns]] tables from an osv-scanner.toml document.
 *
 * @param {string} content
 * @returns {Array<{
 *   id: string | null,
 *   ignoreUntil: string | null,
 *   reason: string | null,
 *   line: number,
 *   rawLine: string
 * }>}
 */
export function parseOsvIgnoredVulns(content) {
  const lines = content.split(/\r?\n/);
  /** @type {Array<{ id: string | null, ignoreUntil: string | null, reason: string | null, line: number, rawLine: string }>} */
  const entries = [];
  /** @type {{ id: string | null, ignoreUntil: string | null, reason: string | null, line: number, rawLine: string } | null} */
  let current = null;

  const flush = () => {
    if (current) {
      entries.push(current);
      current = null;
    }
  };

  for (let idx = 0; idx < lines.length; idx += 1) {
    const rawLine = lines[idx];
    const lineNo = idx + 1;
    const stripped = stripInlineComment(rawLine).trim();
    if (!stripped) continue;

    if (stripped === "[[IgnoredVulns]]") {
      flush();
      current = {
        id: null,
        ignoreUntil: null,
        reason: null,
        line: lineNo,
        rawLine: rawLine.trim(),
      };
      continue;
    }

    if (stripped.startsWith("[")) {
      flush();
      continue;
    }

    if (!current) continue;

    const eqIndex = stripped.indexOf("=");
    if (eqIndex === -1) continue;

    const key = stripped.slice(0, eqIndex).trim();
    const rawVal = stripped.slice(eqIndex + 1).trim();
    const value = parseTomlValue(rawVal);

    if (key === "id") {
      current.id = value || null;
      current.rawLine = rawLine.trim();
    } else if (key === "ignoreUntil" || key === "effectiveUntil") {
      current.ignoreUntil = value || null;
    } else if (key === "reason") {
      current.reason = value || null;
    }
  }

  flush();
  return entries;
}
