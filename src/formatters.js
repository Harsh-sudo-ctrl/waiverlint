/**
 * Output formatters for policy results and waiver inventories.
 * Supports: text, json, markdown, and SARIF 2.1.0.
 */

const TOOL_VERSION = "0.1.0";

const RULE_DESCRIPTIONS = Object.freeze({
  expired: {
    name: "ExpiredWaiver",
    shortDescription: "Waiver or suppression has passed its expiration date.",
  },
  "expiring-soon": {
    name: "ExpiringSoonWaiver",
    shortDescription: "Waiver or suppression is approaching its expiration date.",
  },
  "invalid-date": {
    name: "InvalidExpiryDate",
    shortDescription: "Expiration date is malformed or not a valid calendar date.",
  },
  "blanket-suppression": {
    name: "BlanketSuppression",
    shortDescription: "Suppression disables all rules instead of naming a specific rule ID.",
  },
  "file-wide-suppression": {
    name: "FileWideSuppression",
    shortDescription: "Suppression applies to an entire file rather than a specific line.",
  },
  "missing-expiry": {
    name: "MissingExpiryDate",
    shortDescription: "Waiver is missing an expiration date.",
  },
  "missing-reason": {
    name: "MissingJustificationReason",
    shortDescription: "Waiver is missing a human-readable justification reason.",
  },
  "missing-ticket": {
    name: "MissingTicketReference",
    shortDescription: "Waiver is missing an issue or ticket reference.",
  },
  "missing-owner": {
    name: "MissingOwner",
    shortDescription: "Waiver is missing an owner handle.",
  },
  "max-days": {
    name: "ExpiryExceedsMaxDays",
    shortDescription: "Waiver expiration date exceeds the configured maximum horizon.",
  },
  ratchet: {
    name: "SuppressionRatchetViolation",
    shortDescription: "One or more new suppressions were added relative to the baseline.",
  },
});

/**
 * Format policy evaluation result as human-readable terminal text.
 */
export function formatText(result, scanInfo = null) {
  const lines = [];
  for (const f of result.findings) {
    const label = f.severity === "error" ? "ERROR" : "WARN ";
    lines.push(`${label}  ${f.file}:${f.line}:${f.column}  [${f.ruleId}] ${f.message}`);
  }

  if (lines.length > 0) lines.push("");

  const scannedPart = scanInfo ? `${scanInfo.filesScanned} file(s) scanned, ` : "";
  lines.push(
    `waiverlint: ${scannedPart}${result.summary.totalWaivers} waiver(s) found, ` +
      `${result.summary.errors} error(s), ${result.summary.warnings} warning(s) ` +
      `(date: ${result.today}).`
  );
  return lines.join("\n");
}

/**
 * Format policy evaluation result as stable JSON.
 */
export function formatJson(result, scanInfo = null) {
  return JSON.stringify(
    {
      tool: "waiverlint",
      version: TOOL_VERSION,
      today: result.today,
      passed: result.passed,
      filesScanned: scanInfo ? scanInfo.filesScanned : undefined,
      skipped: scanInfo ? scanInfo.skipped : undefined,
      summary: result.summary,
      findings: result.findings,
    },
    null,
    2
  );
}

/**
 * Escape Markdown table cells so pipes and newlines do not break rendering.
 */
function escapeMd(value) {
  return String(value ?? "").replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

/**
 * Format policy evaluation result as Markdown (suited for PR comments / step summaries).
 */
export function formatMarkdown(result, scanInfo = null) {
  const status = result.passed ? "PASSED" : "FAILED";
  const lines = [
    `## waiverlint report (${status})`,
    "",
    `- **Date:** \`${result.today}\``,
    ...(scanInfo ? [`- **Files scanned:** ${scanInfo.filesScanned}`] : []),
    `- **Waivers found:** ${result.summary.totalWaivers}`,
    `- **Errors:** ${result.summary.errors}`,
    `- **Warnings:** ${result.summary.warnings}`,
    "",
  ];

  if (result.findings.length === 0) {
    lines.push("No policy violations found.");
    return lines.join("\n");
  }

  lines.push("| Severity | Location | Rule | Tool | Message |");
  lines.push("| --- | --- | --- | --- | --- |");
  for (const f of result.findings) {
    lines.push(
      `| ${f.severity.toUpperCase()} | \`${escapeMd(f.file)}:${f.line}\` | \`${escapeMd(f.ruleId)}\` | \`${escapeMd(f.tool)}\` | ${escapeMd(f.message)} |`
    );
  }
  return lines.join("\n");
}

/**
 * Format policy evaluation result as SARIF 2.1.0 for GitHub Code Scanning.
 */
export function formatSarif(result) {
  const ruleIds = [...new Set(result.findings.map((f) => f.ruleId))].sort();
  const rules = ruleIds.map((id) => {
    const meta = RULE_DESCRIPTIONS[id] || {
      name: id,
      shortDescription: `waiverlint rule: ${id}`,
    };
    return {
      id,
      name: meta.name,
      shortDescription: { text: meta.shortDescription },
    };
  });

  const results = result.findings.map((f) => ({
    ruleId: f.ruleId,
    level: f.severity === "error" ? "error" : "warning",
    message: { text: f.message },
    locations: [
      {
        physicalLocation: {
          artifactLocation: {
            uri: f.file,
          },
          region: {
            startLine: Math.max(1, f.line),
            startColumn: Math.max(1, f.column),
          },
        },
      },
    ],
  }));

  return JSON.stringify(
    {
      $schema: "https://json.schemastore.org/sarif-2.1.0.json",
      version: "2.1.0",
      runs: [
        {
          tool: {
            driver: {
              name: "waiverlint",
              version: TOOL_VERSION,
              rules,
            },
          },
          results,
        },
      ],
    },
    null,
    2
  );
}

/**
 * Format waiver inventory as text, JSON, or Markdown.
 */
export function formatInventory(scanInfo, format = "text") {
  const byTool = {};
  const byCategory = {};
  for (const w of scanInfo.waivers) {
    byTool[w.tool] = (byTool[w.tool] || 0) + 1;
    byCategory[w.category] = (byCategory[w.category] || 0) + 1;
  }

  if (format === "json") {
    return JSON.stringify(
      {
        tool: "waiverlint",
        version: TOOL_VERSION,
        filesScanned: scanInfo.filesScanned,
        totalWaivers: scanInfo.waivers.length,
        byTool,
        byCategory,
        waivers: scanInfo.waivers,
      },
      null,
      2
    );
  }

  if (format === "markdown") {
    const lines = [
      "## waiverlint inventory",
      "",
      `- **Files scanned:** ${scanInfo.filesScanned}`,
      `- **Total waivers:** ${scanInfo.waivers.length}`,
      "",
    ];
    if (scanInfo.waivers.length === 0) {
      lines.push("No waivers found.");
      return lines.join("\n");
    }
    lines.push("| Location | Tool | Category | Rules | Expiry | Ticket | Owner | Reason |");
    lines.push("| --- | --- | --- | --- | --- | --- | --- | --- |");
    for (const w of scanInfo.waivers) {
      const rules = w.rules.length > 0 ? w.rules.join(", ") : "(blanket)";
      lines.push(
        `| \`${escapeMd(w.file)}:${w.line}\` | \`${escapeMd(w.tool)}\` | ${escapeMd(w.category)} | \`${escapeMd(rules)}\` | ${escapeMd(w.expires || w.rawExpiry || "-")} | ${escapeMd(w.ticket || "-")} | ${escapeMd(w.owner || "-")} | ${escapeMd(w.reason || "-")} |`
      );
    }
    return lines.join("\n");
  }

  const lines = [];
  for (const w of scanInfo.waivers) {
    const rules = w.rules.length > 0 ? w.rules.join(",") : "(blanket)";
    const meta = [
      w.expires ? `exp:${w.expires}` : null,
      w.ticket ? `ticket:${w.ticket}` : null,
      w.owner ? `owner:${w.owner}` : null,
      w.reason ? `reason:${w.reason}` : null,
    ]
      .filter(Boolean)
      .join(" ");
    lines.push(
      `${w.file}:${w.line}:${w.column}  [${w.tool}/${w.category}]  ${rules}${meta ? `  — ${meta}` : ""}`
    );
  }
  if (lines.length > 0) lines.push("");
  lines.push(`Inventory: ${scanInfo.waivers.length} waiver(s) across ${scanInfo.filesScanned} file(s).`);
  return lines.join("\n");
}
