/**
 * Policy evaluator for scanned waivers/suppressions.
 * Pure function — accepts `today` explicitly for deterministic CI and tests.
 */

import { diffDaysUtc, formatUtcDate, parseIsoDate } from "./dates.js";

/**
 * Determine whether a scope setting ("off" | "security" | "all") applies to a waiver.
 *
 * @param {"off" | "security" | "all"} scope
 * @param {object} waiver
 * @returns {boolean}
 */
function scopeApplies(scope, waiver) {
  if (!scope || scope === "off") return false;
  if (scope === "all") return true;
  if (scope === "security") return waiver.category === "security";
  return false;
}

/**
 * Compare two findings deterministically.
 */
function compareFindings(a, b) {
  if (a.file !== b.file) return a.file.localeCompare(b.file);
  if (a.line !== b.line) return a.line - b.line;
  if (a.column !== b.column) return a.column - b.column;
  if (a.ruleId !== b.ruleId) return a.ruleId.localeCompare(b.ruleId);
  return a.message.localeCompare(b.message);
}

/**
 * Evaluate governance rules against a list of scanned waivers.
 *
 * @param {Array<object>} waivers
 * @param {{
 *   today?: string,
 *   warnDays?: number,
 *   maxDays?: number | null,
 *   requireExpiry?: "off" | "security" | "all",
 *   requireReason?: "off" | "security" | "all",
 *   requireTicket?: "off" | "security" | "all",
 *   requireOwner?: "off" | "security" | "all",
 *   blanketSeverity?: "off" | "warning" | "error",
 *   securityBlanketSeverity?: "off" | "warning" | "error",
 *   fileWideSeverity?: "off" | "warning" | "error",
 *   failOn?: "error" | "warning"
 * }} [options]
 * @returns {{
 *   today: string,
 *   findings: Array<{
 *     ruleId: string,
 *     severity: "error" | "warning",
 *     message: string,
 *     file: string,
 *     line: number,
 *     column: number,
 *     tool: string,
 *     category: string,
 *     directive: string,
 *     rules: string[]
 *   }>,
 *   summary: {
 *     totalWaivers: number,
 *     errors: number,
 *     warnings: number,
 *     expired: number,
 *     expiringSoon: number,
 *     blanket: number,
 *     byTool: Record<string, number>,
 *     byCategory: Record<string, number>
 *   },
 *   passed: boolean
 * }}
 */
export function evaluatePolicy(waivers, options = {}) {
  const today = options.today || formatUtcDate(new Date());
  if (parseIsoDate(today) === null) {
    throw new Error(`Invalid --today date (expected YYYY-MM-DD): ${today}`);
  }

  const warnDays = options.warnDays ?? 14;
  const maxDays = options.maxDays ?? null;
  const requireExpiry = options.requireExpiry ?? "security";
  const requireReason = options.requireReason ?? "security";
  const requireTicket = options.requireTicket ?? "off";
  const requireOwner = options.requireOwner ?? "off";
  const blanketSeverity = options.blanketSeverity ?? "warning";
  const securityBlanketSeverity = options.securityBlanketSeverity ?? "error";
  const fileWideSeverity = options.fileWideSeverity ?? "warning";
  const failOn = options.failOn ?? "error";

  const findings = [];
  const byTool = {};
  const byCategory = {};
  let expired = 0;
  let expiringSoon = 0;
  let blanket = 0;

  const pushFinding = (waiver, ruleId, severity, message) => {
    if (severity === "off") return;
    findings.push({
      ruleId,
      severity,
      message,
      file: waiver.file,
      line: waiver.line,
      column: waiver.column,
      tool: waiver.tool,
      category: waiver.category,
      directive: waiver.directive,
      rules: waiver.rules,
    });
  };

  for (const waiver of waivers) {
    byTool[waiver.tool] = (byTool[waiver.tool] || 0) + 1;
    byCategory[waiver.category] = (byCategory[waiver.category] || 0) + 1;

    if (waiver.isBlanket) {
      blanket += 1;
      const sev = waiver.category === "security" ? securityBlanketSeverity : blanketSeverity;
      pushFinding(
        waiver,
        "blanket-suppression",
        sev,
        `Blanket ${waiver.tool} suppression without a specific rule ID.`
      );
    }

    if (waiver.isFileWide) {
      pushFinding(
        waiver,
        "file-wide-suppression",
        fileWideSeverity,
        `File-wide ${waiver.tool} suppression (${waiver.directive}) disables checks across the entire file.`
      );
    }

    if (!waiver.expiryValid && waiver.rawExpiry) {
      pushFinding(
        waiver,
        "invalid-date",
        "error",
        `Invalid expiration date "${waiver.rawExpiry}" on ${waiver.tool} waiver (expected valid YYYY-MM-DD).`
      );
    } else if (waiver.expires) {
      const daysLeft = diffDaysUtc(today, waiver.expires);
      if (daysLeft !== null && daysLeft < 0) {
        expired += 1;
        pushFinding(
          waiver,
          "expired",
          "error",
          `${waiver.tool} waiver expired ${Math.abs(daysLeft)} day(s) ago (exp:${waiver.expires}).`
        );
      } else if (daysLeft !== null && daysLeft <= warnDays) {
        expiringSoon += 1;
        pushFinding(
          waiver,
          "expiring-soon",
          "warning",
          `${waiver.tool} waiver expires in ${daysLeft} day(s) (exp:${waiver.expires}).`
        );
      }

      if (maxDays !== null && daysLeft !== null && daysLeft > maxDays) {
        pushFinding(
          waiver,
          "max-days",
          "error",
          `${waiver.tool} waiver expiry (${waiver.expires}) is ${daysLeft} day(s) away, exceeding maxDays=${maxDays}.`
        );
      }
    } else if (scopeApplies(requireExpiry, waiver)) {
      pushFinding(
        waiver,
        "missing-expiry",
        "warning",
        `Missing expiration date on ${waiver.tool} waiver (add e.g. exp:YYYY-MM-DD).`
      );
    }

    if (!waiver.reason && scopeApplies(requireReason, waiver)) {
      pushFinding(
        waiver,
        "missing-reason",
        "warning",
        `Missing justification reason on ${waiver.tool} waiver.`
      );
    }

    if (!waiver.ticket && scopeApplies(requireTicket, waiver)) {
      pushFinding(
        waiver,
        "missing-ticket",
        "warning",
        `Missing ticket/issue reference on ${waiver.tool} waiver (e.g. SEC-123 or #42).`
      );
    }

    if (!waiver.owner && scopeApplies(requireOwner, waiver)) {
      pushFinding(
        waiver,
        "missing-owner",
        "warning",
        `Missing owner handle on ${waiver.tool} waiver (e.g. @username or owner:@team).`
      );
    }
  }

  findings.sort(compareFindings);

  const errors = findings.filter((f) => f.severity === "error").length;
  const warnings = findings.filter((f) => f.severity === "warning").length;
  const passed = failOn === "warning" ? errors === 0 && warnings === 0 : errors === 0;

  return {
    today,
    findings,
    summary: {
      totalWaivers: waivers.length,
      errors,
      warnings,
      expired,
      expiringSoon,
      blanket,
      byTool,
      byCategory,
    },
    passed,
  };
}
