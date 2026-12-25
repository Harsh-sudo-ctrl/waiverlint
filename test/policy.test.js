import test from "node:test";
import assert from "node:assert/strict";
import { evaluatePolicy } from "../src/policy.js";
import { scanContent } from "../src/scanner.js";

test("flags expired, expiring-soon, invalid-date, and max-days violations", () => {
  const content = [
    "// nosemgrep: r1 -- temp exp:2026-12-20",
    "// nosemgrep: r2 -- temp exp:2026-12-30",
    "// nosemgrep: r3 -- temp exp:2027-06-01",
    "// nosemgrep: r4 -- temp exp:2026-02-30",
  ].join("\n");

  const waivers = scanContent(content, "src/a.js");
  const result = evaluatePolicy(waivers, {
    today: "2026-12-25",
    warnDays: 14,
    maxDays: 90,
  });

  const ids = result.findings.map((f) => `${f.line}:${f.ruleId}:${f.severity}`);
  assert.deepEqual(ids, [
    "1:expired:error",
    "2:expiring-soon:warning",
    "3:max-days:error",
    "4:invalid-date:error",
  ]);
  assert.equal(result.passed, false);
  assert.equal(result.summary.errors, 3);
  assert.equal(result.summary.warnings, 1);
});

test("enforces requireExpiry, requireReason, requireTicket, requireOwner scopes", () => {
  const content = [
    "// eslint-disable-next-line no-eval",
    "// nosemgrep: sql-injection",
  ].join("\n");
  const waivers = scanContent(content, "src/b.js");

  const securityOnly = evaluatePolicy(waivers, {
    today: "2026-12-25",
    requireExpiry: "security",
    requireReason: "security",
    requireTicket: "security",
    requireOwner: "security",
  });
  const secRules = securityOnly.findings
    .filter((f) => f.tool === "semgrep")
    .map((f) => f.ruleId)
    .sort();
  assert.deepEqual(secRules, [
    "missing-expiry",
    "missing-owner",
    "missing-reason",
    "missing-ticket",
  ]);
  assert.equal(securityOnly.findings.filter((f) => f.tool === "eslint").length, 0);

  const strictAll = evaluatePolicy(waivers, {
    today: "2026-12-25",
    requireExpiry: "all",
    failOn: "warning",
  });
  assert.equal(strictAll.passed, false);
});

test("blanket security suppressions default to error while lint defaults to warning", () => {
  const waivers = scanContent("// nosemgrep\n// eslint-disable-next-line\n", "src/c.js");
  const result = evaluatePolicy(waivers, {
    today: "2026-12-25",
    requireExpiry: "off",
    requireReason: "off",
  });
  const byTool = Object.fromEntries(result.findings.map((f) => [f.tool, f.severity]));
  assert.equal(byTool.semgrep, "error");
  assert.equal(byTool.eslint, "warning");
});

test("rejects invalid --today date", () => {
  assert.throws(
    () => evaluatePolicy([], { today: "2026-02-30" }),
    /Invalid --today date/
  );
});
