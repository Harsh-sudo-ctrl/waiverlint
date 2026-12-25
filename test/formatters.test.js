import test from "node:test";
import assert from "node:assert/strict";
import {
  formatInventory,
  formatJson,
  formatMarkdown,
  formatSarif,
  formatText,
} from "../src/formatters.js";
import { evaluatePolicy } from "../src/policy.js";
import { scanContent } from "../src/scanner.js";

test("formats text, json, markdown, sarif 2.1.0, and inventory cleanly", () => {
  const waivers = scanContent(
    "// nosemgrep: sql-injection -- temp|reason exp:2026-12-01\n",
    "src/query.js"
  );
  const scanInfo = { filesScanned: 1, waivers, skipped: [] };
  const result = evaluatePolicy(waivers, { today: "2026-12-25" });

  const text = formatText(result, scanInfo);
  assert.match(text, /ERROR\s+src\/query\.js:1:1\s+\[expired\]/);

  const json = JSON.parse(formatJson(result, scanInfo));
  assert.equal(json.tool, "waiverlint");
  assert.equal(json.passed, false);
  assert.equal(json.findings.length, 1);

  const md = formatMarkdown(result, scanInfo);
  assert.match(md, /## waiverlint report \(FAILED\)/);
  assert.match(md, /`src\/query\.js:1`/);

  const sarif = JSON.parse(formatSarif(result));
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].tool.driver.name, "waiverlint");
  assert.equal(sarif.runs[0].results[0].ruleId, "expired");
  assert.equal(sarif.runs[0].results[0].level, "error");
  assert.equal(
    sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri,
    "src/query.js"
  );

  const invMd = formatInventory(scanInfo, "markdown");
  assert.match(invMd, /temp\\\|reason/);
});
