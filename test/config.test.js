import test from "node:test";
import assert from "node:assert/strict";
import { validateConfig } from "../src/config.js";

test("validateConfig accepts valid config and applies defaults", () => {
  const cfg = validateConfig({
    warnDays: 7,
    maxDays: 60,
    requireTicket: "security",
    includeTools: ["semgrep", "trivyignore"],
    ignore: ["fixtures/**"],
  });
  assert.equal(cfg.warnDays, 7);
  assert.equal(cfg.maxDays, 60);
  assert.equal(cfg.requireTicket, "security");
  assert.equal(cfg.requireExpiry, "security");
  assert.deepEqual(cfg.includeTools, ["semgrep", "trivyignore"]);
});

test("validateConfig rejects invalid values and unknown tool ids", () => {
  assert.throws(() => validateConfig([]), /expected a JSON object/);
  assert.throws(() => validateConfig({ warnDays: -1 }), /warnDays/);
  assert.throws(() => validateConfig({ maxDays: 0 }), /maxDays/);
  assert.throws(() => validateConfig({ requireExpiry: "sometimes" }), /requireExpiry/);
  assert.throws(() => validateConfig({ blanketSeverity: "critical" }), /blanketSeverity/);
  assert.throws(() => validateConfig({ failOn: "info" }), /failOn/);
  assert.throws(() => validateConfig({ includeTools: ["nope"] }), /unknown tool/);
  assert.throws(() => validateConfig({ maxFileSizeBytes: 10 }), /maxFileSizeBytes/);
});
