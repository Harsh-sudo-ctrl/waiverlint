import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { scanContent, scanPath } from "../src/scanner.js";

test("detects ESLint, Oxlint, Biome, TypeScript, and coverage suppressions", () => {
  const source = [
    "/* eslint-disable */",
    "// eslint-disable-next-line no-eval -- legacy plugin (exp:2027-01-31, SEC-101, @alice)",
    "// oxlint-disable-next-line no-console -- temporary debug",
    "// biome-ignore lint/suspicious/noExplicitAny: upstream typing gap exp:2027-02-01",
    "// @ts-expect-error -- waiting on upstream types #42",
    "// @ts-nocheck",
    "/* c8 ignore next -- platform fallback */",
  ].join("\n");

  const waivers = scanContent(source, "src/app.ts");
  assert.equal(waivers.length, 7);

  assert.equal(waivers[0].tool, "eslint");
  assert.equal(waivers[0].isBlanket, true);
  assert.equal(waivers[0].isFileWide, true);

  assert.equal(waivers[1].tool, "eslint");
  assert.deepEqual(waivers[1].rules, ["no-eval"]);
  assert.equal(waivers[1].expires, "2027-01-31");
  assert.equal(waivers[1].ticket, "SEC-101");
  assert.equal(waivers[1].owner, "@alice");
  assert.equal(waivers[1].reason, "legacy plugin");

  assert.equal(waivers[2].tool, "oxlint");
  assert.deepEqual(waivers[2].rules, ["no-console"]);

  assert.equal(waivers[3].tool, "biome");
  assert.deepEqual(waivers[3].rules, ["lint/suspicious/noExplicitAny"]);
  assert.equal(waivers[3].expires, "2027-02-01");

  assert.equal(waivers[4].tool, "typescript");
  assert.equal(waivers[4].ticket, "#42");
  assert.equal(waivers[4].isFileWide, false);

  assert.equal(waivers[5].tool, "typescript");
  assert.equal(waivers[5].isFileWide, true);

  assert.equal(waivers[6].tool, "coverage");
  assert.equal(waivers[6].category, "coverage");
});

test("detects Python suppressions (# noqa, # type: ignore, # nosec, # pylint)", () => {
  const source = [
    "import os  # noqa: F401 -- re-exported",
    "x = 1  # noqa",
    "y = 2  # type: ignore[assignment]  # exp:2027-03-01",
    "subprocess.call(cmd)  # nosec B603 -- constant command exp:2027-03-15",
    "z = 3  # pylint: disable=invalid-name",
  ].join("\n");

  const waivers = scanContent(source, "app/main.py");
  assert.equal(waivers.length, 5);
  assert.deepEqual(waivers[0].rules, ["F401"]);
  assert.equal(waivers[1].isBlanket, true);
  assert.deepEqual(waivers[2].rules, ["assignment"]);
  assert.equal(waivers[2].expires, "2027-03-01");
  assert.equal(waivers[3].tool, "bandit");
  assert.equal(waivers[3].category, "security");
  assert.deepEqual(waivers[3].rules, ["B603"]);
  assert.equal(waivers[4].tool, "pylint");
  assert.deepEqual(waivers[4].rules, ["invalid-name"]);
});

test("detects Semgrep, Gitleaks, CodeQL, Go nolint, and Rust allow", () => {
  const js = [
    "// nosemgrep: javascript.lang.security.audit.sqli -- parameterized exp:2027-01-10",
    "const dummy = 'not-a-real-key'; // gitleaks:allow -- unit test fixture exp:2027-06-01",
    "// codeql[js/sql-injection] -- sanitized upstream",
    "// codeql is enabled in GitHub Actions (not a suppression)",
  ].join("\n");
  const jsWaivers = scanContent(js, "src/db.js");
  assert.equal(jsWaivers.length, 3);
  assert.equal(jsWaivers[0].tool, "semgrep");
  assert.equal(jsWaivers[1].tool, "gitleaks");
  assert.equal(jsWaivers[2].tool, "codeql");
  assert.deepEqual(jsWaivers[2].rules, ["js/sql-injection"]);

  const go = "fmt.Println(x) //nolint:errcheck,gosec -- non-critical log\n";
  const goWaivers = scanContent(go, "main.go");
  assert.equal(goWaivers.length, 1);
  assert.equal(goWaivers[0].tool, "go-nolint");
  assert.deepEqual(goWaivers[0].rules, ["errcheck", "gosec"]);

  const rs = "#![allow(dead_code)] // prototype module\n#[allow(unused_imports)]\n";
  const rsWaivers = scanContent(rs, "lib.rs");
  assert.equal(rsWaivers.length, 2);
  assert.equal(rsWaivers[0].tool, "rust-allow");
  assert.equal(rsWaivers[0].isFileWide, true);
  assert.equal(rsWaivers[1].isFileWide, false);
});

test("does not trigger on directives inside string literals", () => {
  const source = [
    'const msg = "// eslint-disable-next-line no-eval";',
    "const py = '# nosec B101';",
  ].join("\n");
  assert.equal(scanContent(source, "src/strings.js").length, 0);
});

test("parses .trivyignore and flags invalid dates", () => {
  const content = [
    "# accepted risk",
    "CVE-2024-1111 exp:2026-10-01 # fixed in next base image",
    "CVE-2024-2222 exp:2026-02-30 # impossible date",
    "CVE-2024-3333",
  ].join("\n");
  const waivers = scanContent(content, ".trivyignore");
  assert.equal(waivers.length, 3);
  assert.equal(waivers[0].expires, "2026-10-01");
  assert.equal(waivers[0].reason, "fixed in next base image");
  assert.equal(waivers[1].expiryValid, false);
  assert.equal(waivers[1].rawExpiry, "2026-02-30");
  assert.equal(waivers[2].expires, null);
  assert.equal(waivers[2].reason, null);
});

test("parses osv-scanner.toml [[IgnoredVulns]] entries including RFC3339 timestamps", () => {
  const content = [
    "[[IgnoredVulns]]",
    'id = "GHSA-aaaa-bbbb-cccc"',
    'ignoreUntil = "2027-01-15"',
    'reason = "Not reachable in CLI mode #88"',
    "",
    "[[IgnoredVulns]]",
    'id = "GO-2025-0001"',
    'ignoreUntil = "2026-12-01T00:00:00Z"',
    'reason = "Backport pending"',
  ].join("\n");
  const waivers = scanContent(content, "osv-scanner.toml");
  assert.equal(waivers.length, 2);
  assert.equal(waivers[0].rules[0], "GHSA-aaaa-bbbb-cccc");
  assert.equal(waivers[0].expires, "2027-01-15");
  assert.equal(waivers[0].ticket, "#88");
  assert.equal(waivers[1].expires, "2026-12-01");
});

test("scanPath skips binary files, oversized files, and ignored globs", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "waiverlint-scan-"));
  try {
    fs.writeFileSync(path.join(tmp, "ok.js"), "// eslint-disable-next-line no-eval -- reason\n");
    fs.writeFileSync(path.join(tmp, "bin.js"), Buffer.from([0x61, 0x00, 0x62]));
    fs.mkdirSync(path.join(tmp, "vendor"));
    fs.writeFileSync(path.join(tmp, "vendor", "skip.js"), "// eslint-disable\n");
    fs.writeFileSync(path.join(tmp, "big.js"), `// ${"a".repeat(2048)}\n// eslint-disable\n`);

    const result = scanPath(tmp, { maxFileSizeBytes: 1024 });
    assert.equal(result.filesScanned, 1);
    assert.equal(result.waivers.length, 1);
    assert.equal(result.skipped.length, 2);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("supports includeTools and excludeTools filters", () => {
  const source = "// eslint-disable-next-line no-eval\n// nosemgrep: rule-1\n";
  const onlySecurity = scanContent(source, "src/a.js", { includeTools: ["semgrep"] });
  assert.equal(onlySecurity.length, 1);
  assert.equal(onlySecurity[0].tool, "semgrep");

  const withoutEslint = scanContent(source, "src/a.js", { excludeTools: ["eslint"] });
  assert.equal(withoutEslint.length, 1);
  assert.equal(withoutEslint[0].tool, "semgrep");
});
