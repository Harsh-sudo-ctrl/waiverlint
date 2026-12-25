import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const BIN = path.resolve("bin/waiverlint.js");

function runCli(args, cwd) {
  return spawnSync(process.execPath, [BIN, ...args], {
    cwd,
    encoding: "utf8",
  });
}

test("CLI --help and --version exit 0", () => {
  const help = runCli(["--help"]);
  assert.equal(help.status, 0);
  assert.match(help.stdout, /waiverlint check/);

  const ver = runCli(["--version"]);
  assert.equal(ver.status, 0);
  assert.match(ver.stdout.trim(), /^\d+\.\d+\.\d+$/);
});

test("CLI check, inventory, baseline ratchet, and init workflow", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "waiverlint-cli-"));
  try {
    fs.writeFileSync(
      path.join(tmp, "app.js"),
      "// nosemgrep: rule-a -- verified false positive exp:2027-02-01\n"
    );

    const init = runCli(["init"], tmp);
    assert.equal(init.status, 0);
    assert.ok(fs.existsSync(path.join(tmp, ".waiverlint.json")));

    const initAgain = runCli(["init"], tmp);
    assert.equal(initAgain.status, 2);

    const checkPass = runCli(["check", ".", "--today", "2026-12-25"], tmp);
    assert.equal(checkPass.status, 0);

    const inv = runCli(["inventory", ".", "--format", "json"], tmp);
    assert.equal(inv.status, 0);
    assert.equal(JSON.parse(inv.stdout).totalWaivers, 1);

    const base = runCli(["baseline", ".", "--output", "base.json"], tmp);
    assert.equal(base.status, 0);

    // Add a new suppression and confirm ratchet fails with exit code 1.
    fs.appendFileSync(
      path.join(tmp, "app.js"),
      "// eslint-disable-next-line no-console -- temp\n"
    );
    const ratchetFail = runCli(
      ["check", ".", "--baseline", "base.json", "--today", "2026-12-25", "--format", "json"],
      tmp
    );
    assert.equal(ratchetFail.status, 1);
    const parsed = JSON.parse(ratchetFail.stdout);
    assert.ok(parsed.findings.some((f) => f.ruleId === "ratchet"));

    // Invalid flag exits 2.
    const badFlag = runCli(["--unknown-flag"], tmp);
    assert.equal(badFlag.status, 2);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("CLI writes SARIF report to --output file", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "waiverlint-sarif-"));
  try {
    fs.writeFileSync(path.join(tmp, ".trivyignore"), "CVE-2024-9999 exp:2026-11-01 # old\n");
    const outFile = path.join(tmp, "out", "report.sarif");
    const res = runCli(
      ["check", ".", "--today", "2026-12-25", "--format", "sarif", "--output", outFile],
      tmp
    );
    assert.equal(res.status, 1);
    const sarif = JSON.parse(fs.readFileSync(outFile, "utf8"));
    assert.equal(sarif.version, "2.1.0");
    assert.equal(sarif.runs[0].results.length, 1);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
