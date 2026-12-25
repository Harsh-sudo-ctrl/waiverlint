#!/usr/bin/env node
/**
 * waiverlint CLI entry point.
 * Zero runtime dependencies — uses only Node.js built-ins.
 */

import fs from "node:fs";
import path from "node:path";
import { parseArgs } from "node:util";
import {
  DEFAULT_CONFIG,
  compareBaseline,
  createBaseline,
  discoverConfig,
  evaluatePolicy,
  formatInventory,
  formatJson,
  formatMarkdown,
  formatSarif,
  formatText,
  loadConfig,
  scanPath,
} from "../src/index.js";

const VERSION = "0.1.0";

const HELP_TEXT = `waiverlint v${VERSION}
Audit, expire, and ratchet security and linter suppressions across repositories.

Usage:
  waiverlint check [path...] [options]      Scan and enforce policy rules (default command)
  waiverlint inventory [path...] [options]  List all discovered waivers and summary counts
  waiverlint baseline [path...] [options]   Write a baseline JSON snapshot for ratcheting
  waiverlint init [--force]                 Create a starter .waiverlint.json config

Options:
  --format <text|json|markdown|sarif>  Output format (default: text)
  --config <file>                      Path to JSON config file
  --baseline <file>                    Baseline file for ratchet comparison (check only)
  --today <YYYY-MM-DD>                 Override current UTC date for deterministic CI/tests
  --warn-days <n>                      Days before expiry to warn (default: 14)
  --max-days <n>                       Maximum allowed days until expiration
  --require-expiry <off|security|all>  Require expiration dates
  --require-reason <off|security|all>  Require justification reasons
  --require-ticket <off|security|all>  Require issue/ticket references
  --require-owner <off|security|all>   Require owner handles
  --fail-on <error|warning>            Minimum severity that causes exit code 1
  --ignore <glob>                      Ignore path glob (repeatable)
  --include-tools <csv>                Only check the specified tool adapter IDs
  --exclude-tools <csv>                Exclude the specified tool adapter IDs
  --output <file>                      Write output to a file instead of stdout
  --force                              Overwrite existing file (init only)
  -h, --help                           Show this help text
  -v, --version                        Show version

Exit codes:
  0  No failing violations
  1  Policy or ratchet violations found
  2  Usage, config, or runtime error
`;

function parseList(value) {
  if (!value) return undefined;
  return value
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

function parseIntFlag(name, value) {
  if (value === undefined) return undefined;
  const num = Number(value);
  if (!Number.isInteger(num) || num < 0) {
    throw new Error(`Invalid --${name} value: "${value}" (expected non-negative integer).`);
  }
  return num;
}

function writeOutput(text, outputFile) {
  if (outputFile) {
    const abs = path.resolve(outputFile);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, `${text}\n`, "utf8");
  } else {
    process.stdout.write(`${text}\n`);
  }
}

function main(argv) {
  let parsed;
  try {
    parsed = parseArgs({
      args: argv,
      allowPositionals: true,
      strict: true,
      options: {
        format: { type: "string" },
        config: { type: "string" },
        baseline: { type: "string" },
        today: { type: "string" },
        "warn-days": { type: "string" },
        "max-days": { type: "string" },
        "require-expiry": { type: "string" },
        "require-reason": { type: "string" },
        "require-ticket": { type: "string" },
        "require-owner": { type: "string" },
        "fail-on": { type: "string" },
        ignore: { type: "string", multiple: true },
        "include-tools": { type: "string" },
        "exclude-tools": { type: "string" },
        output: { type: "string" },
        force: { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
        version: { type: "boolean", short: "v", default: false },
      },
    });
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n\nRun "waiverlint --help" for usage.\n`);
    return 2;
  }

  const { values, positionals } = parsed;

  if (values.help) {
    process.stdout.write(HELP_TEXT);
    return 0;
  }

  if (values.version) {
    process.stdout.write(`${VERSION}\n`);
    return 0;
  }

  const knownCommands = new Set(["check", "inventory", "baseline", "init"]);
  let command = "check";
  let targets = positionals;
  if (positionals.length > 0 && knownCommands.has(positionals[0])) {
    command = positionals[0];
    targets = positionals.slice(1);
  }
  if (targets.length === 0) targets = ["."];

  try {
    if (command === "init") {
      const targetFile = path.resolve(".waiverlint.json");
      if (fs.existsSync(targetFile) && !values.force) {
        process.stderr.write(
          `Error: ${targetFile} already exists. Pass --force to overwrite.\n`
        );
        return 2;
      }
      const starter = {
        warnDays: 14,
        maxDays: 90,
        requireExpiry: "security",
        requireReason: "security",
        requireTicket: "off",
        requireOwner: "off",
        failOn: "error",
        ignore: [".git/**", "node_modules/**", "dist/**", "coverage/**"],
      };
      fs.writeFileSync(targetFile, `${JSON.stringify(starter, null, 2)}\n`, "utf8");
      process.stdout.write(`Created ${targetFile}\n`);
      return 0;
    }

    const firstTarget = targets[0];
    const startDir =
      fs.existsSync(firstTarget) && fs.statSync(firstTarget).isDirectory()
        ? firstTarget
        : path.dirname(path.resolve(firstTarget));

    const configPath = values.config || discoverConfig(startDir);
    const config = configPath ? loadConfig(configPath) : { ...DEFAULT_CONFIG };

    const ignore = [...config.ignore, ...(values.ignore || [])];
    const includeTools = parseList(values["include-tools"]) ?? config.includeTools;
    const excludeTools = parseList(values["exclude-tools"]) ?? config.excludeTools;

    const scanInfo = scanPath(targets, {
      ignore,
      includeTools,
      excludeTools,
      extensions: config.extensions || undefined,
      maxFileSizeBytes: config.maxFileSizeBytes,
    });

    const format = values.format || "text";
    if (!["text", "json", "markdown", "sarif"].includes(format)) {
      throw new Error(`Unsupported --format "${format}". Expected text, json, markdown, or sarif.`);
    }

    if (command === "inventory") {
      if (format === "sarif") {
        throw new Error('SARIF format is supported for "check", not "inventory".');
      }
      writeOutput(formatInventory(scanInfo, format), values.output);
      return 0;
    }

    if (command === "baseline") {
      const outputFile = values.output || ".waiverlint-baseline.json";
      const baseline = createBaseline(scanInfo.waivers);
      writeOutput(JSON.stringify(baseline, null, 2), outputFile);
      process.stdout.write(
        `Wrote baseline (${baseline.total} waiver(s) across ${Object.keys(baseline.entries).length} key(s)) to ${path.resolve(outputFile)}\n`
      );
      return 0;
    }

    // `check` command
    const warnDays = parseIntFlag("warn-days", values["warn-days"]) ?? config.warnDays;
    const maxDays =
      values["max-days"] !== undefined
        ? parseIntFlag("max-days", values["max-days"])
        : config.maxDays;
    if (maxDays !== null && maxDays < 1) {
      throw new Error("Invalid --max-days value: must be >= 1.");
    }

    const result = evaluatePolicy(scanInfo.waivers, {
      today: values.today,
      warnDays,
      maxDays,
      requireExpiry: values["require-expiry"] ?? config.requireExpiry,
      requireReason: values["require-reason"] ?? config.requireReason,
      requireTicket: values["require-ticket"] ?? config.requireTicket,
      requireOwner: values["require-owner"] ?? config.requireOwner,
      blanketSeverity: config.blanketSeverity,
      securityBlanketSeverity: config.securityBlanketSeverity,
      fileWideSeverity: config.fileWideSeverity,
      failOn: values["fail-on"] ?? config.failOn,
    });

    if (values.baseline) {
      const baselinePath = path.resolve(values.baseline);
      const baselineText = fs.readFileSync(baselinePath, "utf8");
      const baseline = JSON.parse(baselineText);
      const diff = compareBaseline(scanInfo.waivers, baseline);
      for (const item of diff.increased) {
        result.findings.push({
          ruleId: "ratchet",
          severity: "error",
          message: `New ${item.tool} suppression(s) for "${item.rule}" (+${item.delta}; baseline=${item.baselineCount}, current=${item.currentCount}).`,
          file: item.file,
          line: 1,
          column: 1,
          tool: item.tool,
          category: "lint",
          directive: "ratchet",
          rules: item.rule === "*" ? [] : [item.rule],
        });
        result.summary.errors += 1;
      }
      if (diff.increased.length > 0) {
        result.findings.sort((a, b) => {
          if (a.file !== b.file) return a.file.localeCompare(b.file);
          if (a.line !== b.line) return a.line - b.line;
          if (a.column !== b.column) return a.column - b.column;
          return a.ruleId.localeCompare(b.ruleId);
        });
        result.passed = false;
      }
    }

    let formatted;
    if (format === "json") formatted = formatJson(result, scanInfo);
    else if (format === "markdown") formatted = formatMarkdown(result, scanInfo);
    else if (format === "sarif") formatted = formatSarif(result);
    else formatted = formatText(result, scanInfo);

    writeOutput(formatted, values.output);
    return result.passed ? 0 : 1;
  } catch (err) {
    process.stderr.write(`Error: ${err.message}\n`);
    return 2;
  }
}

process.exitCode = main(process.argv.slice(2));
