/**
 * Configuration loader and validator for `.waiverlint.json`.
 */

import fs from "node:fs";
import path from "node:path";
import { KNOWN_TOOLS } from "./adapters.js";

export const CONFIG_FILENAMES = Object.freeze([".waiverlint.json", "waiverlint.config.json"]);

const VALID_SCOPES = new Set(["off", "security", "all"]);
const VALID_SEVERITIES = new Set(["off", "warning", "error"]);
const VALID_FAIL_ON = new Set(["error", "warning"]);

export const DEFAULT_CONFIG = Object.freeze({
  warnDays: 14,
  maxDays: null,
  requireExpiry: "security",
  requireReason: "security",
  requireTicket: "off",
  requireOwner: "off",
  blanketSeverity: "warning",
  securityBlanketSeverity: "error",
  fileWideSeverity: "warning",
  failOn: "error",
  ignore: [],
  includeTools: [],
  excludeTools: [],
  extensions: null,
  maxFileSizeBytes: 2 * 1024 * 1024,
});

/**
 * Validate and normalize a parsed config object.
 *
 * @param {unknown} raw
 * @param {string} sourceLabel
 * @returns {object}
 */
export function validateConfig(raw, sourceLabel = "config") {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error(`Invalid ${sourceLabel}: expected a JSON object.`);
  }

  const out = { ...DEFAULT_CONFIG };
  const input = /** @type {Record<string, unknown>} */ (raw);

  if (input.warnDays !== undefined) {
    if (typeof input.warnDays !== "number" || !Number.isInteger(input.warnDays) || input.warnDays < 0) {
      throw new Error(`Invalid ${sourceLabel}: warnDays must be a non-negative integer.`);
    }
    out.warnDays = input.warnDays;
  }

  if (input.maxDays !== undefined && input.maxDays !== null) {
    if (typeof input.maxDays !== "number" || !Number.isInteger(input.maxDays) || input.maxDays < 1) {
      throw new Error(`Invalid ${sourceLabel}: maxDays must be a positive integer or null.`);
    }
    out.maxDays = input.maxDays;
  }

  for (const field of ["requireExpiry", "requireReason", "requireTicket", "requireOwner"]) {
    if (input[field] !== undefined) {
      if (typeof input[field] !== "string" || !VALID_SCOPES.has(input[field])) {
        throw new Error(`Invalid ${sourceLabel}: ${field} must be "off", "security", or "all".`);
      }
      out[field] = input[field];
    }
  }

  for (const field of ["blanketSeverity", "securityBlanketSeverity", "fileWideSeverity"]) {
    if (input[field] !== undefined) {
      if (typeof input[field] !== "string" || !VALID_SEVERITIES.has(input[field])) {
        throw new Error(`Invalid ${sourceLabel}: ${field} must be "off", "warning", or "error".`);
      }
      out[field] = input[field];
    }
  }

  if (input.failOn !== undefined) {
    if (typeof input.failOn !== "string" || !VALID_FAIL_ON.has(input.failOn)) {
      throw new Error(`Invalid ${sourceLabel}: failOn must be "error" or "warning".`);
    }
    out.failOn = input.failOn;
  }

  for (const field of ["ignore", "includeTools", "excludeTools"]) {
    if (input[field] !== undefined) {
      if (!Array.isArray(input[field]) || !input[field].every((v) => typeof v === "string")) {
        throw new Error(`Invalid ${sourceLabel}: ${field} must be an array of strings.`);
      }
      out[field] = [...input[field]];
    }
  }

  for (const tool of [...out.includeTools, ...out.excludeTools]) {
    if (!KNOWN_TOOLS.has(tool)) {
      throw new Error(`Invalid ${sourceLabel}: unknown tool "${tool}".`);
    }
  }

  if (input.extensions !== undefined && input.extensions !== null) {
    if (!Array.isArray(input.extensions) || !input.extensions.every((v) => typeof v === "string")) {
      throw new Error(`Invalid ${sourceLabel}: extensions must be an array of strings.`);
    }
    out.extensions = [...input.extensions];
  }

  if (input.maxFileSizeBytes !== undefined) {
    if (
      typeof input.maxFileSizeBytes !== "number" ||
      !Number.isInteger(input.maxFileSizeBytes) ||
      input.maxFileSizeBytes < 1024
    ) {
      throw new Error(`Invalid ${sourceLabel}: maxFileSizeBytes must be an integer >= 1024.`);
    }
    out.maxFileSizeBytes = input.maxFileSizeBytes;
  }

  return out;
}

/**
 * Load and validate a JSON config file from disk.
 *
 * @param {string} configPath
 * @returns {object}
 */
export function loadConfig(configPath) {
  const abs = path.resolve(configPath);
  const rawText = fs.readFileSync(abs, "utf8");
  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    throw new Error(`Failed to parse JSON config ${configPath}: ${err.message}`);
  }
  return validateConfig(parsed, configPath);
}

/**
 * Discover `.waiverlint.json` or `waiverlint.config.json` in `startDir`.
 *
 * @param {string} startDir
 * @returns {string | null}
 */
export function discoverConfig(startDir) {
  const dir = path.resolve(startDir);
  for (const filename of CONFIG_FILENAMES) {
    const candidate = path.join(dir, filename);
    if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
      return candidate;
    }
  }
  return null;
}
