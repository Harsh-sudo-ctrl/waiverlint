/**
 * Strict UTC calendar date utilities for waiver expiration checks.
 * All dates are represented as YYYY-MM-DD strings.
 */

const ISO_DATE_PATTERN = /^(\d{4})-(\d{2})-(\d{2})$/;
const MS_PER_DAY = 24 * 60 * 60 * 1000;

/**
 * Parse a strict YYYY-MM-DD string into UTC epoch milliseconds.
 * Returns null if the string is malformed or represents an impossible date
 * (such as 2026-02-30 or 2026-13-01).
 *
 * @param {string} value
 * @returns {number | null}
 */
export function parseIsoDate(value) {
  if (typeof value !== "string") return null;
  const match = ISO_DATE_PATTERN.exec(value.trim());
  if (!match) return null;

  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);

  if (month < 1 || month > 12 || day < 1 || day > 31) return null;

  const ms = Date.UTC(year, month - 1, day);
  const check = new Date(ms);
  if (
    check.getUTCFullYear() !== year ||
    check.getUTCMonth() !== month - 1 ||
    check.getUTCDate() !== day
  ) {
    return null;
  }

  return ms;
}

/**
 * Format a Date (or timestamp) as a UTC YYYY-MM-DD string.
 *
 * @param {Date | number} input
 * @returns {string}
 */
export function formatUtcDate(input = new Date()) {
  const date = input instanceof Date ? input : new Date(input);
  const year = String(date.getUTCFullYear()).padStart(4, "0");
  const month = String(date.getUTCMonth() + 1).padStart(2, "0");
  const day = String(date.getUTCDate()).padStart(2, "0");
  return `${year}-${month}-${day}`;
}

/**
 * Compute whole days from `fromIso` to `toIso` (positive if `toIso` is later).
 * Returns null if either value is not a valid calendar date.
 *
 * @param {string} fromIso
 * @param {string} toIso
 * @returns {number | null}
 */
export function diffDaysUtc(fromIso, toIso) {
  const fromMs = parseIsoDate(fromIso);
  const toMs = parseIsoDate(toIso);
  if (fromMs === null || toMs === null) return null;
  return Math.round((toMs - fromMs) / MS_PER_DAY);
}
