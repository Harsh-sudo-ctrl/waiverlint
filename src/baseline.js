/**
 * Baseline snapshot and ratchet comparison for waivers.
 * Counts are keyed by `${file}::${tool}::${sortedRules}` so moving a comment
 * a few lines down doesn't cause noisy CI failures, while adding a new
 * suppression anywhere immediately fails the ratchet.
 */

export const BASELINE_SCHEMA_VERSION = 1;

/**
 * Build a stable grouping key for a waiver.
 *
 * @param {object} waiver
 * @returns {string}
 */
export function waiverBaselineKey(waiver) {
  const rulesKey =
    waiver.rules && waiver.rules.length > 0
      ? [...waiver.rules].sort().join(",")
      : "*";
  return `${waiver.file}::${waiver.tool}::${rulesKey}`;
}

/**
 * Create a deterministic JSON-serializable baseline object from waivers.
 *
 * @param {Array<object>} waivers
 * @returns {{
 *   schemaVersion: number,
 *   total: number,
 *   entries: Record<string, number>
 * }}
 */
export function createBaseline(waivers) {
  const counts = new Map();
  for (const waiver of waivers) {
    const key = waiverBaselineKey(waiver);
    counts.set(key, (counts.get(key) || 0) + 1);
  }

  const sortedKeys = [...counts.keys()].sort((a, b) => a.localeCompare(b));
  /** @type {Record<string, number>} */
  const entries = {};
  for (const key of sortedKeys) {
    entries[key] = counts.get(key);
  }

  return {
    schemaVersion: BASELINE_SCHEMA_VERSION,
    total: waivers.length,
    entries,
  };
}

/**
 * Compare current waivers against a baseline snapshot.
 *
 * @param {Array<object>} waivers
 * @param {{ schemaVersion?: number, entries?: Record<string, number> }} baseline
 * @returns {{
 *   increased: Array<{ key: string, baselineCount: number, currentCount: number, delta: number, file: string, tool: string, rule: string }>,
 *   decreased: Array<{ key: string, baselineCount: number, currentCount: number, delta: number }>,
 *   baselineTotal: number,
 *   currentTotal: number
 * }}
 */
export function compareBaseline(waivers, baseline) {
  if (!baseline || typeof baseline !== "object" || typeof baseline.entries !== "object" || baseline.entries === null) {
    throw new Error("Invalid baseline file: expected object with an `entries` map.");
  }

  const current = createBaseline(waivers);
  const allKeys = new Set([
    ...Object.keys(baseline.entries),
    ...Object.keys(current.entries),
  ]);

  const increased = [];
  const decreased = [];

  for (const key of [...allKeys].sort((a, b) => a.localeCompare(b))) {
    const baselineCount = Number(baseline.entries[key] || 0);
    const currentCount = Number(current.entries[key] || 0);
    const delta = currentCount - baselineCount;
    if (delta > 0) {
      const [file, tool, rule] = key.split("::");
      increased.push({ key, baselineCount, currentCount, delta, file, tool, rule });
    } else if (delta < 0) {
      decreased.push({ key, baselineCount, currentCount, delta });
    }
  }

  return {
    increased,
    decreased,
    baselineTotal: Object.values(baseline.entries).reduce((sum, n) => sum + Number(n || 0), 0),
    currentTotal: current.total,
  };
}
