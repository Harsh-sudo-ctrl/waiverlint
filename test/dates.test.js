import test from "node:test";
import assert from "node:assert/strict";
import { diffDaysUtc, formatUtcDate, parseIsoDate } from "../src/dates.js";

test("parseIsoDate accepts valid calendar dates including leap years", () => {
  assert.notEqual(parseIsoDate("2024-02-29"), null);
  assert.notEqual(parseIsoDate("2026-12-25"), null);
  assert.equal(parseIsoDate("2026-01-01"), Date.UTC(2026, 0, 1));
});

test("parseIsoDate rejects malformed and impossible dates", () => {
  assert.equal(parseIsoDate("2026-02-29"), null);
  assert.equal(parseIsoDate("2026-02-30"), null);
  assert.equal(parseIsoDate("2026-13-01"), null);
  assert.equal(parseIsoDate("2026-00-10"), null);
  assert.equal(parseIsoDate("2026-1-5"), null);
  assert.equal(parseIsoDate("not-a-date"), null);
  assert.equal(parseIsoDate(""), null);
});

test("diffDaysUtc computes signed whole-day differences", () => {
  assert.equal(diffDaysUtc("2026-12-25", "2026-12-25"), 0);
  assert.equal(diffDaysUtc("2026-12-25", "2026-12-30"), 5);
  assert.equal(diffDaysUtc("2026-12-25", "2026-12-20"), -5);
  assert.equal(diffDaysUtc("2026-02-30", "2026-03-01"), null);
});

test("formatUtcDate pads month and day", () => {
  assert.equal(formatUtcDate(new Date(Date.UTC(2026, 0, 5))), "2026-01-05");
});
