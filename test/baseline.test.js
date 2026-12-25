import test from "node:test";
import assert from "node:assert/strict";
import { compareBaseline, createBaseline } from "../src/baseline.js";
import { scanContent } from "../src/scanner.js";

test("baseline ratchet ignores moved lines but catches added suppressions", () => {
  const before = scanContent(
    "// eslint-disable-next-line no-eval -- legacy\nconst a = 1;\n",
    "src/index.js"
  );
  const baseline = createBaseline(before);
  assert.equal(baseline.total, 1);

  const moved = scanContent(
    "\n\n\n// eslint-disable-next-line no-eval -- legacy\nconst a = 1;\n",
    "src/index.js"
  );
  assert.equal(compareBaseline(moved, baseline).increased.length, 0);

  const added = scanContent(
    "// eslint-disable-next-line no-eval -- legacy\n// eslint-disable-next-line no-eval -- new one\n",
    "src/index.js"
  );
  const diff = compareBaseline(added, baseline);
  assert.equal(diff.increased.length, 1);
  assert.equal(diff.increased[0].delta, 1);
});

test("baseline ratchet reports decreased counts when debt is paid down", () => {
  const baseline = {
    schemaVersion: 1,
    total: 2,
    entries: {
      "src/index.js::eslint::no-eval": 2,
    },
  };
  const after = scanContent("// eslint-disable-next-line no-eval\n", "src/index.js");
  const diff = compareBaseline(after, baseline);
  assert.equal(diff.increased.length, 0);
  assert.equal(diff.decreased.length, 1);
  assert.equal(diff.decreased[0].delta, -1);
});
