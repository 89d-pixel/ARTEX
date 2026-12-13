import assert from "node:assert/strict";
import test from "node:test";
import { hasDetailRows, summarizeDetails, progressCounts } from "./detail-availability.ts";
const present = (row) => hasDetailRows(row.lines, row.notes);
test("summary-only and blank entries cannot be opened or counted as details", () => {
  for (const item of [undefined, null, {}, { id: 1 }, { lines: [] }, { lines: ["  "] }, { notes: [null] }]) {
    const report = summarizeDetails([item], present);
    assert.equal(report.total, 1);
    assert.equal(report.readable, 0);
    assert.equal(report.shown[0].readable, false);
  }
});
test("detail count is distinct from total; each visible record counts at most once", () => {
  const result = summarizeDetails([{}, { lines: ["A"], notes: ["B"] }, { notes: ["0"] }], present);
  assert.deepEqual(
    result.shown.map((row) => row.readable),
    [false, true, true],
  );
  assert.equal(result.readable, 2);
  assert.equal(result.total, 3);
});
test("omitted records are not advertised as visible; empty list has no placeholders", () => {
  const result = summarizeDetails(
    Array.from({ length: 51 }, () => ({ lines: ["ok"] })),
    present,
  );
  assert.equal(result.readable, 50);
  assert.equal(result.omitted, 1);
  assert.deepEqual(summarizeDetails(undefined, present).shown, []);
});

test("missing or inconsistent counts are not zero or complete", () => {
  for (const [done, total] of [
    [undefined, 4],
    [null, 3],
    [5, 4],
    [0, 0],
    [-1, 2],
    [0.5, 2],
    [1, NaN],
  ])
    assert.equal(progressCounts(done, total), null);
  assert.deepEqual(progressCounts(0, 4), { completed: 0, total: 4 });
  assert.deepEqual(progressCounts(4, 4), { completed: 4, total: 4 });
});
