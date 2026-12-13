import assert from "node:assert/strict";
import test from "node:test";
import { compareLines, composeReview, revisionSummary } from "./line-review.ts";

function checkRoundTrip(before, after) {
  const chunks = compareLines(before, after);
  const ids = chunks.map((chunk) => chunk.id);
  assert.equal(new Set(ids).size, chunks.length);
  assert.deepEqual(compareLines(before, after), chunks);
  assert.equal(composeReview(chunks, {}), before);
  for (const decision of ["accept", "reject"]) {
    const decisions = Object.fromEntries(ids.map((id) => [id, decision]));
    assert.equal(composeReview(chunks, decisions), decision === "accept" ? after : before);
  }
  return chunks;
}

test("identical inputs produce one unchanged chunk, including empty text", () => {
  for (const text of ["", "\n", " \r\n\t\nlast  "]) {
    const chunks = checkRoundTrip(text, text);
    assert.equal(chunks.length, 1);
    assert.equal(chunks[0].changed, false);
    assert.equal(chunks[0].oldLine, 1);
    assert.equal(chunks[0].newLine, 1);
  }
  assert.equal(composeReview([], {}), "");
});

test("empty sides, whitespace, CRLF and final newlines remain distinct", () => {
  for (const [before, after] of [
    ["", "\n\n"],
    ["text\r\n", ""],
    ["x", "x\n"],
    ["x\r\n", "x"],
    [" \t\n", "\t \n"],
    ["a\r\n", "a\n"],
    ["\u00e9", "e\u0301"],
  ]) {
    const chunks = checkRoundTrip(before, after);
    assert.equal(chunks.length, 1);
    assert.equal(chunks[0].changed, true);
  }
});

test("report keeps rejected and pending lines from the original, ignores unrelated choices", () => {
  const before = "甲\r\n共同\r\n乙";
  const after = "丙\r\n共同\r\n丁";
  const [a, b] = compareLines(before, after).filter((x) => x.changed);
  assert.deepEqual(revisionSummary(before, after, { unused: "accept" }), {
    accepted: 0,
    rejected: 0,
    pending: 2,
    reviewedText: before,
  });
  assert.deepEqual(revisionSummary(before, after, { [a.id]: "accept", [b.id]: "reject" }), {
    accepted: 1,
    rejected: 1,
    pending: 0,
    reviewedText: "丙\r\n共同\r\n乙",
  });
});
test("unchanged text produces no phantom changes", () => {
  assert.deepEqual(revisionSummary("x", "x", {}), { accepted: 0, rejected: 0, pending: 0, reviewedText: "x" });
});

test("merge replacements and track both line numbers through insertions and deletions", () => {
  const before = "a\r\n\nold\nold2\nb\nremove\nend";
  const after = "add\na\r\n\nnew \nb\nend";
  const chunks = checkRoundTrip(before, after);
  assert.deepEqual(
    chunks.map(({ oldLine, newLine, changed, before, after }) => [oldLine, newLine, changed, before, after]),
    [
      [1, 1, true, "", "add\n"],
      [1, 2, false, "a\r\n\n", "a\r\n\n"],
      [3, 4, true, "old\nold2\n", "new \n"],
      [5, 5, false, "b\n", "b\n"],
      [6, 6, true, "remove\n", ""],
      [7, 6, false, "end", "end"],
    ],
  );
  assert.equal(
    composeReview(chunks, {
      [chunks[0].id]: "reject",
      [chunks[2].id]: "accept",
      unknown: "accept",
    }),
    "a\r\n\nnew \nb\nremove\nend",
  );
});

test("identical edits at different locations can be decided separately", () => {
  const chunks = checkRoundTrip("a\nkeep\na\n", "b\nkeep\nb\n");
  assert.equal(composeReview(chunks, { [chunks[2].id]: "accept" }), "a\nkeep\nb\n");
});

test("oversize, blank-line-heavy and edit-heavy inputs fall back without truncation", () => {
  for (const [before, after] of [
    ["x".repeat(1_048_577), "y"],
    ["\n".repeat(20_001), "\n".repeat(20_002)],
    ["old\n".repeat(300), "new\n".repeat(300)],
  ]) {
    const chunks = checkRoundTrip(`same\n${before}`, `same\n${after}`);
    assert.equal(chunks.length, 1);
    assert.equal(chunks[0].changed, true);
  }
});
