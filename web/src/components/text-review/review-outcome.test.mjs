import test from "node:test";
import assert from "node:assert/strict";
import { __test, citedLine, outcomeStatus } from "./review-store.ts";
const { nextReview } = __test;
const draft = {
  title: "日程",
  before: "甲\r\n乙\n丙",
  after: "甲",
  question: "第二行？",
  answer: "乙",
  sourceLine: "2",
  locked: false,
  decisions: {},
  note: "",
};
const v1 = nextReview(undefined, "doc", 0, draft, 100);
const approve = { kind: "review" };
test("one-based citation respects Unicode and CRLF, refuses blank and invalid lines", () => {
  assert.equal(citedLine(v1), "乙");
  assert.equal(citedLine({ ...draft, before: "a\u2028b" }), "b");
  for (const sourceLine of ["0", "-1", "2.1", "1e1", "7", ""]) assert.equal(citedLine({ ...draft, sourceLine }), "");
  assert.equal(outcomeStatus({ ...v1, before: "a\n  " }), "partial");
});
test("only an explicit action approves an exact saved version with an answer and a citation", () => {
  for (const [changes, state] of [
    [{ answer: "" }, "unanswered"],
    [{ question: "" }, "unanswered"],
    [{ unresolved: "todo" }, "partial"],
    [{ sourceLine: "" }, "partial"],
    [{ blocker: "waiting" }, "blocked"],
    [{ conflict: "differs" }, "conflict"],
  ]) {
    const row = { ...v1, ...changes };
    assert.equal(outcomeStatus(row), state);
    assert.throws(() => nextReview(row, "doc", 1, row, 101, approve), /unavailable/);
  }
  const approved = nextReview(v1, "doc", 1, v1, 102, approve);
  assert.equal(outcomeStatus(approved), "reviewed");
  assert.equal(outcomeStatus(approved, true), "ready");
  assert.equal(approved.answerAt, 100);
  assert.throws(() => nextReview(v1, "doc", 1, { ...v1, title: "other" }, 103, approve), /unavailable/);
  const edit = nextReview(approved, "doc", 2, { ...approved, answer: "changed", reviewedVersion: 3 }, 120);
  assert.equal(outcomeStatus(edit), "ready");
  assert.equal(edit.answerAt, 120);
  const restored = nextReview(edit, "doc", 3, approved, 150, { kind: "restore", version: 2 });
  assert.equal(restored.restoredFrom, 2);
  assert.equal(restored.answerAt, 100);
  assert.equal(outcomeStatus(restored), "ready");
});
test("metadata changes are not new answers; unlock cannot change any outcome", () => {
  const locked = nextReview(v1, "doc", 1, { ...draft, locked: true }, 200);
  assert.equal(locked.answerAt, 100);
  for (const key of ["question", "answer", "sourceLine", "unresolved", "blocker", "conflict"])
    assert.throws(() => nextReview(locked, "doc", 2, { ...draft, [key]: "xxx" }, 301), /locked/);
  assert.equal(nextReview(locked, "doc", 2, draft, 302).answerAt, 100);
});

test("editing a question or label is not a new answer", () => {
  const relabel = nextReview(v1, "doc", 1, { ...v1, question: "New question", sourceLine: undefined }, 200);
  assert.equal(relabel.answerAt, 100);
  assert.equal(outcomeStatus(relabel), "partial");
});
