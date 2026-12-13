import assert from "node:assert/strict";
import test from "node:test";

import { __test } from "./review-store.ts";

const { reviewKey, nextReview } = __test;
const draft = {
  title: "Draft",
  before: "First",
  after: "Second",
  note: "Check this",
  decisions: { a: "accept", b: "reject" },
  locked: false,
};

test("only one writer can create or advance the same expected version", () => {
  assert.throws(() => nextReview(undefined, "x", 1, draft, 1), /^Error: conflict$/);
  const first = nextReview(undefined, "x", 0, draft, 1);
  assert.equal(first.version, 1);
  assert.throws(() => nextReview(first, "x", 0, draft, 2), /^Error: conflict$/);
  const winner = nextReview(first, "x", 1, { ...draft, note: "winner" }, 2);
  assert.throws(() => nextReview(winner, "x", 1, draft, 2), /^Error: conflict$/);
  assert.equal(winner.note, "winner");
});

test("compound keys isolate identical ids, prefix scopes and delimiter collisions", () => {
  const keys = [
    ["a", "b:c"],
    ["a:b", "c"],
    ["a:b", "b:c"],
    ["", "b:c"],
    ["a", ""],
  ];
  const heads = new Map();
  for (const [scope, id] of keys) {
    const key = reviewKey(scope, id);
    assert.deepEqual(key, [scope, id]);
    const token = JSON.stringify(key);
    heads.set(token, nextReview(heads.get(token), id, 0, { ...draft, title: scope }, 1));
  }
  assert.equal(heads.size, keys.length);
});

test("restoring a historical record appends a new version without sharing decisions", () => {
  const first = nextReview(undefined, "x", 0, draft, 1);
  const second = nextReview(first, "x", 1, { ...draft, after: "Third" }, 2);
  const restored = nextReview(second, "x", 2, first, 3);
  assert.deepEqual(restored, { ...first, version: 3, updatedAt: 3 });
  restored.decisions.a = "reject";
  assert.equal(first.decisions.a, "accept");
  assert.equal(second.after, "Third");
});

test("locked records require an explicit unlock and unchanged content", () => {
  const locked = nextReview(undefined, "x", 0, { ...draft, locked: true }, 1);
  for (const change of [
    { locked: true },
    { locked: undefined },
    { locked: 0 },
    { title: "" },
    { before: "" },
    { after: "" },
    { note: "" },
    { decisions: { a: "accept" } },
    { decisions: { ...draft.decisions, c: "reject" } },
    { decisions: { a: "reject", b: "reject" } },
    { decisions: { a: "accept", c: "reject" } },
  ]) {
    assert.throws(() => nextReview(locked, "x", 1, { ...draft, ...change }, 2), /^Error: locked$/);
  }
  assert.throws(() => nextReview(locked, "x", 0, locked, 2), /^Error: conflict$/);
  const unlocked = nextReview(locked, "x", 1, { ...draft, decisions: { b: "reject", a: "accept" } }, 2);
  assert.deepEqual(unlocked, { ...locked, locked: false, version: 2, updatedAt: 2 });
  assert.equal(locked.locked, true);
});

test("a section explanation is versioned and cannot be overwritten during unlock", () => {
  const sections = { "line-1-1": "New meeting time" };
  const first = nextReview(undefined, "review", 0, { ...draft, sections, locked: true }, 1);
  sections["line-1-1"] = "edited";
  assert.equal(first.sections["line-1-1"], "New meeting time");
  assert.throws(() => nextReview(first, "review", 1, { ...draft, sections }, 2), /locked/);
  const unlocked = nextReview(first, "review", 1, { ...first, locked: false }, 2);
  assert.deepEqual(unlocked.sections, first.sections);
});
