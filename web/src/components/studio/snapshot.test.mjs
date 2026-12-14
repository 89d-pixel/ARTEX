import { decodeSnapshot, encodeSnapshot } from "./snapshot.ts";
import assert from "node:assert/strict";
import test from "node:test";

function project() {
  const entries = ["fact", "hypothesis", "conflict", "todo", "checkpoint"].map((kind, index) => ({
    id: `entry-${index}`,
    title: index === 0 ? "" : `  ${kind}  `,
    body: '第一行\r\n\t第二行\n\u0000"\\  ',
    source: index === 0 ? "" : "  notebook #1  ",
    kind,
    createdAt: index === 0 ? "2024-02-29T00:01:02.123456+08:00" : "2025-01-01T23:59:59Z",
  }));
  return {
    id: "project",
    title: "  研究笔记  ",
    lines: [
      { id: "first", title: "A", entries },
      { id: "second", title: "B", entries: [] },
    ],
  };
}

function rows(p) {
  return [p, ...p.lines.flatMap((line) => [line, ...line.entries])];
}

function archive(p) {
  return JSON.stringify({ version: 1, project: p });
}

test("exports one unlinked project without changing it; each import gets disjoint IDs", () => {
  const original = { ...project(), targetId: "local-only" };
  const raw = encodeSnapshot(original);
  assert.deepEqual(original, { ...project(), targetId: "local-only" });
  assert.deepEqual(JSON.parse(raw), { version: 1, project: project() });

  const seen = new Set(rows(original).map((row) => row.id));
  for (let i = 0; i < 2; i++) {
    const copy = decodeSnapshot(raw);
    const expected = project();
    const originals = rows(expected);
    rows(copy).forEach((row, index) => {
      assert.equal(typeof row.id, "string");
      assert.ok(row.id.trim() && !seen.has(row.id));
      seen.add(row.id);
      originals[index].id = row.id;
    });
    assert.deepEqual(copy, expected);
  }
});

test("preserves empty collections and treats prototype names in IDs as data", () => {
  const empty = { id: "__proto__", title: "", lines: [] };
  const restored = decodeSnapshot(encodeSnapshot(empty));
  assert.notEqual(restored.id, empty.id);
  assert.deepEqual(restored, { ...empty, id: restored.id });
});

test("rejects malformed JSON, invalid envelopes, unsupported versions and local links", () => {
  assert.throws(() => decodeSnapshot("{"), SyntaxError);
  for (const value of [
    null,
    [],
    project(),
    {},
    { version: "1", project: project() },
    { version: 2, project: project() },
    { version: 1, projects: [project()] },
    { version: 1, project: project(), extra: true },
    { version: 1, project: [project()] },
    { version: 1, project: { ...project(), targetId: "local-only" } },
  ]) {
    assert.throws(() => decodeSnapshot(JSON.stringify(value)), TypeError);
  }
  assert.throws(() => decodeSnapshot({}), TypeError);
  assert.throws(() => encodeSnapshot({ ...project(), targetId: 1 }), TypeError);
});

test("both directions reject invalid fields, unknown keys and duplicate or blank IDs", () => {
  for (const change of [
    (p) => {
      p.lines = {};
    },
    (p) => {
      p.title = null;
    },
    (p) => {
      p.other = true;
    },
    (p) => {
      p.lines[0] = null;
    },
    (_, line) => {
      line.entries = "";
    },
    (_, line) => {
      line.constructor = {};
    },
    (_, line) => {
      line.entries.push([]);
    },
    (_, line) => {
      line.id = " \t";
    },
    (p, line) => {
      line.id = p.lines[1].id;
    },
    (p, _, entry) => {
      entry.id = p.id;
    },
    (p, _, entry) => {
      p.lines[1].entries.push({ ...entry });
    },
    (_, __, entry) => {
      delete entry.source;
    },
    (_, __, entry) => {
      entry.kind = "other";
    },
    (_, __, entry) => {
      entry.body = 0;
    },
    (_, __, entry) => {
      entry.targetId = "not allowed";
    },
    (_, __, entry) => {
      Object.defineProperty(entry, "__proto__", { value: {}, enumerable: true });
    },
  ]) {
    const p = project();
    change(p, p.lines[0], p.lines[0].entries[0]);
    assert.throws(() => encodeSnapshot(p), TypeError, String(change));
    assert.throws(() => decodeSnapshot(archive(p)), TypeError, String(change));
  }
});

test("rejects inherited fields, getters and non-data array properties on export", () => {
  const p = project();
  assert.throws(() => encodeSnapshot(Object.create(p)), TypeError);
  Object.defineProperty(p, "title", { get: () => assert.fail("getter must not run") });
  assert.throws(() => encodeSnapshot(p), TypeError);
  const other = project();
  other.lines.extra = "unused";
  assert.throws(() => encodeSnapshot(other), TypeError);
  assert.throws(() => encodeSnapshot({ ...project(), lines: new Array(1) }), TypeError);
});

test("rejects impossible dates, rollover times and missing or invalid offsets", () => {
  for (const value of [
    "2023-02-29T12:00:00Z",
    "2024-04-31T12:00:00Z",
    "2024-01-01T24:00:00Z",
    "2024-01-01T12:00:00+24:00",
    "2024-01-01T12:00:00",
    "2024-01-01",
    "invalid",
    0,
  ]) {
    const p = project();
    p.lines[0].entries[0].createdAt = value;
    assert.throws(() => encodeSnapshot(p), TypeError);
    assert.throws(() => decodeSnapshot(archive(p)), TypeError);
  }
});

test("the 2 MiB UTF-8 limit is inclusive and covers the full JSON in both directions", () => {
  const p = project();
  const limit = 2 * 1024 * 1024;
  p.title += "a".repeat(limit - Buffer.byteLength(encodeSnapshot(p)));
  const raw = encodeSnapshot(p);
  assert.equal(Buffer.byteLength(raw), limit);
  assert.equal(decodeSnapshot(raw).title, p.title);
  assert.throws(() => decodeSnapshot(raw + " "), RangeError);
  p.title += "a";
  assert.throws(() => encodeSnapshot(p), RangeError);
});
