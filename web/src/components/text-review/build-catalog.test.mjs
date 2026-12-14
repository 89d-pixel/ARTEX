import { diffBuildCatalog, exampleCatalog, parseBuildCatalog } from "./build-catalog.ts";
import assert from "node:assert/strict";
import test from "node:test";

const copy = () => structuredClone(exampleCatalog);
const parse = (value) => parseBuildCatalog(JSON.stringify(value));

test("the two book club features round-trip with optional digest and empty or verbatim source", () => {
  assert.equal(exampleCatalog.features.length, 2);
  assert.deepEqual(parse(exampleCatalog), exampleCatalog);
  const input = copy();
  input.sha256 = "aB09".repeat(16);
  input.features[0].source = "";
  input.features[1].source = "  Chapter 3\r\nChapter 4\n";
  assert.deepEqual(parse(input), input);
});

test("reject malformed JSON, non-objects, unexpected fields and invalid arrays", () => {
  for (const text of [null, "", "{", "null", "1", "[]", "{} {}", '{"__proto__":{}}']) {
    assert.throws(() => parseBuildCatalog(text));
  }
  for (const patch of [{ extra: true }, { modules: {} }, { features: [null] }, { modules: [[]] }]) {
    assert.throws(() => parse({ ...exampleCatalog, ...patch }));
  }
  const input = copy();
  input.features[1].extra = "unknown";
  assert.throws(() => parse(input), /unknown field/);
});

test("each required field must be present and typed, even when empty source is allowed", () => {
  for (const select of [(c) => c, (c) => c.modules[0], (c) => c.features[0]]) {
    for (const [key, value] of Object.entries(select(exampleCatalog))) {
      const invalid = [undefined, null, 123, false, {}];
      if (key !== "source" && typeof value === "string") invalid.push("", " \t ");
      for (const bad of invalid) {
        const input = copy();
        select(input)[key] = bad;
        assert.throws(() => parse(input), new RegExp(key));
      }
    }
  }
});

test("reject invalid hashes, identifiers and embedded NUL", () => {
  for (const sha256 of [null, 0, "", "a".repeat(63), "b".repeat(65), "g".repeat(64), ["a".repeat(64)]]) {
    assert.throws(() => parse({ ...exampleCatalog, sha256 }), /sha256/);
  }
  for (const appId of [" club", "book club", "club/one", "club\n", "a".repeat(257)]) {
    assert.throws(() => parse({ ...exampleCatalog, appId }), /appId/);
  }
  const input = copy();
  input.features[0].source = "a\0b";
  assert.throws(() => parse(input), /source/);
});

test("reject duplicate ids, repeated references, malformed references and dangling references", () => {
  for (const key of ["modules", "features"]) {
    const input = copy();
    input[key].push(input[key][0]);
    assert.throws(() => parse(input), /duplicate id/);
  }
  for (const refs of [["calendar", "calendar"], ["missing"], [""], [null], [1], ["constructor"], ["__proto__"]]) {
    const input = copy();
    input.features[0].moduleIds = refs;
    assert.throws(() => parse(input), /moduleIds/);
  }
});

test("enforce raw input, list and field limits without truncation", () => {
  const text = JSON.stringify(exampleCatalog).padEnd(1_048_576);
  assert.deepEqual(parseBuildCatalog(text), exampleCatalog);
  assert.throws(() => parseBuildCatalog(`${text} `), /too large/);
  for (const key of ["modules", "features"]) {
    assert.throws(() => parse({ ...exampleCatalog, [key]: Array(1001).fill(null) }), /at most/);
  }
  const input = copy();
  input.features[0].source = "x".repeat(200_000);
  assert.deepEqual(parse(input), input);
  input.features[0].source += "x";
  assert.throws(() => parse(input), /source/);
  input.features[0].source = "";
  input.features[0].moduleIds = Array(129).fill("calendar");
  assert.throws(() => parse(input), /at most/);
});

test("classify all four groups by feature id, including a rename as removal plus addition", () => {
  const before = copy();
  before.features.push({ ...before.features[0], id: "old" });
  const after = structuredClone(before);
  after.features[2].id = "new";
  after.features[0].source = "";
  assert.deepEqual(diffBuildCatalog(before, after), {
    added: ["new"],
    removed: ["old"],
    changed: ["next-meeting"],
    unchanged: ["reading-plan"],
  });
});

test("ignore build metadata, order and unrelated modules without modifying inputs", () => {
  const before = copy();
  const after = copy();
  after.version = "2";
  after.sha256 = "a".repeat(64);
  after.modules.reverse();
  after.modules.push({ ...after.modules[0], id: "unused" });
  after.features[1].moduleIds.reverse();
  after.features.reverse();
  const snapshot = structuredClone(after);
  assert.deepEqual(diffBuildCatalog(before, after), {
    added: [],
    removed: [],
    changed: [],
    unchanged: ["reading-plan", "next-meeting"],
  });
  assert.deepEqual(before, exampleCatalog);
  assert.deepEqual(after, snapshot);
});

test("track each feature field and the reference set independently", () => {
  for (const patch of [{ title: "New" }, { question: "Where?" }, { source: "Soon" }, { moduleIds: ["books"] }]) {
    const after = copy();
    Object.assign(after.features[0], patch);
    assert.deepEqual(diffBuildCatalog(exampleCatalog, after).changed, ["next-meeting"]);
  }
});

test("module edits affect exactly the features referencing that module", () => {
  const after = copy();
  after.modules[1].title = "Book selection";
  assert.deepEqual(diffBuildCatalog(exampleCatalog, after).changed, ["reading-plan"]);
  const shared = copy();
  shared.modules[0].description = "Weekly schedule";
  assert.deepEqual(diffBuildCatalog(exampleCatalog, shared).changed, ["next-meeting", "reading-plan"]);
});

test("refuse comparison across applications", () => {
  assert.throws(() => diffBuildCatalog(exampleCatalog, { ...exampleCatalog, appId: "org.example.other" }), /appId/);
});
