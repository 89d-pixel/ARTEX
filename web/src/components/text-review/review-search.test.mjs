import assert from "node:assert/strict";
import test from "node:test";
import { pageText, searchReviews } from "./review-search.ts";

const doc = (fields = {}) => ({ id: "a", title: "", before: "", after: "", note: "", ...fields });

test("literal metacharacters, repeated hits and all four fields", () => {
  const query = "A.*[x](";
  const input = Object.freeze(doc({ title: query, before: "a.*[X]( a.*[x](", after: query, note: query }));
  const result = searchReviews(Object.freeze([input]), query);
  assert.deepEqual(
    result.hits.map((h) => [h.side, h.column]),
    [
      ["title", 1],
      ["before", 1],
      ["before", 9],
      ["after", 1],
      ["note", 1],
    ],
  );
  assert.equal(result.truncated, false);
  assert.equal(searchReviews([doc({ note: "anything" })], ".*").hits.length, 0);
});

test("CRLF, Unicode case, astral columns and original excerpts", () => {
  const before = "one\r\n\r\nİ😀中ÉΣ\rÉς\u2028éσ\u2029ÉΣ";
  const { hits } = searchReviews([doc({ before })], "éσ");
  assert.deepEqual(hits[0], { id: "a", side: "before", line: 3, column: 4, excerpt: "İ😀中ÉΣ" });
  assert.deepEqual(
    hits.slice(1).map((h) => [h.line, h.column]),
    [
      [4, 1],
      [5, 1],
      [6, 1],
    ],
  );
});

test("multiline literal, prefix fallback and non-overlapping matches", () => {
  const docs = [doc({ after: "aaab\r\nXaaab\r\nx" })];
  assert.deepEqual(
    searchReviews(docs, "aab\r\nx").hits.map((h) => [h.line, h.column]),
    [
      [1, 2],
      [2, 3],
    ],
  );
  assert.equal(searchReviews(docs, "b\nx").hits.length, 0);
  assert.deepEqual(
    searchReviews([doc({ note: "aaaaa" })], "aa").hits.map((h) => h.column),
    [1, 3],
  );
});

test("empty input, literal spaces, zero limit and exact limit", () => {
  const docs = [doc({ note: " x" })];
  const empty = { hits: [], truncated: false };
  assert.deepEqual(searchReviews([], "x"), empty);
  assert.deepEqual(searchReviews(docs, ""), empty);
  assert.deepEqual(searchReviews(docs, "absent", 0), empty);
  assert.deepEqual(searchReviews(docs, "x", 0), { hits: [], truncated: true });
  assert.equal(searchReviews(docs, " ", 1).hits.length, 1);
  assert.equal(searchReviews(docs, "x", 1).truncated, false);
});

test("601 documents, global limit and late matches", () => {
  const docs = Array.from({ length: 601 }, (_, i) => doc({ id: String(i), title: `file ${i}` }));
  const result = searchReviews(docs, "FILE");
  assert.equal(result.hits.length, 100);
  assert.equal(result.hits[99].id, "99");
  assert.equal(result.truncated, true);
  assert.equal(searchReviews(docs, "file", 601).truncated, false);
  assert.equal(searchReviews(docs, "file 600").hits[0].id, "600");
});

test("longer than 256 KiB, bounded preview with complete surrogate pairs", () => {
  const before = "a".repeat(300_000) + "😀" + "b".repeat(59) + "Z" + "c".repeat(118) + "😀!";
  const [hit] = searchReviews([doc({ before })], "z").hits;
  assert.equal(hit.column, 300_061);
  assert.equal(hit.excerpt, "😀" + "b".repeat(59) + "Z" + "c".repeat(118) + "😀");
});

test("empty text, page clamping and trailing blank line", () => {
  assert.deepEqual(pageText("", 9), { content: "", startLine: 1, totalLines: 1, pages: 1, page: 1 });
  assert.deepEqual(pageText("a\r\nb\n", 99, 2), { content: "", startLine: 3, totalLines: 3, pages: 2, page: 2 });
  assert.equal(pageText("a\nb", -1, 1).content, "a\n");
  assert.equal(pageText("a\nb", NaN, 0).content, "a\nb");
  assert.equal(pageText("a\nb", 1, 2).pages, 1);
});

test("mixed line endings round-trip without normalization", () => {
  const text = "a\r\n\n😀\r文\u2028b\u2029c";
  const parts = [1, 2, 3].map((n) => pageText(text, n, 2));
  assert.deepEqual(
    parts.map((p) => p.content),
    ["a\r\n\n", "😀\r文\u2028", "b\u2029c"],
  );
  assert.equal(parts.map((p) => p.content).join(""), text);
  assert.equal(pageText(text, 10, 2).page, 3);
  assert.equal(pageText(text, 10, 2).content, parts[2].content);
});

test("large multiline search jumps to the correct default 300-line page", () => {
  const after = "a".repeat(900).concat("\r\n").repeat(600) + "target";
  const [hit] = searchReviews([doc({ after })], "target").hits;
  assert.equal(hit.line, 601);
  assert.deepEqual(pageText(after, Math.ceil(hit.line / 300)), {
    content: "target",
    startLine: 601,
    totalLines: 601,
    pages: 3,
    page: 3,
  });
});
