import { compareLines } from "../text-review/line-review.ts";
import {
  checkRecoveryVersion,
  matchesTab,
  recoverySources,
  recoveryURL,
  restoreVersionRequest,
} from "./code-recovery.ts";
import assert from "node:assert/strict";
import test from "node:test";

const scope = { target: "t-1", project: "p-1" };
const id = `1234567890123456789-${"A".repeat(26)}`;
test("restore pins the selected version, current head and source without resubmitting content", () => {
  const head = id.replaceAll("A", "B");
  const version = {
    id,
    current_version_id: head,
    target_id: scope.target,
    project_id: scope.project,
    source_sha256: "a".repeat(64),
    original: "first",
    recovered: "second",
  };
  const input = restoreVersionRequest(scope, version, " historical revision ", "request-one");
  assert.deepEqual(input, {
    path: `/revlab/targets/t-1/code/recovery/${id}/restore`,
    body: {
      project_id: "p-1",
      expected_current_version_id: head,
      source_sha256: version.source_sha256,
      note: "historical revision",
      idempotency_key: "request-one",
    },
  });
  for (const change of [
    { project_id: "other" },
    { current_version_id: id },
    { source_sha256: "invalid" },
    { id: "../invalid" },
  ])
    assert.throws(() => restoreVersionRequest(scope, { ...version, ...change }, "note", "k"));
});
test("Reader picks only workspace files and real pseudocode, distinguishing equal keys", () => {
  const refs = recoverySources({
    files: [
      { kind: "archive", path: "demo.c" },
      { kind: "workspace", path: "demo.c" },
    ],
    symbols: [{ id: "summary" }, { id: "demo.c", has_pseudocode: true }],
  });
  assert.deepEqual(refs, [
    { kind: "workspace", key: "demo.c" },
    { kind: "symbol", key: "demo.c" },
  ]);
  assert.equal(matchesTab(refs[0], { kind: "archive", path: "demo.c" }), false);
  assert.equal(matchesTab(refs[1], { kind: "symbol", nodeId: "demo.c" }), true);
});
test("Every operation carries explicit scope and safely encoded source or version", () => {
  const base = "/revlab/targets/t-1/code/recovery";
  assert.equal(recoveryURL({ ...scope, project: "" }, "history"), `${base}?project_id=`);
  assert.equal(recoveryURL(scope, "history", undefined, id), `${base}?project_id=p-1&before=${id}`);
  assert.equal(
    recoveryURL(scope, "source", { kind: "symbol", key: "a+b#c" }),
    `${base}/source?project_id=p-1&kind=symbol&node_id=a%2Bb%23c`,
  );
  for (const route of ["preview", "save"])
    assert.equal(
      recoveryURL(scope, route, { kind: "workspace", key: "a/b &.c" }),
      `${base}${route === "preview" ? "/preview" : ""}?project_id=p-1&kind=workspace&path=a%2Fb+%26.c`,
    );
  assert.equal(recoveryURL(scope, "export", undefined, id), `${base}/${id}/export?project_id=p-1`);
  assert.throws(() => recoveryURL(scope, "version", undefined, ".."));
});
test("Version scope guards and line comparison retain original and complete recovered text", () => {
  const v = {
    id,
    target_id: "t-1",
    project_id: "p-1",
    original: "v = 1;\r\n// v\r\n",
    recovered: "count = 1;\r\n// v\r\n",
  };
  assert.equal(checkRecoveryVersion(scope, v, id), v);
  assert.throws(() => checkRecoveryVersion({ ...scope, project: "" }, v));
  assert.throws(() => checkRecoveryVersion(scope, v, "different"));
  const chunks = compareLines(v.original, v.recovered);
  assert.equal(chunks.filter((c) => c.changed).length, 1);
  assert.equal(chunks.map((c) => c.before).join(""), v.original);
  assert.equal(chunks.map((c) => c.after).join(""), v.recovered);
});
