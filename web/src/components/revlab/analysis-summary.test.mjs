import test from "node:test";
import assert from "node:assert/strict";
import { analysisScopeQuery, validAnalysisSummary, analysisScopeKey } from "./analysis-summary.ts";
test("feature scope never falls back to all nodes; full scope does not inherit a stale line", () => {
  assert.equal(analysisScopeQuery("feature", "p", ""), null);
  assert.equal(analysisScopeQuery("full", "p", "line"), "mode=full&project_id=p");
  assert.equal(new URLSearchParams(analysisScopeQuery("feature", "p", "a&b")).get("line_id"), "a&b");
  assert.notEqual(analysisScopeKey("a", "b"), analysisScopeKey("b", "a"));
});
test("late or incomplete summaries cannot be shown as the active scope", () => {
  const valid = {
    target_id: "t",
    project_id: "p",
    mode: "feature",
    line_id: "l",
    counts: { reviewed: 0, unreviewed: 0, hypotheses: 0, conflicts: 0, todos: 0 },
    conclusions: [],
    tasks: [],
    scope_node_ids: [],
    warnings: [],
  };
  assert.equal(validAnalysisSummary(valid, "t", "feature", "p", "l"), true);
  for (const bad of [
    { ...valid, project_id: "else" },
    { ...valid, line_id: "old" },
    { ...valid, counts: {} },
    { ...valid, mode: "full" },
  ])
    assert.equal(validAnalysisSummary(bad, "t", "feature", "p", "l"), false);
});
