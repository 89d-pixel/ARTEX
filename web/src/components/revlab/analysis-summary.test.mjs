import { taskState } from "./analysis-summary.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("pause overrides stale flags; queue and UI checks do not imply execution or results", () => {
  assert.equal(taskState({ status: "running", queued: true, paused: true }), "paused");
  assert.equal(taskState({ status: "created", queued: true }), "queued");
  assert.equal(taskState({ status: " RUNNING " }), "running");
  assert.equal(taskState({}), "unknown");
  const todos = {
    state: "partial",
    tasks: [],
    last_result_at: null,
    counts: { todos: 2, reviewed: 0, unreviewed: 0, hypotheses: 0, conflicts: 0 },
  };
  assert.equal(displayAnalysisState(todos), "pending_checks");
  for (const state of ["paused", "blocked", "failed", "running"]) {
    assert.equal(displayAnalysisState({ ...todos, state, tasks: [{ status: state }] }), state);
  }
});

import {
  analysisScopeKey,
  analysisScopeQuery,
  displayAnalysisState,
  validAnalysisSummary,
  visibleResearchTasks,
} from "./analysis-summary.ts";

test("sample activity, line tasks and two pending UI choices stay separate", () => {
  const task = {
    id: "7",
    name: "sample",
    status: "created",
    analysis_mode: "full",
    research_line_id: "",
    updated_at: "2026-12-14T02:17:52+08:00",
    last_result_at: null,
  };
  const base = {
    target_id: "apk",
    project_id: "",
    line_id: "",
    mode: "full",
    question: "",
    state: "unknown",
    counts: { reviewed: 0, unreviewed: 0, hypotheses: 0, conflicts: 0, todos: 2 },
    pending_checks: ["驱动加载", "模拟器纯C加载"].map((title, i) => ({ id: `todo-${i}`, line_id: "main", title })),
    tasks: [task, { ...task, id: "8", analysis_mode: "feature", research_line_id: "other" }],
    conclusions: [],
    scope_node_ids: [],
    warnings: [],
    last_result_at: null,
  };
  assert.ok(validAnalysisSummary(base, "apk", "full"));
  assert.equal(validAnalysisSummary(base, "apk", "full", "project"), false);
  assert.deepEqual(visibleResearchTasks(base, "main"), [task]);
  assert.equal(displayAnalysisState(base), "created");
  assert.equal(
    displayAnalysisState({ ...base, state: "not_started", tasks: [{ ...task, status: "queued" }] }),
    "queued",
  );
  for (const bad of [
    { tasks: [task, task] },
    { tasks: [{ ...task, research_line_id: "main" }] },
    { pending_checks: [base.pending_checks[0], base.pending_checks[0]] },
    { pending_checks: [] },
    { pending_checks: [null, null] },
    { state: "reviewed" },
  ])
    assert.equal(validAnalysisSummary({ ...base, ...bad }, "apk", "full"), false);
  const feature = { ...base, mode: "feature", line_id: "main", tasks: [] };
  assert.ok(validAnalysisSummary(feature, "apk", "feature", "", "main"));
  assert.equal(validAnalysisSummary({ ...feature, tasks: [task] }, "apk", "feature", "", "main"), false);
  assert.equal(
    validAnalysisSummary(
      { ...feature, pending_checks: base.pending_checks.map((item) => ({ ...item, line_id: "other" })) },
      "apk",
      "feature",
      "",
      "main",
    ),
    false,
  );
});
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
    question: "",
    state: "not_started",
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

test("a reviewed result requires a current reference and a consistent ledger", () => {
  const conclusion = {
    id: "row",
    title: "Decision",
    body: "",
    ledger_status: "reviewed",
    node_ids: ["n"],
    updated_at: null,
  };
  const counts = { reviewed: 2, unreviewed: 0, hypotheses: 0, conflicts: 0, todos: 0 };
  const base = {
    target_id: "t",
    mode: "full",
    line_id: "",
    question: "Test?",
    state: "reviewed",
    counts,
    conclusions: [conclusion, { ...conclusion, id: "row-two" }],
    tasks: [],
    scope_node_ids: ["n"],
    warnings: [],
  };
  assert.ok(validAnalysisSummary(base, "t", "full"));
  const oneRow = { ...base, conclusions: [conclusion], counts: { ...counts, reviewed: 1 } };
  assert.equal(validAnalysisSummary(oneRow, "t", "full"), false);
  assert.ok(validAnalysisSummary({ ...oneRow, mode: "feature", line_id: "l" }, "t", "feature", undefined, "l"));
  for (const key of ["todos", "hypotheses", "unreviewed", "conflicts"]) {
    assert.equal(validAnalysisSummary({ ...base, counts: { ...counts, [key]: 1 } }, "t", "full"), false);
  }
  assert.equal(validAnalysisSummary({ ...base, conclusions: [conclusion, conclusion] }, "t", "full"), false);
  assert.equal(
    validAnalysisSummary({ ...base, state: "partial", counts: { ...counts, unreviewed: 1 } }, "t", "full"),
    true,
  );
  for (const fields of [
    { line_id: "old" },
    { conclusions: [null] },
    { tasks: [null] },
    { warnings: [{}] },
    { last_result_at: "invalid" },
    { counts: { ...counts, conflicts: 1 } },
    { conclusions: [{ ...conclusion, node_ids: [] }] },
    { scope_node_ids: ["elsewhere"] },
    { state: "not-a-state" },
    { counts: { ...counts, reviewed: 3 } },
  ]) {
    assert.equal(validAnalysisSummary({ ...base, ...fields }, "t", "full"), false, JSON.stringify(fields));
  }
  assert.equal(validAnalysisSummary({ ...base, mode: "feature" }, "t", "feature"), false);
});
