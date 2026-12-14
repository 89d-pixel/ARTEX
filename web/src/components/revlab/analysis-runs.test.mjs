import {
  actionRequest,
  actionsFor,
  canStart,
  editDraft,
  editRuntime,
  matchesIntent,
  readPostedRun,
  readRuns,
  runScope,
  runtimeDraft,
  stageReason,
  startRequest,
} from "./analysis-runs.ts";
import assert from "node:assert/strict";
import test from "node:test";

const line = { id: "line&1", target_id: "test/target", project_id: "P+1" };
const input = { targetId: line.target_id, projectId: line.project_id, mode: "feature", lineId: line.id, lines: [line] };
const feature = runScope(input);
const full = runScope({ ...input, mode: "full" });
const draft = { goal: "  Record sample structure  ", strategy: "static" };
const stages = ["inventory", "static", "semantic", "dynamic", "report"].map((id) => ({
  id,
  status: "pending",
  reason: "",
}));
const run = {
  id: "example/1",
  target_id: line.target_id,
  project_id: line.project_id,
  analysis_mode: "feature",
  research_line_id: line.id,
  goal: draft.goal.trim(),
  strategy: draft.strategy,
  state: "queued",
  task_id: "task/1",
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:01Z",
  stages,
};

test("list and start isolate the actual line, project and target; full never inherits the selected line", () => {
  const path = "/revlab/targets/test%2Ftarget/analysis-runs";
  assert.equal(feature.listPath, `${path}?project_id=P%2B1&mode=feature&line_id=line%261`);
  assert.equal(full.listPath, `${path}?project_id=P%2B1&mode=full`);
  assert.deepEqual(
    startRequest(feature, [], draft, () => "k"),
    {
      path,
      body: {
        project_id: "P+1",
        analysis_mode: "feature",
        research_line_id: "line&1",
        goal: run.goal,
        strategy: "static",
        idempotency_key: "k",
      },
    },
  );
  assert.deepEqual(startRequest(full, [], { ...draft, strategy: "auto" }, () => "k").body, {
    project_id: "P+1",
    analysis_mode: "full",
    goal: run.goal,
    strategy: "auto",
    idempotency_key: "k",
  });
  assert.deepEqual(runScope({ ...input, mode: "full", projectId: undefined }).body, {
    project_id: "",
    analysis_mode: "full",
  });
  for (const change of [
    { lineId: " " },
    { lineId: "unknown" },
    { lines: [] },
    { targetId: "other" },
    { projectId: "other" },
  ]) {
    assert.equal(runScope({ ...input, ...change }), null);
  }
});

const binding = { host_id: "local", device_id: "simulator", package: "sample.local", branch: "test", consent: true };

test("start consent is explicit, scoped, and invalidates the retry key on edit", () => {
  const auto = { ...draft, strategy: "auto", runtime: binding, key: "retry" };
  const post = startRequest(feature, [], auto, assert.fail);
  assert.deepEqual(post.body.runtime, binding);
  assert.equal(post.body.idempotency_key, "retry");
  assert.equal(startRequest(feature, [], { ...draft, runtime: binding }, () => "static").body.runtime, undefined);
  assert.equal(editDraft(auto, { strategy: "static" }).runtime, undefined);
  assert.equal(runtimeDraft(binding).consent, false);
  for (const field of ["host_id", "device_id", "package", "branch"]) {
    const runtime = editRuntime(binding, { [field]: "changed", consent: true });
    assert.equal(runtime.consent, false);
    const edited = editDraft(auto, { runtime });
    assert.equal(edited.key, undefined);
    assert.equal(startRequest(feature, [], edited, () => "new").body.runtime, undefined);
    assert.equal(startRequest(feature, [], { ...auto, runtime: { ...binding, [field]: " " } }, assert.fail), null);
  }
  const response = { ...run, goal: draft.goal.trim(), strategy: "auto", runtime: binding };
  assert.deepEqual(readPostedRun({ run: response }, feature, post), response);
  for (const runtime of [undefined, { ...binding, consent: false }, { ...binding, branch: "wrong" }]) {
    assert.equal(readPostedRun({ run: { ...response, runtime } }, feature, post), null);
  }
  assert.equal(readRuns({ runs: [{ ...response, runtime: { ...binding, consent: "true" } }] }, feature), null);
});

test("only an explicitly authorized auto resume carries a new device binding", () => {
  const waiting = { ...run, strategy: "auto", state: "waiting", runtime: binding };
  const updated = { ...binding, branch: "second" };
  const post = actionRequest(feature, waiting, "resume", updated);
  assert.deepEqual(post.body, { ...feature.body, runtime: updated });
  assert.equal(readPostedRun({ run: waiting }, feature, post), null);
  const resumed = { ...waiting, state: "running", runtime: updated };
  assert.deepEqual(readPostedRun({ run: resumed }, feature, post), resumed);
  for (const action of ["cancel", "pause"])
    assert.deepEqual(actionRequest(feature, waiting, action, updated).body, feature.body);
  for (const runtime of [undefined, runtimeDraft(updated)])
    assert.deepEqual(actionRequest(feature, waiting, "resume", runtime).body, feature.body);
  assert.deepEqual(actionRequest(feature, { ...waiting, strategy: "static" }, "resume", binding).body, feature.body);
});

test("start requires confirmed history and a goal; active runs block even behind a newer terminal run", () => {
  assert.equal(startRequest(feature, null, draft, assert.fail), null);
  assert.equal(startRequest(feature, [], { ...draft, goal: " \n " }, assert.fail), null);
  const done = { ...run, id: "other", state: "completed", created_at: "2026-02-01T00:00:00Z" };
  for (const state of ["running", "queued", "paused", "waiting"]) {
    const list = readRuns({ runs: [done, { ...run, state }] }, feature);
    assert.equal(list[0].id, run.id);
    assert.equal(startRequest(feature, list, draft, assert.fail), null);
  }
  for (const state of ["completed", "failed", "cancelled"]) {
    assert.equal(canStart([{ ...run, state }], run.goal), true);
    assert.deepEqual(actionsFor(state), []);
  }
});

test("retry keeps the key; changing goal or strategy invalidates it even after undo", () => {
  const first = startRequest(feature, [], draft, () => "original");
  const retry = { ...draft, key: first.body.idempotency_key };
  assert.deepEqual(startRequest(feature, [], retry, assert.fail), first);
  for (const change of [{ goal: "Different" }, { strategy: "auto" }]) {
    const changed = editDraft(retry, change);
    assert.equal(startRequest(feature, [], changed, () => "new").body.idempotency_key, "new");
    assert.equal(editDraft(changed, draft).key, undefined);
  }
  assert.deepEqual(readPostedRun({ run }, feature, first), run);
  for (const change of [{ goal: "other" }, { strategy: "auto" }, { target_id: "other" }]) {
    assert.equal(readPostedRun({ run: { ...run, ...change } }, feature, first), null);
  }
});

test("commands use only the selected scope and run ID and trust the returned state", () => {
  for (const [state, action] of [
    ["running", "pause"],
    ["paused", "resume"],
    ["waiting", "resume"],
    ["waiting", "cancel"],
  ]) {
    const request = actionRequest(feature, { ...run, state }, action);
    assert.equal(request.path, `/revlab/targets/test%2Ftarget/analysis-runs/example%2F1/${action}`);
    assert.deepEqual(request.body, { project_id: "P+1", analysis_mode: "feature", research_line_id: "line&1" });
    assert.equal(readPostedRun({ run }, feature, request).state, "queued");
    assert.equal(readPostedRun({ run: { ...run, id: "other" } }, feature, request), null);
  }
  assert.equal(actionRequest(full, run, "cancel"), null);
  assert.equal(actionRequest(feature, { ...run, state: "completed" }, "cancel"), null);
  assert.equal(actionRequest(feature, run, "resume"), null);
  assert.deepEqual(actionsFor("waiting"), ["resume", "pause", "cancel"]);
  const sample = { ...run, analysis_mode: "full", research_line_id: "" };
  assert.deepEqual(actionRequest(full, sample, "cancel").body, { project_id: "P+1", analysis_mode: "full" });
});

test("static summaries and drafts never imply reviewed runtime evidence", () => {
  const english = (key) => key;
  assert.equal(
    stageReason("read_only_evidence_summary", english),
    "The model is summarizing static evidence without using tools.",
  );
  assert.equal(
    stageReason("unreviewed_draft_recorded", english),
    "Static evidence summary saved as a draft. Review pending.",
  );
  assert.equal(stageReason("reviewed_runtime_evidence", english), "Runtime evidence has been reviewed.");
  const reasons = [
    "runtime_evidence_and_approval_required",
    "device_binding_unavailable",
    "device_required",
    "runtime_host_required",
  ];
  for (const reason of reasons) {
    const waiting = {
      ...run,
      state: "waiting",
      stages: stages.map((stage) => {
        if (stage.id === "semantic") return { ...stage, status: "completed", reason: "unreviewed_draft_recorded" };
        if (stage.id === "dynamic") return { ...stage, status: "waiting", reason };
        return stage;
      }),
      strategy: "auto",
    };
    assert.deepEqual(readRuns({ runs: [waiting] }, feature), [waiting]);
    assert.match(stageReason(reason, english), /^Waiting for runtime evidence/);
  }
});

test("provider, input and record errors have distinct messages", () => {
  const reasons = [
    "provider_unavailable",
    "provider_egress_blocked",
    "provider_request_failed",
    "invalid_semantic_response",
    "input_budget_exceeded",
    "static_graph_unavailable",
    "static_baseline_empty",
    "ledger_unavailable",
    "draft_binding_conflict",
    "project_unavailable",
    "task_binding_conflict",
    "invalid_task_id",
    "task_not_reserved",
    "task_finalization_pending",
  ];
  const labels = reasons.map((reason) => stageReason(reason, (key) => "localized: " + key));
  for (const label of labels) assert.match(label, /^localized: /);
  assert.equal(new Set(labels).size, reasons.length);
  assert.match(
    stageReason("provider_egress_blocked", (key) => key),
    /Outbound policy blocked/,
  );
});

test("reasons are localized only for recognized server codes", () => {
  const translation = (key) => `translated: ${key}`;
  for (const reason of [
    "restart_resume_required",
    "task_identity_unverified",
    "task_finished_pending_evidence_review",
    "task_status_unknown",
  ]) {
    assert.match(stageReason(reason, translation), /^translated: /);
  }
  for (const reason of ["", "new_reason: evidence #2", "toString"])
    assert.equal(stageReason(reason, assert.fail), reason);
});

test("legacy dialog handoff must match the full scope before prefilling", () => {
  assert.equal(matchesIntent(feature, input), true);
  assert.equal(matchesIntent(full, input), false);
  for (const change of [{ targetId: "other" }, { projectId: "other" }, { lineId: "other" }, { mode: "full" }]) {
    assert.equal(matchesIntent(feature, { ...input, ...change }), false);
  }
});

test("no synthetic zero, status or reason; invalid responses do not become empty history", () => {
  const waiting = {
    ...run,
    state: "waiting",
    stages: stages.map((s) =>
      s.id === "dynamic" ? { ...s, status: "waiting", reason: "Review pending", evidence_count: 0 } : s,
    ),
  };
  assert.deepEqual(readRuns({ runs: [waiting] }, feature), [waiting]);
  assert.deepEqual(readRuns({ runs: [] }, feature), []);
  for (const data of [null, {}, { runs: null }, { runs: [run, run] }, { runs: [null] }])
    assert.equal(readRuns(data, feature), null);
  for (const change of [
    { target_id: "other" },
    { project_id: "other" },
    { analysis_mode: "full" },
    { research_line_id: "other" },
    { task_id: 123 },
    { updated_at: "invalid" },
    { state: "done" },
    { stages: stages.slice(1) },
    ...[{ id: "static" }, { status: "done" }, { reason: null }, { evidence_count: -1 }, { evidence_count: 0.5 }].map(
      (stage) => ({ stages: [{ ...stages[0], ...stage }, ...stages.slice(1)] }),
    ),
  ]) {
    assert.equal(readRuns({ runs: [run, { ...run, id: "other", ...change }] }, feature), null);
  }
});
