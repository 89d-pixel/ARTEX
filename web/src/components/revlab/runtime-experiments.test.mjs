import {
  fixtureState,
  RuntimeResponseGate,
  readRuntimeExperiment,
  runtimeCanExecute,
  runtimeControlBody,
  runtimeExperimentPath,
} from "./runtime-experiments.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("fixture phase gates and review conflicts do not conflate human and automated verdicts", () => {
  assert.equal(fixtureState(e).missing, true);
  assert.equal(fixtureState({ ...e, manual_takeover: true, test_active: "test" }).canStart, false);
  assert.equal(fixtureState({ ...e, verification: "verified", automated_verdict: "failed" }).conflict, true);
  assert.equal(fixtureState({ ...e, verification: "rejected", automated_verdict: "passed" }).conflict, true);
  assert.equal(fixtureState({ ...e, verification: "verified", automated_verdict: "failed" }).failed, true);
  assert.equal(fixtureState({ ...e, recovery: "failed", restorations: [{ snapshot_id: "new" }] }).recoveryFailed, true);
  assert.equal(fixtureState({ ...e, execution_id: "ex", restorations: [{ snapshot_id: "new" }] }).phase, "recovery");
  assert.equal(readRuntimeExperiment({ ...e, evidence: [{ experiment_id: "another" }] }, run), null);
});

const run = { id: "r", target_id: "t", project_id: "p", task_id: "101" };
const e = {
  schema_version: 1,
  id: "experiment-one",
  revision: 2,
  scope: {
    target_id: "t",
    project_id: "p",
    run_id: "r",
    task_id: "101",
    host_id: "h",
    device_id: "d",
    package: "io.fixture",
    branch: "b",
    target_sha256: "a".repeat(64),
  },
  kind: "return_override",
  enabled: true,
  executable: true,
  lifecycle: "ready",
  execution_state: "not_started",
  verification: "unverified",
  recovery: "not_required",
  automated_verdict: "not_run",
  blockers: [],
  node_ids: ["n"],
  effects: [],
  unknown_effects: [],
  restore_plan: [],
  reviews: [],
  restorations: [],
  observation_ids: [],
  script_sha256: "b".repeat(64),
  spec_sha256: "c".repeat(64),
  preview_sha256: "d".repeat(64),
  expires_at: "2030-01-01T00:00:00Z",
  approval: { id: "approval", actor: "operator", expires_at: "2030-01-01T00:00:00Z" },
};
test("runtime queries and controls preserve exact run scope and CAS", () => {
  assert.equal(
    runtimeExperimentPath(run, e.id),
    "/revlab/targets/t/runtime-experiments/experiment-one?project_id=p&run_id=r",
  );
  const body = runtimeControlBody(e, { expected_revision: 999, scope: { project_id: "other" }, consent: true });
  assert.equal(body.expected_revision, 2);
  assert.equal(body.scope.project_id, "p");
  assert.equal(body.scope.task_id, undefined);
  assert.equal(readRuntimeExperiment(e, run), e);
  for (const change of [
    { scope: { ...e.scope, run_id: "other" } },
    { scope: { ...e.scope, task_id: "102" } },
    { revision: 0 },
    { script_sha256: "bad" },
    { lifecycle: "verified" },
  ])
    assert.equal(readRuntimeExperiment({ ...e, ...change }, run), null);
});
test("execute requires fixed consent, unused approval, enabled preview and expiry", () => {
  assert.equal(runtimeCanExecute(e, true, 0), true);
  for (const change of [
    { enabled: false },
    { executable: false },
    { execution_id: "already" },
    { approval: undefined },
    { approval: { ...e.approval, expires_at: "2000-01-01" } },
  ])
    assert.equal(runtimeCanExecute({ ...e, ...change }, true, Date.now()), false);
  assert.equal(runtimeCanExecute(e, false), false);
});
test("scope epoch, sequence and revision reject late responses", () => {
  const gate = new RuntimeResponseGate(),
    first = gate.request();
  gate.reset();
  assert.equal(gate.accept(first, e), false);
  const second = gate.request();
  assert.equal(gate.accept(second, e), true);
  assert.equal(gate.accept(second, { ...e, revision: 1 }), false);
  const third = gate.request();
  assert.equal(gate.accept(second, e), false);
  assert.equal(gate.accept(third, { ...e, revision: 3 }), true);
});
test("unknown and exit-zero remain separate from operator verification", () => {
  const execution = {
    execution_id: "ex",
    experiment_id: e.id,
    script_sha256: e.script_sha256,
    state: "completed",
    stdout: "",
    stderr: "",
    exit_code: 0,
    timed_out: false,
  };
  const value = { ...e, lifecycle: "finished", execution_id: "ex", execution };
  assert.equal(readRuntimeExperiment(value, run).verification, "unverified");
  assert.equal(runtimeCanExecute(value, true, 0), false);
  assert.equal(readRuntimeExperiment({ ...value, execution: { ...execution, stdout: "x".repeat(16385) } }, run), null);
  assert.equal(readRuntimeExperiment({ ...value, execution: { ...execution, experiment_id: "other" } }, run), null);
});
