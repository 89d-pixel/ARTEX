import { confirmedDetachIds, deletePath, readDeleteCheck, runWorkspace } from "./delete-utils.ts";
import assert from "node:assert/strict";
import test from "node:test";

const clean = {
  target_id: "sample/1",
  projects: [],
  tasks: [],
  active_runs: [],
  can_delete: true,
  requires_detach_confirmation: false,
};
const linked = {
  ...clean,
  projects: [
    { id: "P+1&", name: "First" },
    { id: "2", name: "Second" },
  ],
  requires_detach_confirmation: true,
};

test("rejects malformed, missing, stale and inconsistent preflights", () => {
  for (const data of [
    null,
    {},
    { ...clean, target_id: "other" },
    { ...linked, projects: [] },
    { ...clean, tasks: null },
    { ...clean, active_runs: [{}] },
    { ...clean, can_delete: 1 },
    { ...linked, projects: [linked.projects[0], linked.projects[0]] },
    { ...clean, projects: linked.projects },
  ]) {
    assert.throws(() => readDeleteCheck(data, clean.target_id));
  }
  assert.equal(confirmedDetachIds(null, true), null);
});

test("only explicit consent forces deletion and binds it to the displayed set", () => {
  const data = readDeleteCheck(linked, clean.target_id);
  assert.equal(confirmedDetachIds(data, false), null);
  assert.equal(deletePath(clean.target_id, confirmedDetachIds(clean, true)), "/targets/sample%2F1");
  assert.equal(
    deletePath(clean.target_id, confirmedDetachIds(data, true)),
    "/targets/sample%2F1?force=1&detach_project=P%2B1%26&detach_project=2",
  );
});

test("force cannot override nonterminal states or a server refusal", () => {
  for (const status of ["queued", "created", "paused", "preparing", "running", "unknown"]) {
    assert.equal(confirmedDetachIds({ ...linked, tasks: [{ id: "7", status }] }, true), null);
  }
  assert.equal(confirmedDetachIds({ ...linked, active_runs: [{ id: "r", state: "waiting" }] }, true), null);
  assert.equal(confirmedDetachIds({ ...linked, can_delete: false }, true), null);
  for (const status of ["archived", "completed", "cancelled", "failed", "stopped"]) {
    assert.deepEqual(confirmedDetachIds({ ...clean, tasks: [{ id: "7", status }] }, false), []);
  }
});

test("run links open the target overview in the affected business project", () => {
  assert.equal(
    runWorkspace(clean.target_id, { project_id: "P&2" }),
    "/function/revlab?view=workspace&project=sample%2F1&sub=overview&bp=P%262",
  );
});
