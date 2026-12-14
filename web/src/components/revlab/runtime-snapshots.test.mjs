import {
  captureRequest,
  moduleChanges,
  moduleHref,
  readCapture,
  readSnapshots,
  snapshotPath,
} from "./runtime-snapshots.ts";
import assert from "node:assert/strict";
import test from "node:test";

const owner = { id: "r&1", target_id: "local/sample", project_id: "p+1", task_id: "task" };
const binding = { device_id: "sim", host_id: "local", package: "test.sample", branch: "alpha" };
const approved = { ...binding, consent: true };
const component = { id: "one", path: "/test/a", name: "a", size: 123, sha256: "ab", status: "captured", is_new: false };
const base = {
  ...owner,
  ...binding,
  run_id: owner.id,
  id: "first",
  created_at: "2026-01-01T00:00:00Z",
  phase: "baseline",
  modules: [component],
  warnings: [],
};
const second = { ...base, id: "second", branch: "beta" };
const after = {
  ...base,
  id: "third",
  phase: "authenticated",
  baseline_id: base.id,
  created_at: "2026-01-01T00:01:00Z",
};

test("capture is scoped, allowlisted, and requires explicit consent", () => {
  assert.equal(snapshotPath(owner), "/revlab/targets/local%2Fsample/runtime-snapshots?project_id=p%2B1&run_id=r%261");
  assert.equal(
    moduleHref("new&target", owner.project_id),
    "/function/revlab?view=workspace&project=new%26target&sub=overview&bp=p%2B1",
  );
  const post = captureRequest(owner, { ...approved, extra: "omit" }, "baseline", []);
  assert.equal(post.path, "/revlab/targets/local%2Fsample/runtime-snapshots");
  assert.deepEqual(post.body, { ...approved, project_id: owner.project_id, run_id: owner.id, phase: "baseline" });
  assert.equal(readCapture({ snapshot: base }, owner, post), base);
  for (const change of [{ consent: false }, { consent: "true" }, { package: "" }, { branch: " " }]) {
    assert.equal(captureRequest(owner, { ...approved, ...change }, "baseline", []), null);
  }
});

test("post-sign-in capture binds to one baseline, even with multiple branches and repeated baselines", () => {
  const other = { ...base, id: "another" };
  const items = [base, second, other, after];
  for (const id of [undefined, "missing", second.id, after.id])
    assert.equal(captureRequest(owner, approved, "authenticated", items, id), null);
  const post = captureRequest(owner, approved, "authenticated", items, base.id);
  assert.equal(post.body.baseline_id, base.id);
  assert.equal(readCapture({ snapshot: after }, owner, post), after);
  assert.equal(readCapture({ snapshot: { ...after, baseline_id: other.id } }, owner, post), null);
  assert.deepEqual(readSnapshots({ snapshots: items }, owner), [after, base, second, other]);
  for (const key of ["device_id", "host_id", "package", "branch", "run_id", "target_id", "project_id", "task_id"]) {
    const changed = { ...after, [key]: "other" };
    assert.equal(readCapture({ snapshot: changed }, owner, post), null);
    assert.equal(readSnapshots({ snapshots: [base, changed] }, owner), null);
    assert.equal(captureRequest(owner, approved, "authenticated", [{ ...base, [key]: "other" }], base.id), null);
  }
});

test("invalid history never supplies a baseline", () => {
  for (const snapshots of [
    [base, base],
    [after],
    [base, null],
    [{ ...base, warnings: [1] }],
    [{ ...base, created_at: "bad" }],
  ]) {
    assert.equal(readSnapshots({ snapshots }, owner), null);
  }
  for (const change of [{ size: -1 }, { status: "unknown" }, { target_id: 1 }, { is_new: "true" }, { error: {} }]) {
    assert.equal(readSnapshots({ snapshots: [{ ...base, modules: [{ ...component, ...change }] }] }, owner), null);
  }
});

test("archived components preserve the server component identifier", () => {
  const modules = [{ ...component, component_target_id: "component&one" }];
  const rows = readSnapshots({ snapshots: [{ ...base, modules }] }, owner);
  assert.equal(rows[0].modules[0].component_target_id, "component&one");
  assert.equal(
    moduleHref(rows[0].modules[0].component_target_id, owner.project_id),
    "/function/revlab?view=workspace&project=component%26one&sub=overview&bp=p%2B1",
  );
  assert.equal(
    readSnapshots({ snapshots: [{ ...base, modules: [{ ...component, component_target_id: 7 }] }] }, owner),
    null,
  );
});

test("component comparisons ignore address and ID changes, preserve errors and respect the baseline", () => {
  const changed = { ...component, sha256: "cd" };
  const added = { ...component, id: "two", path: "/test/b", status: "unreadable", is_new: true, error: "unavailable" };
  const snapshot = { ...after, modules: [changed, added] };
  assert.deepEqual(moduleChanges(snapshot, base), [changed, added]);
  assert.deepEqual(moduleChanges(snapshot, second), []);
  assert.deepEqual(moduleChanges({ ...after, modules: [{ ...component, id: "moved", base: "different" }] }, base), []);
  assert.equal(readSnapshots({ snapshots: [base, snapshot] }, owner)[0].modules[1].error, "unavailable");
});

test("legacy history remains readable; malformed versioned identity cannot enable capture", () => {
  assert.ok(readSnapshots({ snapshots: [base] }, owner));
  for (const change of [
    { schema_version: 1 },
    { schema_version: 2 },
    { process_identity: {} },
    { schema_version: 1, process_identity: { pid: 123 }, installation: {} },
  ]) {
    assert.equal(readSnapshots({ snapshots: [{ ...base, ...change }] }, owner), null);
  }
});
