import {
  nativeTraceBody,
  platformBody,
  platformRows,
  platformScope,
  readCheck,
  readNativeAdmission,
  readNativeObservation,
  readPlatformMatrix,
  readPlatformObservation,
} from "./runtime-platforms.ts";
import assert from "node:assert/strict";
import test from "node:test";

const run = { id: "r", project_id: "p", target_id: "t", task_id: "10" };
const sha = "f".repeat(64);
const tools = ["lldb", "unicorn"];
const payload = {
  schema_version: 1,
  target_id: "t",
  target_sha256: sha,
  kind: "macho",
  project_id: "p",
  run_id: "r",
  host_id: "local",
  legacy: false,
  platform_adapters_v1: { protocol: 1, tools, ios_online: false, adapters: platformRows(tools) },
};
const parse = (x) => readPlatformMatrix(x, run, "local");
const matrix = parse(payload);
test("self-check limits do not grant iOS execution or turn emulation into device evidence", () => {
  assert.equal(parse({ ...payload, platform_checks_v1: { ios: true, unidbg: true, native: true } }), null);
  const c = {
    adapter: "unidbg",
    execution_plane: "emulated",
    device_evidence: false,
    status: "completed",
    reason: "arm64_closed",
    fixture_sha256: sha,
  };
  const p = {
    check: c,
    check_sha256: sha,
    acceptance: "not_run",
    verification: "unreviewed",
    adapter: "unidbg",
    execution_plane: "emulated",
    operation: { target_key: "platform_self_check" },
  };
  const o = {
    schema_version: 1,
    id: `obs-${"f".repeat(24)}`,
    target_id: "t",
    revision: 1,
    state: "completed",
    purpose: "platform_check",
    scope: { host_id: "local", project_id: "p", run_id: "r", task_id: "10", target_id: "t" },
    platform: p,
    frida_started: false,
    total_hits: 0,
    projected: false,
  };
  const read = () => readCheck({ schema_version: 1, observation: o }, run, "local", "unidbg");
  assert.equal(read().state, "emulated");
  c.device_evidence = true;
  assert.equal(read(), null);
  c.device_evidence = false;
  p.acceptance = "passed";
  assert.equal(read(), null);
});
test("platform matrix: deny invented capability, tool and acceptance or stale context", () => {
  assert.ok(matrix);
  assert.equal(matrix.rows[2].execution_plane, "emulated");
  assert.equal(matrix.rows[3].acceptance, "unsupported");
  for (const bad of [
    { spawn: true },
    { read: "write" },
    { acceptance: "passed" },
    { attach: "spawn" },
    { unexpected: 1 },
  ]) {
    const x = structuredClone(payload);
    Object.assign(x.platform_adapters_v1.adapters[0], bad);
    assert.equal(parse(x), null);
  }
  for (const bad of [
    { run_id: "another" },
    { target_sha256: "bad" },
    { host_id: "offline" },
    { project_id: "p2" },
    { platform_adapters_v1: null },
  ])
    assert.equal(parse({ ...payload, ...bad }), null);
  const old = parse({ ...payload, legacy: true, platform_adapters_v1: null });
  assert.ok(old?.legacy);
  assert.equal(platformBody(run, "local", old, "native"), null);
});
test("platform request rejects unsupported mode, malformed session and missing scope", () => {
  assert.equal(platformScope(run, ""), null);
  assert.equal(platformScope({ ...run, id: " r" }, "host"), null);
  assert.equal(platformBody(run, "local", matrix, "unidbg"), null);
  assert.equal(platformBody(run, "local", matrix, "native", "dbg-x"), null);
  assert.equal(platformBody(run, "local", matrix, "ios", "dbg-0123456789abcdef"), null);
  assert.deepEqual(platformBody(run, "local", matrix, "native"), {
    project_id: "p",
    run_id: "r",
    host_id: "local",
    adapter: "native",
  });
});
test("platform observation is scoped and cannot claim device, recovery or review", () => {
  const platform = {
    adapter: "native",
    sample_sha256: sha,
    detected_tools: tools,
    ios_online: false,
    format: "macho",
    acceptance: "not_run",
    recovery: "not_applicable",
    verification: "unreviewed",
    execution_plane: "static",
    operation: { target_key: "read_artifact_identity" },
    reviews: [],
    restorations: [],
  };
  const scope = { target_id: "t", task_id: "10", run_id: "r", host_id: "local", project_id: "p", target_sha256: sha };
  const o = {
    schema_version: 1,
    id: `obs-${"a".repeat(24)}`,
    target_id: "t",
    purpose: "platform",
    state: "completed",
    projected: false,
    total_hits: 0,
    frida_started: false,
    scope,
    platform,
  };
  const check = (observation, id = "") =>
    readPlatformObservation({ schema_version: 1, observation }, run, "local", matrix, "native", id);
  assert.equal(check(o).identity, sha);
  for (const bad of [
    { scope: { ...scope, task_id: "11" } },
    { projected: true },
    { total_hits: 2 },
    { platform: { ...platform, acceptance: "passed" } },
    { platform: { ...platform, recovery: "restored" } },
    { platform: { ...platform, execution_plane: "device" } },
  ])
    assert.equal(check({ ...o, ...bad }), null);
  const session = {
    session_id: "dbg-0123456789abcdef",
    session_sha256: sha,
    backend: "lldb",
    permission_mode: "observe",
    state: "ready",
    created_at: "2026-12-14T00:00:00Z",
  };
  const p = {
    ...platform,
    execution_plane: "session",
    operation: { target_key: "read_session_metadata" },
    recovery: "unknown",
    session,
  };
  assert.equal(check({ ...o, platform: p }, session.session_id).backend, "lldb");
  assert.equal(check({ ...o, platform: p }, "dbg-1123456789abcdef"), null);
});

test("native Frida capability and observation preserve local scope and recovery evidence", () => {
  const fridaTools = ["frida_python", "lldb"];
  const fridaMatrix = parse({
    ...payload,
    platform_adapters_v1: { protocol: 1, tools: fridaTools, ios_online: false, adapters: platformRows(fridaTools) },
  });
  assert.equal(fridaMatrix.rows[1].attach, "local");
  assert.equal(fridaMatrix.rows[1].restore, true);
  const body = nativeTraceBody(run, "local", "native:fixture_score", 1234);
  assert.deepEqual(body, {
    scope: { project_id: "p", run_id: "r", host_id: "local" },
    node_ids: ["native:fixture_score"],
    pid: 1234,
    duration_sec: 3,
    setup_consent: true,
  });
  assert.equal(nativeTraceBody(run, "local", "", 1234), null);
  assert.equal(nativeTraceBody(run, "local", "native:fixture_score", 1), null);
  const id = `obs-${"b".repeat(24)}`;
  const statusPath = `/api/revlab/targets/t/runtime-observations/${id}?project_id=p&run_id=r`;
  assert.deepEqual(
    readNativeAdmission(
      { schema_version: 1, revision: 1, observation_id: id, state: "collecting", status_path: statusPath },
      run,
      "local",
    ),
    { id, statusPath },
  );
  assert.equal(
    readNativeAdmission(
      {
        schema_version: 1,
        revision: 1,
        observation_id: id,
        state: "collecting",
        status_path: statusPath.replace("run_id=r", "run_id=other"),
      },
      run,
      "local",
    ),
    null,
  );
  const observation = {
    schema_version: 1,
    revision: 2,
    id,
    target_id: "t",
    purpose: "native_frida",
    state: "completed",
    pid: 1234,
    total_hits: 3,
    scope: {
      target_id: "t",
      target_sha256: sha,
      task_id: "10",
      run_id: "r",
      host_id: "local",
      project_id: "p",
      device_id: "local",
    },
    platform: { adapter: "native", execution_plane: "frida", sample_sha256: sha, recovery: "not_required" },
  };
  assert.deepEqual(readNativeObservation({ schema_version: 1, observation }, run, "local"), {
    id,
    state: "completed",
    revision: 2,
    pid: 1234,
    hits: 3,
    recovery: "not_required",
  });
  assert.equal(
    readNativeObservation(
      {
        schema_version: 1,
        observation: { ...observation, scope: { ...observation.scope, device_id: "emulator-5554" } },
      },
      run,
      "local",
    ),
    null,
  );
  observation.revision = 3;
  observation.platform.recovery = "restart_trace_verified";
  assert.equal(
    readNativeObservation({ schema_version: 1, observation }, run, "local").recovery,
    "restart_trace_verified",
  );
});
