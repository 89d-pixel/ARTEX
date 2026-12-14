import type { Run } from "./analysis-runs";

const sha = /^[a-f0-9]{64}$/;
const sessionID = /^dbg-[0-9a-f]{16}$/;
const knownTools = ["cdb", "frida_python", "lldb", "pymobiledevice3", "unicorn", "unidbg"];
function obj(x: unknown): x is Record<string, unknown> {
  return x !== null && typeof x === "object" && !Array.isArray(x);
}
function canonical(s: unknown): s is string {
  return typeof s === "string" && s.length > 0 && s.length <= 128 && s === s.trim() && !/\p{Cc}/u.test(s);
}
export function platformScope(run: Run, host: string) {
  if (![run.target_id, run.project_id, run.id, run.task_id, host].every(canonical) || !/^[-a-zA-Z0-9_.:]+$/.test(host))
    return null;
  return { project_id: run.project_id, run_id: run.id, host_id: host };
}
const formats: Record<string, string> = {
  ipa: "ipa",
  macho: "macho",
  dylib: "macho",
  elf: "elf",
  shared_object: "elf",
  pe: "pe",
  dll: "pe",
};
export function platformRows(tools: string[]) {
  const debug = tools.includes("cdb") || tools.includes("lldb");
  const base = {
    spawn: false,
    modify: false,
    restore: false,
    attach: "unsupported",
    acceptance: "not_run",
    process_identity: "none",
    installation_identity: "none",
  };
  const artifact = {
    ...base,
    execution_plane: "static",
    process_identity: "unobserved",
    installation_identity: "unobserved",
    limitation: "artifact_not_installation",
    read: "artifact",
  };
  return [
    { ...artifact, id: "ios" },
    {
      ...artifact,
      id: "native",
      ...(debug
        ? {
            read: "artifact_session",
            attach: "existing_only",
            process_identity: "session_pid_unverified",
            limitation: "close_not_restore",
          }
        : {}),
      ...(tools.includes("frida_python")
        ? {
            execution_plane: "frida",
            attach: "local",
            read: "trace",
            restore: true,
            process_identity: "pid_executable_sha256",
            installation_identity: "artifact_sha256",
            limitation: "local_restart_trace_only",
          }
        : {}),
    },
    {
      ...base,
      id: "unicorn",
      execution_plane: "emulated",
      read: tools.includes("unicorn") ? "boundary" : "unavailable",
      limitation: "not_device_evidence",
    },
    {
      ...base,
      id: "unidbg",
      execution_plane: "emulated",
      read: "unsupported",
      acceptance: "unsupported",
      limitation: "no_route",
    },
    {
      ...base,
      id: "traffic",
      execution_plane: "proxy",
      read: "references",
      limitation: "candidate_without_invocation",
    },
  ];
}
export function readPlatformMatrix(value: unknown, run: Run, host: string) {
  if (
    !platformScope(run, host) ||
    !obj(value) ||
    value.schema_version !== 1 ||
    value.target_id !== run.target_id ||
    value.run_id !== run.id ||
    value.project_id !== run.project_id ||
    value.host_id !== host ||
    !canonical(value.kind) ||
    typeof value.target_sha256 !== "string" ||
    !sha.test(value.target_sha256)
  )
    return null;
  const identity = { kind: value.kind, sha: value.target_sha256 };
  const m = value.platform_adapters_v1;
  if (value.legacy === true && m === null) return { ...identity, legacy: true as const };
  if (
    value.legacy !== false ||
    !obj(m) ||
    m.protocol !== 1 ||
    typeof m.ios_online !== "boolean" ||
    !Array.isArray(m.tools) ||
    !Array.isArray(m.adapters)
  )
    return null;
  const tools = m.tools;
  const adapters = m.adapters;
  if (tools.some((x, i) => !knownTools.includes(x) || (i > 0 && x <= tools[i - 1]))) return null;
  const rows = platformRows(tools);
  if (
    rows.length !== adapters.length ||
    !rows.every((row, i) => {
      const actual = adapters[i];
      return (
        obj(actual) &&
        Object.keys(actual).length === Object.keys(row).length &&
        Object.entries(row).every(([key, val]) => actual[key] === val)
      );
    })
  )
    return null;
  const checks = value.platform_checks_v1;
  if (
    checks != null &&
    (!obj(checks) ||
      Object.keys(checks).length !== 3 ||
      typeof checks.native !== "boolean" ||
      typeof checks.unidbg !== "boolean" ||
      checks.ios !== false)
  )
    return null;
  return {
    ...identity,
    checks: checks as Record<CheckName, boolean> | null | undefined,
    legacy: false as const,
    tools: tools as string[],
    rows,
    iosOnline: m.ios_online,
  };
}
export type CheckName = "native" | "unidbg" | "ios";
export function readCheck(value: unknown, run: Run, host: string, id: CheckName) {
  if (!platformScope(run, host) || !obj(value) || value.schema_version !== 1 || !obj(value.observation)) return null;
  const o = value.observation;
  const sc = o.scope;
  const p = o.platform;
  if (
    o.schema_version !== 1 ||
    o.revision !== 1 ||
    typeof o.id !== "string" ||
    !/^obs-[a-f0-9]{24}$/.test(o.id) ||
    o.purpose !== "platform_check" ||
    o.target_id !== run.target_id ||
    !obj(sc) ||
    sc.host_id !== host ||
    sc.project_id !== run.project_id ||
    sc.run_id !== run.id ||
    sc.target_id !== run.target_id ||
    sc.task_id !== run.task_id ||
    o.projected !== false ||
    o.frida_started !== false ||
    o.total_hits !== 0 ||
    !obj(p) ||
    p.adapter !== id ||
    p.acceptance !== "not_run" ||
    p.verification !== "unreviewed" ||
    typeof p.check_sha256 !== "string" ||
    !sha.test(p.check_sha256) ||
    !obj(p.operation) ||
    p.operation.target_key !== "platform_self_check" ||
    !obj(p.check)
  )
    return null;
  const c = p.check;
  if (
    c.adapter !== id ||
    c.status !== o.state ||
    c.device_evidence !== false ||
    c.execution_plane !== p.execution_plane ||
    c.execution_plane !== { native: "fixture", unidbg: "emulated", ios: "device" }[id]
  )
    return null;
  const ref = { id: o.id, digest: p.check_sha256, adapter: id };
  if (c.status !== "completed") {
    if (c.runs !== undefined || c.fixture_sha256 !== undefined) return null;
    if (
      id === "ios" &&
      c.status === "not_run" &&
      typeof c.reason === "string" &&
      ["no_device", "tool_missing", "identity_unavailable"].includes(c.reason)
    )
      return { ...ref, state: "not_run" as const };
    if (
      c.status === "unsupported" &&
      ((id === "unidbg" && c.reason === "runtime_unconfigured") || (id === "native" && c.reason === "fixture_disabled"))
    )
      return { ...ref, state: "unsupported" as const };
    return null;
  }
  if (typeof c.fixture_sha256 !== "string" || !sha.test(c.fixture_sha256)) return null;
  if (id === "unidbg" && c.reason === "arm64_closed" && !c.runs) return { ...ref, state: "emulated" as const };
  if (
    id !== "native" ||
    c.reason !== "baseline_retested" ||
    p.recovery !== "fixture_retested" ||
    !Array.isArray(c.runs) ||
    c.runs.length !== 2 ||
    !Array.isArray(p.restorations) ||
    p.restorations.length !== 1
  )
    return null;
  const instances: string[] = [];
  const pids: number[] = [];
  for (const r of c.runs) {
    if (
      !obj(r) ||
      !obj(r.identity) ||
      !Array.isArray(r.events) ||
      r.events.length !== 3 ||
      typeof r.stopped_at !== "string" ||
      Number.isNaN(Date.parse(r.stopped_at))
    )
      return null;
    const v = r.identity;
    if (
      typeof v.pid !== "number" ||
      !Number.isSafeInteger(v.pid) ||
      v.pid <= 0 ||
      v.package !== "revlab.native.selfcheck" ||
      typeof v.process_instance !== "string" ||
      !sha.test(v.process_instance) ||
      !canonical(v.start_ticks) ||
      !canonical(v.host_epoch) ||
      instances.includes(v.process_instance)
    )
      return null;
    if (!r.events.every((e, i) => obj(e) && e.sequence === i + 1 && e.value === (i + 1) ** 2 && canonical(e.at)))
      return null;
    instances.push(v.process_instance);
    pids.push(v.pid);
  }
  const restore = p.restorations[0];
  if (
    !obj(restore) ||
    restore.observation_id !== o.id ||
    restore.state !== "fixture_retested" ||
    !obj(restore.before) ||
    !obj(restore.after) ||
    restore.before.process_instance !== instances[0] ||
    restore.after.process_instance !== instances[1]
  )
    return null;
  return { ...ref, state: "fixture" as const, pids };
}
export type PlatformMatrix = NonNullable<ReturnType<typeof readPlatformMatrix>>;
export function platformBody(run: Run, host: string, m: PlatformMatrix, adapter: "ios" | "native", session = "") {
  const scope = platformScope(run, host);
  if (!scope || m.legacy || !Object.hasOwn(formats, m.kind) || !["ios", "native"].includes(adapter)) return null;
  if (adapter === "ios" ? !["ipa", "macho", "dylib"].includes(m.kind) : m.kind === "ipa") return null;
  if (session && (adapter !== "native" || m.rows[1].attach !== "existing_only" || !sessionID.test(session)))
    return null;
  return { ...scope, adapter, ...(session ? { session_id: session } : {}) };
}
export function readPlatformObservation(
  value: unknown,
  run: Run,
  host: string,
  m: PlatformMatrix,
  adapter: "ios" | "native",
  session = "",
) {
  if (
    m.legacy ||
    !platformBody(run, host, m, adapter, session) ||
    !obj(value) ||
    value.schema_version !== 1 ||
    !obj(value.observation)
  )
    return null;
  const o = value.observation;
  const sc = o.scope;
  const p = o.platform;
  if (
    o.schema_version !== 1 ||
    typeof o.id !== "string" ||
    !/^obs-[a-f0-9]{24}$/.test(o.id) ||
    o.target_id !== run.target_id ||
    o.purpose !== "platform" ||
    o.state !== "completed" ||
    o.projected !== false ||
    o.total_hits !== 0 ||
    o.frida_started !== false ||
    !obj(sc) ||
    sc.target_id !== run.target_id ||
    sc.project_id !== run.project_id ||
    sc.run_id !== run.id ||
    sc.task_id !== run.task_id ||
    sc.host_id !== host ||
    sc.target_sha256 !== m.sha ||
    sc.process_identity ||
    sc.installation
  )
    return null;
  if (
    !obj(p) ||
    p.adapter !== adapter ||
    p.sample_sha256 !== m.sha ||
    p.format !== formats[m.kind] ||
    !Array.isArray(p.detected_tools) ||
    p.detected_tools.length !== m.tools.length ||
    p.detected_tools.some((v, i) => v !== m.tools[i]) ||
    p.ios_online !== m.iosOnline ||
    p.acceptance !== "not_run" ||
    p.verification !== "unreviewed" ||
    p.recovery !== (session ? "unknown" : "not_applicable") ||
    p.execution_plane !== (session ? "session" : "static") ||
    !obj(p.operation) ||
    p.operation.target_key !== (session ? "read_session_metadata" : "read_artifact_identity") ||
    !Array.isArray(p.reviews) ||
    p.reviews.length ||
    !Array.isArray(p.restorations) ||
    p.restorations.length
  )
    return null;
  const s = p.session;
  if (session) {
    if (
      !obj(s) ||
      s.session_id !== session ||
      typeof s.session_sha256 !== "string" ||
      !sha.test(s.session_sha256) ||
      !(s.backend === "lldb" || s.backend === "cdb") ||
      !m.tools.includes(s.backend) ||
      !(s.permission_mode === "observe" || s.permission_mode === "control") ||
      !(
        (s.state === "ready" && s.pid === undefined) ||
        (s.state === "attached" && typeof s.pid === "number" && Number.isSafeInteger(s.pid) && s.pid > 0)
      ) ||
      typeof s.created_at !== "string" ||
      Number.isNaN(Date.parse(s.created_at))
    )
      return null;
    return { id: o.id, identity: s.session_sha256, backend: s.backend, pid: s.pid, mode: s.permission_mode };
  }
  if (s !== undefined) return null;
  return { id: o.id, identity: m.sha, backend: formats[m.kind] };
}

export function nativeTraceBody(run: Run, host: string, nodeId: string, pid: number, duration = 3) {
  const scope = platformScope(run, host);
  if (
    !scope ||
    !canonical(nodeId) ||
    !Number.isSafeInteger(pid) ||
    pid < 2 ||
    !Number.isSafeInteger(duration) ||
    duration < 3 ||
    duration > 60
  )
    return null;
  return { scope, node_ids: [nodeId], pid, duration_sec: duration, setup_consent: true };
}

export function readNativeAdmission(value: unknown, run: Run, host: string) {
  if (
    !platformScope(run, host) ||
    !obj(value) ||
    value.schema_version !== 1 ||
    value.revision !== 1 ||
    value.state !== "collecting"
  )
    return null;
  if (
    typeof value.observation_id !== "string" ||
    !/^obs-[a-f0-9]{24}$/.test(value.observation_id) ||
    typeof value.status_path !== "string"
  )
    return null;
  const path = value.status_path;
  const prefix = `/api/revlab/targets/${encodeURIComponent(run.target_id)}/runtime-observations/${value.observation_id}?`;
  if (!path.startsWith(prefix)) return null;
  const query = new URLSearchParams(path.slice(prefix.length));
  if (query.get("project_id") !== run.project_id || query.get("run_id") !== run.id || [...query.keys()].length !== 2)
    return null;
  return { id: value.observation_id, statusPath: path };
}

export function readNativeObservation(value: unknown, run: Run, host: string) {
  if (!platformScope(run, host) || !obj(value) || value.schema_version !== 1 || !obj(value.observation)) return null;
  const o = value.observation;
  const scope = o.scope;
  const platform = o.platform;
  if (
    o.schema_version !== 1 ||
    typeof o.id !== "string" ||
    !/^obs-[a-f0-9]{24}$/.test(o.id) ||
    !Number.isSafeInteger(o.revision) ||
    o.purpose !== "native_frida" ||
    o.target_id !== run.target_id ||
    !obj(scope) ||
    scope.project_id !== run.project_id ||
    scope.run_id !== run.id ||
    scope.task_id !== run.task_id ||
    scope.host_id !== host ||
    scope.target_id !== run.target_id ||
    scope.device_id !== "local" ||
    !obj(platform) ||
    platform.adapter !== "native" ||
    platform.execution_plane !== "frida" ||
    platform.sample_sha256 !== scope.target_sha256 ||
    typeof o.total_hits !== "number" ||
    !Number.isSafeInteger(o.total_hits) ||
    o.total_hits < 0
  )
    return null;
  if (o.state === "collecting")
    return { id: o.id, state: o.state, revision: o.revision, pid: 0, hits: 0, recovery: "not_required" };
  if (o.state !== "completed" && o.state !== "reconciliation_required") return null;
  if (typeof o.pid !== "number" || !Number.isSafeInteger(o.pid) || o.pid < 2) return null;
  const recovery = typeof platform.recovery === "string" ? platform.recovery : "";
  if (!["not_required", "restart_trace_verified", "restart_trace_inconclusive", "unknown"].includes(recovery))
    return null;
  return { id: o.id, state: o.state, revision: o.revision, pid: o.pid, hits: o.total_hits, recovery };
}
