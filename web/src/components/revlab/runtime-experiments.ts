import type { Run, RuntimeBinding } from "./analysis-runs";

export type RuntimeExperimentScope = RuntimeBinding & { project_id: string; run_id: string };
export type RuntimeExecution = {
  execution_id: string;
  experiment_id: string;
  state: string;
  host_epoch: string;
  script_sha256: string;
  exit_code: number | null;
  timed_out: boolean;
  stdout: string;
  stderr: string;
  stdout_truncated: boolean;
  stderr_truncated: boolean;
  detach_status: string;
  event_no: number;
};
export type RuntimeExperiment = {
  baseline_observation_id?: string;
  canonical_target?: { key: string };
  fixture_manifest_sha256?: string;
  test_active?: string;
  manual_takeover?: boolean;
  review_conflict?: boolean;
  evidence?: {
    id: string;
    experiment_id: string;
    observation_id: string;
    phase: string;
    kind: string;
    source: string;
    candidate?: boolean;
    truncated: boolean;
    size: number;
    width?: number;
    height?: number;
    filter: string;
    captured_at: string;
    sha256: string;
    scope: {
      target_id: string;
      task_id: string;
      run_id: string;
      project_id: string;
      process_identity: { process_instance: string };
      installation: { base_apk_sha256: string };
    };
  }[];
  tests?: {
    id: string;
    phase: string;
    case_id: string;
    observation_id: string;
    process_instance: string;
    deadline: string;
    assertions: number[];
    automated_verdict: string;
    observations?: { fixture_score: number[] | null; fixture_event_seq: number[] | null; reset_generation: number };
    steps: {
      action: string;
      state: string;
      started_at: string;
      finished_at: string;
      deadline: string;
      detail?: string;
      attachment_id?: string;
    }[];
  }[];
  schema_version: 1;
  id: string;
  revision: number;
  scope: RuntimeExperimentScope & { target_id: string; task_id: string; target_sha256: string };
  kind: "return_override" | "script";
  enabled: boolean;
  executable: boolean;
  blockers: string[];
  lifecycle: string;
  execution_state: string;
  verification: string;
  automated_verdict: string;
  recovery: string;
  script_sha256: string;
  spec_sha256: string;
  preview_sha256: string;
  expires_at: string;
  effects: string[];
  unknown_effects: string[];
  restore_plan: string[];
  node_ids: string[];
  execution_id?: string;
  execution?: RuntimeExecution;
  approval?: { id: string; actor: string; expires_at: string; execution_id?: string };
  reviews: { id: string; actor: string; verdict: string; note: string; evidence_manifest_sha: string }[];
  restorations: {
    automated_verdict?: string;
    after?: { process_instance: string };
    id: string;
    action: string;
    state: string;
    error?: string;
    snapshot_id?: string;
    observation_id?: string;
  }[];
  observation_ids: string[];
  error?: string;
};
export type RuntimePreflight = {
  id: string;
  resolved_scope: RuntimeExperimentScope;
  executable: boolean;
  blockers: string[];
  capabilities: { fixture_ids?: string[] };
  fixtures?: Record<string, { runtime_scripts?: Record<string, string> }>;
};
const states = [
  "draft",
  "ready",
  "queued",
  "preparing",
  "running",
  "collecting",
  "finished",
  "failed",
  "reconciliation_required",
  "closed_unresolved",
];
const object = (v: unknown): v is Record<string, unknown> => !!v && typeof v === "object" && !Array.isArray(v);
const strings = (v: unknown): v is string[] => Array.isArray(v) && v.every((x) => typeof x === "string");
export function runtimeExperimentBase(run: Pick<Run, "target_id">) {
  return `/revlab/targets/${encodeURIComponent(run.target_id)}/runtime-experiments`;
}
export function runtimeExperimentPath(run: Pick<Run, "target_id" | "project_id" | "id">, id = "", suffix = "") {
  const query = new URLSearchParams({ project_id: run.project_id, run_id: run.id });
  return `${runtimeExperimentBase(run)}${id ? `/${encodeURIComponent(id)}` : ""}${suffix}?${query}`;
}
export function readRuntimeExperiment(value: unknown, run: Run): RuntimeExperiment | null {
  if (
    !object(value) ||
    value.schema_version !== 1 ||
    !object(value.scope) ||
    value.scope.target_id !== run.target_id ||
    value.scope.project_id !== run.project_id ||
    value.scope.run_id !== run.id ||
    value.scope.task_id !== run.task_id ||
    typeof value.id !== "string" ||
    !Number.isSafeInteger(value.revision) ||
    Number(value.revision) < 1 ||
    !states.includes(String(value.lifecycle)) ||
    typeof value.enabled !== "boolean" ||
    typeof value.executable !== "boolean" ||
    !strings(value.blockers) ||
    !strings(value.node_ids) ||
    !strings(value.effects) ||
    !strings(value.restore_plan) ||
    !strings(value.unknown_effects) ||
    !strings(value.observation_ids) ||
    !Array.isArray(value.reviews) ||
    !Array.isArray(value.restorations)
  )
    return null;
  for (const key of ["script_sha256", "spec_sha256", "preview_sha256"])
    if (typeof value[key] !== "string" || !/^[0-9a-f]{64}$/.test(value[key])) return null;
  for (const key of ["host_id", "device_id", "package", "branch"])
    if (typeof value.scope[key] !== "string" || !value.scope[key]) return null;
  if (value.execution !== undefined) {
    const e = value.execution;
    if (
      !object(e) ||
      e.execution_id !== value.execution_id ||
      e.experiment_id !== value.id ||
      e.script_sha256 !== value.script_sha256 ||
      typeof e.stdout !== "string" ||
      typeof e.stderr !== "string" ||
      new TextEncoder().encode(e.stdout).length > 16384 ||
      new TextEncoder().encode(e.stderr).length > 4096 ||
      (e.exit_code !== null && !Number.isInteger(e.exit_code)) ||
      typeof e.timed_out !== "boolean"
    )
      return null;
  }
  if (value.evidence !== undefined) {
    if (!Array.isArray(value.evidence)) return null;
    for (const a of value.evidence)
      if (
        !object(a) ||
        a.experiment_id !== value.id ||
        !object(a.scope) ||
        a.scope.target_id !== run.target_id ||
        a.scope.task_id !== run.task_id ||
        a.scope.project_id !== run.project_id ||
        a.scope.run_id !== run.id ||
        !object(a.scope.process_identity) ||
        !object(a.scope.installation) ||
        typeof a.sha256 !== "string" ||
        !/^[a-f0-9]{64}$/.test(a.sha256)
      )
        return null;
  }
  if (
    value.tests !== undefined &&
    (!Array.isArray(value.tests) ||
      !value.tests.every(
        (entry) =>
          object(entry) && Array.isArray(entry.assertions) && Array.isArray(entry.steps) && entry.steps.every(object),
      ))
  )
    return null;
  return value as RuntimeExperiment;
}
export function fixtureState(e: RuntimeExperiment) {
  const last = e.restorations.at(-1);
  let phase = "baseline";
  if (e.execution_id) phase = "experiment";
  if (last?.snapshot_id) phase = "recovery";
  const tests = e.tests ?? [];
  const test = tests.filter((row) => row.phase === phase).at(-1);
  const baseline = tests.filter((row) => row.phase === "baseline").at(-1);
  const conflict =
    !!e.review_conflict ||
    (e.automated_verdict === "failed" && e.verification === "verified") ||
    (e.automated_verdict === "passed" && e.verification === "rejected");
  const recoveryFailed = e.recovery === "failed" || e.recovery === "unknown" || last?.automated_verdict === "failed";
  const missing =
    !(e.evidence ?? []).some((a) => a.phase === phase && !a.candidate) || test?.automated_verdict === "inconclusive";
  let eligible = e.lifecycle === "ready";
  if (phase === "experiment")
    eligible = !!e.execution && baseline?.automated_verdict === "passed" && !last && e.recovery === "pending";
  if (phase === "recovery") eligible = e.recovery === "pending" || e.recovery === "failed";
  const canStart = !e.test_active && e.executable && eligible;
  return {
    phase,
    missing,
    conflict,
    recoveryFailed,
    canStart,
    failed: test?.automated_verdict === "failed" || e.automated_verdict === "failed",
  };
}
export function runtimeControlBody(e: RuntimeExperiment, fields: Record<string, unknown>) {
  const { project_id, run_id, host_id, device_id, package: pkg, branch } = e.scope;
  return {
    ...fields,
    scope: { project_id, run_id, host_id, device_id, package: pkg, branch },
    expected_revision: e.revision,
  };
}
export function runtimeCanExecute(e: RuntimeExperiment, confirmed: boolean, now = Date.now()) {
  return (
    confirmed &&
    !e.manual_takeover &&
    !e.test_active &&
    e.enabled &&
    e.executable &&
    !e.execution_id &&
    !!e.approval &&
    Date.parse(e.approval.expires_at) > now &&
    e.lifecycle === "ready"
  );
}
// Each scope/selection and request sequence invalidates prior responses; the
// revision check also rejects a late control response after a newer status GET.
export class RuntimeResponseGate {
  epoch = 0;
  sequence = 0;
  revisions = new Map<string, number>();
  reset() {
    this.epoch++;
    this.sequence++;
    this.revisions.clear();
  }
  request() {
    return { epoch: this.epoch, sequence: ++this.sequence };
  }
  current(token: { epoch: number; sequence: number }) {
    return token.epoch === this.epoch && token.sequence === this.sequence;
  }
  accept(token: { epoch: number; sequence: number }, e: RuntimeExperiment) {
    if (!this.current(token) || e.revision < (this.revisions.get(e.id) ?? 0)) return false;
    this.revisions.set(e.id, e.revision);
    return true;
  }
}
export function runtimeStateLabel(state: string, t: (key: string) => string) {
  const labels: Record<string, string> = {
    draft: "Draft",
    ready: "Ready",
    queued: "Queued",
    preparing: "Preparing",
    running: "Running",
    collecting: "Collecting",
    finished: "Finished",
    failed: "Failed",
    reconciliation_required: "Reconciliation required",
    closed_unresolved: "Closed with unknown execution",
    not_started: "Not started",
    completed: "Completed",
    timed_out: "Execution window ended",
    cancelled: "Cancelled",
    unknown: "Unknown",
    unverified: "Unverified",
    verified: "Verified",
    rejected: "Rejected",
    not_run: "Not run",
    passed: "Passed",
    inconclusive: "Inconclusive",
    not_required: "Not required",
    pending: "Pending",
    stopping: "Stopping",
    restarting: "Restarting",
  };
  return t(labels[state] ?? "Unknown");
}
