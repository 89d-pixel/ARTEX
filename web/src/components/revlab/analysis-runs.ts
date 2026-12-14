import type { AnalysisMode } from "./analysis-summary";

export const stageIds = ["inventory", "static", "semantic", "dynamic", "report"] as const;
const stageStates = ["pending", "running", "completed", "waiting", "skipped", "failed", "paused"] as const;
const runStates = ["queued", "running", "waiting", "paused", "failed", "completed", "cancelled"] as const;
export type Strategy = "auto" | "static";
export type RunAction = "pause" | "resume" | "cancel";
export type RuntimeBinding = { host_id: string; device_id: string; package: string; branch: string };
export type Runtime = RuntimeBinding & { consent: boolean };

export function runtimeDraft(binding?: RuntimeBinding): Runtime {
  if (!binding) return { host_id: "", device_id: "", package: "", branch: "main", consent: false };
  return {
    host_id: binding.host_id,
    device_id: binding.device_id,
    package: binding.package,
    branch: binding.branch || "main",
    consent: false,
  };
}

export function sameBinding(a: RuntimeBinding, b: RuntimeBinding) {
  return a.host_id === b.host_id && a.device_id === b.device_id && a.package === b.package && a.branch === b.branch;
}

export function editRuntime(current: Runtime, patch: Partial<Runtime>): Runtime {
  const next = { ...current, ...patch };
  if (!sameBinding(current, next)) next.consent = false;
  return next;
}

export function completeBinding(value: RuntimeBinding) {
  return [value.host_id, value.device_id, value.package, value.branch].every(
    (s) => typeof s === "string" && s.length > 0 && s === s.trim(),
  );
}

// Never echo server-only properties or transfer a previous run's approval into a new request.
function runtimeBody(runtime?: Runtime) {
  if (runtime?.consent !== true) return {};
  if (!completeBinding(runtime)) return null;
  return { runtime: { ...runtimeDraft(runtime), consent: true } };
}
export type Stage = {
  id: (typeof stageIds)[number];
  status: (typeof stageStates)[number];
  reason: string;
  started_at?: string;
  finished_at?: string;
  evidence_count?: number;
};
export type Run = {
  id: string;
  target_id: string;
  project_id: string;
  analysis_mode: AnalysisMode;
  research_line_id: string;
  goal: string;
  strategy: Strategy;
  state: (typeof runStates)[number];
  task_id?: string;
  created_at: string;
  updated_at: string;
  stages: Stage[];
  runtime?: Runtime;
  runtime_state?: string;
};

type Line = { id: string; target_id: string; project_id?: string };
type ScopeInput = { targetId: string; projectId?: string; mode: AnalysisMode; lineId?: string; lines: Line[] };

export function runScope({ targetId, projectId = "", mode, lineId, lines }: ScopeInput) {
  if (!targetId.trim() || (mode !== "full" && mode !== "feature")) return null;
  const query = new URLSearchParams({ project_id: projectId, mode });
  const body: Pick<Run, "project_id" | "analysis_mode"> & { research_line_id?: string } = {
    project_id: projectId,
    analysis_mode: mode,
  };
  if (mode === "feature") {
    if (
      !lineId?.trim() ||
      !lines.some((line) => line.id === lineId && line.target_id === targetId && (line.project_id ?? "") === projectId)
    )
      return null;
    query.set("line_id", lineId);
    body.research_line_id = lineId;
  }
  const path = `/revlab/targets/${encodeURIComponent(targetId)}/analysis-runs`;
  return { targetId, body, path, listPath: `${path}?${query}` };
}
export type RunScope = NonNullable<ReturnType<typeof runScope>>;

export function actionsFor(state: Run["state"]): RunAction[] {
  switch (state) {
    case "queued":
    case "running":
      return ["pause", "cancel"];
    case "waiting":
      return ["resume", "pause", "cancel"];
    case "paused":
      return ["resume", "cancel"];
    default:
      return [];
  }
}

export function canStart(runs: Run[] | null, goal: string) {
  return runs !== null && !!goal.trim() && !runs.some((run) => actionsFor(run.state).length);
}

export type Draft = { goal: string; strategy: Strategy; key?: string; runtime?: Runtime };
export type AnalysisIntent = {
  targetId: string;
  projectId: string;
  mode: AnalysisMode;
  lineId?: string;
  goal: string;
  strategy: Strategy;
  consume: () => void;
};

export function matchesIntent(scope: RunScope, intent: AnalysisIntent) {
  return (
    scope.targetId === intent.targetId &&
    scope.body.project_id === intent.projectId &&
    scope.body.analysis_mode === intent.mode &&
    scope.body.research_line_id === intent.lineId
  );
}

export function stageReason(reason: string, t: (key: string) => string) {
  switch (reason) {
    case "read_only_evidence_summary":
      return t("The model is summarizing static evidence without using tools.");
    case "unreviewed_draft_recorded":
      return t("Static evidence summary saved as a draft. Review pending.");
    case "provider_unavailable":
      return t("The model provider is unavailable.");
    case "provider_egress_blocked":
      return t("Outbound policy blocked the request to the model provider.");
    case "provider_request_failed":
      return t("The request to the model provider failed.");
    case "invalid_semantic_response":
      return t("The model returned an invalid static evidence summary.");
    case "input_budget_exceeded":
      return t("The static evidence exceeds the model input budget.");
    case "static_graph_unavailable":
      return t("The static analysis graph is unavailable.");
    case "static_baseline_empty":
      return t("The static baseline contains no evidence to summarize.");
    case "ledger_unavailable":
      return t("The evidence ledger is unavailable.");
    case "draft_binding_conflict":
      return t("The existing draft does not match this analysis.");
    case "project_unavailable":
      return t("The analysis project is unavailable.");
    case "task_binding_conflict":
      return t("The task binding conflicts with this analysis.");
    case "invalid_task_id":
      return t("The linked task ID is invalid.");
    case "task_not_reserved":
      return t("The task is not reserved for this analysis.");
    case "task_finalization_pending":
      return t("Waiting for the linked task to finish updating.");
    case "runtime_evidence_and_approval_required":
      return t("Waiting for runtime evidence and approval.");
    case "device_binding_unavailable":
      return t("Waiting for runtime evidence. Device binding is unavailable.");
    case "device_required":
      return t("Waiting for runtime evidence. A device is required.");
    case "runtime_host_required":
      return t("Waiting for runtime evidence. A runtime host is required.");
    case "reviewed_runtime_evidence":
      return t("Runtime evidence has been reviewed.");
    case "task_unsuccessful":
      return t("The linked task did not succeed.");
    case "awaiting_task_result":
      return t("Waiting for the linked task result.");
    case "approval_and_manual_start_required":
      return t("Approval and manual start are required.");
    case "task_blocked":
      return t("The linked task is blocked.");
    case "task_paused":
      return t("The linked task is paused.");
    case "report_snapshot_unavailable":
      return t("Report snapshot unavailable.");
    case "target_or_project_unavailable":
      return t("Sample or project unavailable.");
    case "line_unavailable":
      return t("Research line unavailable.");
    case "checking_local_sample":
      return t("Checking the local sample.");
    case "local_sample_unavailable":
      return t("Local sample unavailable.");
    case "sample_integrity_error":
      return t("Sample integrity check failed.");
    case "task_creation_reconciliation_required":
      return t("Task creation needs verification.");
    case "reserving_review_task":
      return t("Reserving a review task.");
    case "invalid_reserved_task":
      return t("The reserved task is invalid.");
    case "task_binding_unavailable":
      return t("Unable to link the task.");
    case "local_sha256_verified_task_bound":
      return t("Local SHA-256 verified. Task linked.");
    case "extracting_local_baseline":
      return t("Extracting the local baseline.");
    case "static_extraction_failed":
      return t("Static extraction failed.");
    case "shared_baseline_new_nodes":
      return t("New nodes in the shared baseline.");
    case "shared_baseline_cache_hit":
      return t("Reused the cached shared baseline.");
    case "static_strategy":
      return t("Static-only strategy selected.");
    case "scoped_evidence_gap_needs_assessment":
      return t("Evidence gaps in this scope need assessment.");
    case "no_confirmed_runtime_requirement":
      return t("No confirmed need for runtime analysis.");
    case "review_required":
      return t("Evidence review required.");
    case "project_delivery_not_ready":
      return t("Project delivery is not ready.");
    case "scoped_facts_reviewed_project_delivery_ready":
      return t("Facts in scope reviewed. Project ready for delivery.");
    case "restart_resume_required":
      return t("Service restarted. Resume the analysis to continue.");
    case "task_identity_unverified":
      return t("The linked task could not be verified.");
    case "task_finished_pending_evidence_review":
      return t("Task finished. Evidence review is pending.");
    case "task_status_unknown":
      return t("The linked task status is unknown.");
    case "paused_by_user":
      return t("Paused by user");
    case "cancelled_by_user":
      return t("Cancelled by user");
    default:
      return reason;
  }
}
export function editDraft(draft: Draft, change: Partial<Omit<Draft, "key">>): Draft {
  const next = { ...draft, ...change };
  if (next.strategy !== "auto") delete next.runtime;
  if (next.goal !== draft.goal || next.strategy !== draft.strategy || next.runtime !== draft.runtime) delete next.key;
  return next;
}

export function startRequest(scope: RunScope, runs: Run[] | null, draft: Draft, newKey: () => string) {
  if (!canStart(runs, draft.goal)) return null;
  const binding = runtimeBody(draft.strategy === "auto" ? draft.runtime : undefined);
  if (!binding) return null;
  const key = draft.key ?? newKey();
  return {
    path: scope.path,
    body: { ...scope.body, goal: draft.goal.trim(), strategy: draft.strategy, idempotency_key: key, ...binding },
  };
}

export function actionRequest(scope: RunScope, run: Run, action: RunAction, runtime?: Runtime) {
  if (!validRun(run, scope) || !actionsFor(run.state).includes(action)) return null;
  const binding = runtimeBody(action === "resume" && run.strategy === "auto" ? runtime : undefined);
  if (!binding) return null;
  return {
    path: `${scope.path}/${encodeURIComponent(run.id)}/${action}`,
    body: { ...scope.body, ...binding },
    runId: run.id,
  };
}
export type RunPost = NonNullable<ReturnType<typeof startRequest> | ReturnType<typeof actionRequest>>;

function record(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}
function timestamp(value: unknown) {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}
function validRuntime(value: unknown): value is Runtime {
  return (
    record(value) &&
    typeof value.host_id === "string" &&
    typeof value.device_id === "string" &&
    typeof value.package === "string" &&
    typeof value.branch === "string" &&
    typeof value.consent === "boolean"
  );
}
function validStage(value: unknown): value is Stage {
  return (
    record(value) &&
    stageIds.some((id) => id === value.id) &&
    stageStates.some((s) => s === value.status) &&
    typeof value.reason === "string" &&
    (value.started_at === undefined || timestamp(value.started_at)) &&
    (value.finished_at === undefined || timestamp(value.finished_at)) &&
    (value.evidence_count === undefined ||
      (typeof value.evidence_count === "number" &&
        Number.isSafeInteger(value.evidence_count) &&
        value.evidence_count >= 0))
  );
}
function validRun(value: unknown, scope: RunScope): value is Run {
  return (
    record(value) &&
    typeof value.id === "string" &&
    !!value.id.trim() &&
    value.target_id === scope.targetId &&
    value.project_id === scope.body.project_id &&
    value.analysis_mode === scope.body.analysis_mode &&
    value.research_line_id === (scope.body.research_line_id ?? "") &&
    typeof value.goal === "string" &&
    !!value.goal.trim() &&
    (value.strategy === "auto" || value.strategy === "static") &&
    (value.runtime === undefined || validRuntime(value.runtime)) &&
    runStates.some((state) => state === value.state) &&
    (value.task_id === undefined || typeof value.task_id === "string") &&
    timestamp(value.created_at) &&
    timestamp(value.updated_at) &&
    Array.isArray(value.stages) &&
    value.stages.length === stageIds.length &&
    value.stages.every(validStage) &&
    new Set(value.stages.map((stage) => stage.id)).size === stageIds.length
  );
}

// A partial list could hide an active run. Treat the whole response as unavailable in that case.
export function readRuns(data: unknown, scope: RunScope): Run[] | null {
  if (!record(data) || !Array.isArray(data.runs) || !data.runs.every((run) => validRun(run, scope))) return null;
  if (new Set(data.runs.map((run) => run.id)).size !== data.runs.length) return null;
  return [...data.runs].sort(
    (a, b) =>
      Number(!!actionsFor(b.state).length) - Number(!!actionsFor(a.state).length) ||
      Date.parse(b.created_at) - Date.parse(a.created_at),
  );
}

export function readPostedRun(data: unknown, scope: RunScope, post: RunPost): Run | null {
  if (!record(data) || !validRun(data.run, scope)) return null;
  const run = data.run;
  const expected = post.body.runtime;
  if (expected && (!run.runtime?.consent || !sameBinding(run.runtime, expected))) return null;
  if ("runId" in post) return run.id === post.runId ? run : null;
  if (!expected && run.runtime?.consent) return null;
  return run.goal === post.body.goal && run.strategy === post.body.strategy ? run : null;
}
