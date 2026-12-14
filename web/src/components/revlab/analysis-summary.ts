export type AnalysisMode = "full" | "feature";
export type AnalysisSummary = {
  target_id: string;
  project_id?: string;
  mode: AnalysisMode;
  line_id?: string;
  question: string;
  state: string;
  last_activity_at?: string | null;
  last_result_at?: string | null;
  counts: { reviewed: number; unreviewed: number; hypotheses: number; conflicts: number; todos: number };
  conclusions: {
    id: string;
    title: string;
    body: string;
    ledger_status: string;
    node_ids: string[];
    updated_at?: string | null;
  }[];
  tasks: {
    id: string;
    analysis_mode?: AnalysisMode | "unknown";
    research_line_id?: string;
    name: string;
    status: string;
    updated_at?: string | null;
    last_result_at?: string | null;
    blocker?: string;
  }[];
  pending_checks?: { id: string; line_id: string; title: string }[];
  scope_node_ids: string[];
  warnings: string[];
};
export function analysisScopeKey(target: string, project = "") {
  return JSON.stringify(["revlab-analysis-scope", target, project]);
}
export function analysisScopeQuery(mode: AnalysisMode, project?: string, line?: string) {
  if (mode === "feature" && !line?.trim()) return null;
  const query = new URLSearchParams({ mode });
  if (project) query.set("project_id", project);
  if (mode === "feature") query.set("line_id", line!);
  return query.toString();
}
function hasText(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

function validDate(value: unknown): boolean {
  return value == null || (hasText(value) && Number.isFinite(Date.parse(value)));
}

export function validAnalysisSummary(
  value: unknown,
  target: string,
  mode: AnalysisMode,
  project?: string,
  line?: string,
): value is AnalysisSummary {
  if (!value || typeof value !== "object") return false;
  const x = value as AnalysisSummary;
  if (!target || (mode === "feature" && !line?.trim())) return false;
  if (!Array.isArray(x.scope_node_ids) || !x.scope_node_ids.every(hasText)) return false;
  const scope = new Set(x.scope_node_ids);
  if (
    !Array.isArray(x.conclusions) ||
    !x.conclusions.every(
      (c) =>
        c &&
        hasText(c.id) &&
        typeof c.title === "string" &&
        typeof c.body === "string" &&
        typeof c.ledger_status === "string" &&
        validDate(c.updated_at) &&
        Array.isArray(c.node_ids) &&
        c.node_ids.every((id) => scope.has(id)) &&
        (c.ledger_status !== "reviewed" || (c.node_ids.length > 0 && (hasText(c.title) || hasText(c.body)))),
    )
  )
    return false;
  const reviewed = x.conclusions.filter((c) => c.ledger_status === "reviewed").length;
  return (
    x.target_id === target &&
    x.mode === mode &&
    (x.project_id ?? "") === (project ?? "") &&
    (x.line_id ?? "") === (mode === "feature" ? line : "") &&
    typeof x.question === "string" &&
    ["not_started", "running", "paused", "blocked", "partial", "reviewed", "failed", "unknown"].includes(x.state) &&
    validDate(x.last_activity_at) &&
    validDate(x.last_result_at) &&
    !!x.counts &&
    ["reviewed", "unreviewed", "hypotheses", "conflicts", "todos"].every(
      (k) => Number.isSafeInteger(x.counts[k as keyof typeof x.counts]) && x.counts[k as keyof typeof x.counts] >= 0,
    ) &&
    new Set(x.conclusions.map((item) => item.id)).size === x.conclusions.length &&
    reviewed === x.counts.reviewed &&
    x.conclusions.length - reviewed <= x.counts.unreviewed &&
    (x.state !== "reviewed" ||
      (reviewed >= (mode === "full" ? 2 : 1) &&
        x.counts.unreviewed === 0 &&
        x.counts.hypotheses === 0 &&
        x.counts.conflicts === 0 &&
        x.counts.todos === 0)) &&
    Array.isArray(x.tasks) &&
    new Set(x.tasks.map((task) => task?.id)).size === x.tasks.length &&
    x.tasks.every(
      (task) =>
        task &&
        hasText(task.id) &&
        (task.research_line_id === undefined || typeof task.research_line_id === "string") &&
        (task.analysis_mode === undefined ||
          task.analysis_mode === "unknown" ||
          (task.analysis_mode === "feature" && hasText(task.research_line_id)) ||
          (task.analysis_mode === "full" && !task.research_line_id)) &&
        (mode !== "feature" ||
          (task.analysis_mode !== "full" && (task.research_line_id === undefined || task.research_line_id === line))) &&
        typeof task.name === "string" &&
        typeof task.status === "string" &&
        (task.blocker == null || typeof task.blocker === "string") &&
        validDate(task.updated_at) &&
        validDate(task.last_result_at),
    ) &&
    (x.pending_checks === undefined ||
      (Array.isArray(x.pending_checks) &&
        x.pending_checks.length === x.counts.todos &&
        x.pending_checks.every(
          (item) =>
            item &&
            hasText(item.id) &&
            hasText(item.title) &&
            hasText(item.line_id) &&
            (mode !== "feature" || item.line_id === line),
        ) &&
        new Set(x.pending_checks.map((item) => item.id)).size === x.pending_checks.length)) &&
    Array.isArray(x.warnings) &&
    x.warnings.every(hasText)
  );
}

export function visibleResearchTasks(summary: AnalysisSummary, lineID?: string) {
  return summary.tasks.filter((task) => !task.research_line_id || task.research_line_id === lineID);
}

export function taskState(task: { status?: string; paused?: boolean; queued?: boolean }) {
  const status = task.status?.trim().toLowerCase();
  if (task.paused || status === "paused") return "paused";
  if (task.queued || status === "queued") return "queued";
  if (status === "error") return "failed";
  if (status === "finished" || status === "succeeded" || status === "done") return "completed";
  if (status === "timed_out") return "timeout";
  if (status === "canceled" || status === "aborted" || status === "stopped") return "cancelled";
  return status || "unknown";
}

export function displayAnalysisState(summary: AnalysisSummary) {
  if (
    ["partial", "unknown"].includes(summary.state) &&
    summary.counts.todos > 0 &&
    !summary.last_result_at &&
    !summary.tasks.some((task) => ["created", "queued"].includes(taskState(task))) &&
    summary.counts.reviewed + summary.counts.unreviewed + summary.counts.conflicts + summary.counts.hypotheses === 0
  ) {
    return "pending_checks";
  }
  // Older servers may report not_started when a task exists but has no results.
  if (!summary.tasks.length || !["unknown", "not_started"].includes(summary.state)) return summary.state;
  const status = summary.tasks[0].status;
  if (status === "created" || status === "queued") return status;
  return "unknown";
}
