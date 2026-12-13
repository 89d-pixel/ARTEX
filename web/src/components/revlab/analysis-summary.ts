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
    updated_at?: string;
  }[];
  tasks: { id: string; name: string; status: string; updated_at?: string; last_result_at?: string; blocker?: string }[];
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
export function validAnalysisSummary(
  value: unknown,
  target: string,
  mode: AnalysisMode,
  project?: string,
  line?: string,
): value is AnalysisSummary {
  if (!value || typeof value !== "object") return false;
  const x = value as AnalysisSummary;
  return (
    x.target_id === target &&
    x.mode === mode &&
    (x.project_id || "") === (project || "") &&
    (mode !== "feature" || x.line_id === line) &&
    !!x.counts &&
    ["reviewed", "unreviewed", "hypotheses", "conflicts", "todos"].every(
      (k) => Number.isSafeInteger(x.counts[k as keyof typeof x.counts]) && x.counts[k as keyof typeof x.counts] >= 0,
    ) &&
    Array.isArray(x.conclusions) &&
    Array.isArray(x.tasks) &&
    Array.isArray(x.scope_node_ids) &&
    Array.isArray(x.warnings)
  );
}
