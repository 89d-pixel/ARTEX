type Project = { id: string; name: string };
type Task = { id: string; status: string };
type Run = { id: string; state: string; project_id?: string; research_line_id?: string; analysis_mode?: string };

export type DeleteCheck = {
  target_id: string;
  projects: Project[];
  tasks: Task[];
  active_runs: Run[];
  can_delete: boolean;
  requires_detach_confirmation: boolean;
};

function text(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

function validRows(rows: unknown, key: string): boolean {
  return (
    Array.isArray(rows) &&
    rows.every((row) => text(row?.id) && text(row[key])) &&
    new Set(rows.map((row) => row.id)).size === rows.length
  );
}

export function readDeleteCheck(value: unknown, targetId: string): DeleteCheck {
  const data = value as DeleteCheck | null;
  if (
    !data ||
    data.target_id !== targetId ||
    !text(targetId) ||
    !validRows(data.projects, "name") ||
    !validRows(data.tasks, "status") ||
    !validRows(data.active_runs, "state") ||
    typeof data.can_delete !== "boolean" ||
    data.requires_detach_confirmation !== data.projects.length > 0
  ) {
    throw new Error("Invalid deletion check");
  }
  return data;
}

const terminal = new Set([
  "completed",
  "failed",
  "error",
  "stopped",
  "canceled",
  "cancelled",
  "aborted",
  "finished",
  "succeeded",
  "done",
  "archived",
]);

export function blocksDelete(task: Task): boolean {
  return !terminal.has(task.status);
}

// null means blocked; an empty list is a normal DELETE, never a force request.
export function confirmedDetachIds(check: DeleteCheck | null, checked: boolean): string[] | null {
  if (!check?.can_delete || check.active_runs.length || check.tasks.some(blocksDelete)) return null;
  if (check.projects.length && !checked) return null;
  return check.projects.map((project) => project.id);
}

export function deletePath(targetId: string, detachIds: readonly string[]): string {
  const path = `/targets/${encodeURIComponent(targetId)}`;
  if (!detachIds.length) return path;
  const query = new URLSearchParams({ force: "1" });
  for (const id of detachIds) query.append("detach_project", id);
  return `${path}?${query}`;
}

export function runWorkspace(targetId: string, run: Run): string {
  const query = new URLSearchParams({ view: "workspace", project: targetId, sub: "overview" });
  if (run.project_id) query.set("bp", run.project_id);
  return `/function/revlab?${query}`;
}
