"use client";
import * as React from "react";

import {
  ArrowUpRight,
  CircleDashed,
  Clock3,
  FileSearch,
  Layers,
  ListChecks,
  Plus,
  RefreshCw,
  Target,
} from "lucide-react";

import { Button } from "@/components/ui/button";
import { t } from "@/i18n";
import { apiFetch, errorMessage } from "@/lib/api-fetch";

import { AnalysisRunPanel } from "./analysis-run-panel";
import { type AnalysisIntent, runScope } from "./analysis-runs";
import {
  type AnalysisMode,
  type AnalysisSummary,
  analysisScopeQuery,
  displayAnalysisState,
  taskState,
  validAnalysisSummary,
  visibleResearchTasks,
} from "./analysis-summary";
import type { RevlabResearchLine, RevlabTarget } from "./types";

type Props = {
  intent?: AnalysisIntent;
  targetId: string;
  projectId?: string;
  mode: AnalysisMode;
  lineId?: string;
  revision?: number;
  lines: RevlabResearchLine[];
  onMode: (mode: AnalysisMode) => void;
  onLine: (id: string) => void;
  onResearch: () => void;
  onTask: () => void;
  onNode: (id: string) => void;
};
function useAnalysisSummary(p: Pick<Props, "targetId" | "mode" | "projectId" | "lineId">, revision?: number) {
  const [data, setData] = React.useState<AnalysisSummary | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");
  const [reload, retry] = React.useReducer((n: number) => n + 1, 0);
  const query = analysisScopeQuery(p.mode, p.projectId, p.lineId);
  const identity = JSON.stringify([p.targetId, query]);
  const [loaded, setLoaded] = React.useState("");
  // biome-ignore lint/correctness/useExhaustiveDependencies: reload and revision are explicit refresh triggers.
  React.useEffect(() => {
    let live = true;
    let request: AbortController | undefined;
    setData(null);
    setLoaded("");
    setError("");
    if (!query) {
      setLoading(false);
      return () => {
        live = false;
        request?.abort();
      };
    }
    let inFlight = false;
    async function fetchSummary() {
      if (!live || inFlight) return;
      inFlight = true;
      const ctl = new AbortController();
      request = ctl;
      const deadline = setTimeout(() => ctl.abort(), 30000);
      setLoading(true);
      try {
        const res = await apiFetch("/revlab/targets/" + encodeURIComponent(p.targetId) + "/analysis-summary?" + query, {
          signal: ctl.signal,
        });
        if (!res.ok) throw Error(await errorMessage(res, t("Load failed")));
        const body = await res.json();
        if (!validAnalysisSummary(body, p.targetId, p.mode, p.projectId, p.lineId))
          throw Error(t("Analysis scope mismatch"));
        if (live) {
          setData(body);
          setLoaded(identity);
          setError("");
        }
      } catch (e) {
        if (live) {
          setData(null);
          setLoaded("");
          setError(!ctl.signal.aborted && e instanceof Error ? e.message : t("Load failed"));
        }
      } finally {
        clearTimeout(deadline);
        request = undefined;
        inFlight = false;
        if (live) setLoading(false);
      }
    }
    void fetchSummary();
    const refreshVisible = () => {
      if (!document.hidden) void fetchSummary();
    };
    const timer = setInterval(refreshVisible, 15000);
    document.addEventListener("visibilitychange", refreshVisible);
    return () => {
      live = false;
      request?.abort();
      clearInterval(timer);
      document.removeEventListener("visibilitychange", refreshVisible);
    };
  }, [identity, reload, query, p.mode, p.targetId, p.projectId, p.lineId, revision]);
  const current = loaded === identity ? data : null;
  return { current, error, loading, query, retry };
}

export function stateName(state: string) {
  const states: Record<string, string> = {
    created: t("Created"),
    queued: t("Queued"),
    done: t("Completed"),
    completed: t("Completed"),
    not_started: t("Not started"),
    running: t("Running"),
    paused: t("Paused"),
    blocked: t("Blocked"),
    partial: t("Partially answered"),
    pending_checks: t("Pending checks"),
    timeout: t("Timeout"),
    cancelled: t("Cancelled"),
    reviewed: t("Recorded conclusions reviewed"),
    failed: t("Failed"),
    unknown: t("Unknown"),
  };
  return Object.hasOwn(states, state) ? states[state] : t("Unknown");
}

const when = (s?: string | null) => (s && !Number.isNaN(Date.parse(s)) ? new Date(s).toLocaleString() : t("Unknown"));

function TaskRows({ tasks }: { tasks: AnalysisSummary["tasks"] }) {
  return (
    <ul className="max-h-32 min-w-0 divide-y overflow-y-auto" data-testid="research-task-rows">
      {tasks.map((task) => (
        <li key={task.id} className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1 py-1.5">
          <a
            className="inline-flex max-w-full items-center gap-1 break-all font-medium text-indigo-600 hover:underline dark:text-indigo-300"
            href={`/function/tasks/detail?id=${encodeURIComponent(task.id)}`}
            title={task.name || t("Open task")}
          >
            #{task.id}
            <ArrowUpRight className="size-3.5 shrink-0" />
          </a>
          <span className="font-medium">{stateName(taskState(task))}</span>
          <span className="text-muted-foreground">
            {task.analysis_mode === "feature"
              ? t("Feature focus")
              : task.analysis_mode === "full"
                ? t("Complete sample")
                : t("Scope unknown")}
          </span>
          <span className="text-muted-foreground">
            {t("Last activity")}: {when(task.updated_at)}
          </span>
          <span className="text-muted-foreground">
            {task.last_result_at
              ? `${t("Last substantive result")}: ${when(task.last_result_at)}`
              : t("No recorded result")}
          </span>
        </li>
      ))}
    </ul>
  );
}

export function ResearchStatus({
  target,
  projectId,
  line,
  revision,
  onReload,
  onSelect,
  onAdd,
}: {
  target: RevlabTarget;
  projectId?: string;
  line?: RevlabResearchLine;
  revision?: number;
  onReload: () => void;
  onSelect?: (id: string) => void;
  onAdd?: () => void;
}) {
  const { current, error, loading, retry } = useAnalysisSummary(
    { targetId: target.id, projectId, mode: "full" },
    revision,
  );
  const tasks = current ? visibleResearchTasks(current, line?.id) : [];
  const checks =
    line?.target_id === target.id && (line.project_id ?? "") === (projectId ?? "")
      ? line.entries.filter(
          (e) =>
            e.kind === "todo" &&
            e.target_id === target.id &&
            e.line_id === line.id &&
            (!e.applicable_target_id || e.applicable_target_id === target.id) &&
            e.ledger_status !== "conflicted" &&
            (e.title?.trim() || e.body?.trim()),
        )
      : [];
  return (
    <section data-testid="research-status" className="min-w-0 shrink-0 border-b pb-1 text-xs">
      <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1">
        <ListChecks className="size-4 text-muted-foreground" />
        <strong>{t("Tasks")}</strong>
        <span className="min-w-0 truncate text-muted-foreground" title={target.sha256}>
          {target.kind.toUpperCase()} · {target.sha256?.slice(0, 12) || target.id}
        </span>
        <span className="text-muted-foreground">
          {projectId ? t("Isolated view of current business project") : t("Outside a business project")}
        </span>
        {line && (
          <Button
            type="button"
            size="xs"
            variant="outline"
            className="ml-auto"
            data-testid="add-pending-check"
            disabled={!onAdd}
            onClick={onAdd}
          >
            <Plus />
            {t("Pending checks")}
          </Button>
        )}
        <Button
          type="button"
          size="xs"
          variant="ghost"
          className={line ? "" : "ml-auto"}
          disabled={loading}
          title={t("Refresh")}
          aria-label={t("Refresh")}
          onClick={() => {
            retry();
            onReload();
          }}
        >
          <RefreshCw className={loading ? "animate-spin" : ""} />
        </Button>
      </div>
      {error ? (
        <p className="break-words py-1 text-destructive" role="alert">
          {error}
        </p>
      ) : !current ? (
        <p role="status">{t("Loading…")}</p>
      ) : (
        <>
          {tasks.length > 0 ? (
            <TaskRows tasks={tasks} />
          ) : (
            <p className="py-1 text-muted-foreground">{t("No linked tasks in this scope")}</p>
          )}
          {tasks.some((task) => task.analysis_mode === "full") && (
            <p className="pb-1 text-amber-700 dark:text-amber-400">
              {t("Sample-wide tasks are not assigned to this line. Coverage is unconfirmed.")}
            </p>
          )}
        </>
      )}
      {checks.length > 0 && (
        <div
          className="flex max-h-24 flex-wrap items-center gap-x-3 gap-y-1 overflow-y-auto py-1"
          data-testid="line-pending-checks"
        >
          <span className="text-muted-foreground">
            {t("Pending checks")} · {checks.length}
          </span>
          {checks.map((e) => (
            <button
              key={e.id}
              type="button"
              className="inline-flex min-w-0 max-w-full items-center gap-1 text-left hover:underline disabled:opacity-60"
              disabled={!onSelect}
              onClick={() => onSelect?.(e.id)}
            >
              <CircleDashed className="size-3.5 shrink-0 text-amber-600" />
              <span className="truncate" title={e.title || e.body}>
                {e.title || e.body}
              </span>
            </button>
          ))}
        </div>
      )}
    </section>
  );
}

export function AnalysisOutcomePanel(p: Props) {
  const lines = p.lines.filter(
    (line) => line.target_id === p.targetId && (line.project_id ?? "") === (p.projectId ?? ""),
  );
  const scope = runScope(p);
  const lineId = scope?.body.research_line_id;
  const { current, error, loading, query, retry } = useAnalysisSummary({ ...p, lineId }, p.revision);
  return (
    <section data-testid="analysis-outcome" className="min-w-0 rounded-xl border bg-card">
      <header className="flex flex-wrap items-center gap-2 border-b px-3 py-2">
        <Target className="size-4 text-indigo-500" />
        <h3 className="text-sm font-semibold">{t("Analysis objective and results")}</h3>
        <div className="ml-auto flex rounded-md border p-0.5">
          {(["full", "feature"] as const).map((mode) => (
            <Button
              key={mode}
              size="xs"
              variant={p.mode === mode ? "secondary" : "ghost"}
              aria-pressed={p.mode === mode}
              data-testid={"analysis-mode-" + mode}
              onClick={() => p.onMode(mode)}
            >
              {mode === "full" ? <Layers /> : <FileSearch />}
              {mode === "full" ? t("Complete sample") : t("Feature focus")}
            </Button>
          ))}
        </div>
      </header>
      <div className="space-y-3 p-3 text-xs">
        {p.mode === "feature" && (
          <div className="flex min-w-0 flex-wrap items-center gap-2">
            <select
              aria-label={t("Research line")}
              data-testid="analysis-line"
              className="h-8 min-w-0 flex-1 rounded-md border bg-background px-2"
              value={lineId ?? ""}
              onChange={(e) => p.onLine(e.target.value)}
            >
              <option value="">{t("Select a research line")}</option>
              {lines.map((l) => (
                <option key={l.id} value={l.id}>
                  {l.title}
                </option>
              ))}
            </select>
            <Button size="xs" variant="outline" onClick={p.onResearch}>
              {t("Research")}
            </Button>
          </div>
        )}
        {!query && <p className="text-muted-foreground">{t("Select a research line to constrain the analysis.")}</p>}
        {scope && <AnalysisRunPanel scope={scope} revision={p.revision} onChanged={retry} intent={p.intent} />}
        {error && (
          <p role="alert" className="break-words text-destructive">
            {error}
          </p>
        )}
        {loading && !current && <p role="status">{t("Loading…")}</p>}
        {current && (
          <>
            <div className="flex flex-wrap items-center gap-2">
              <strong className="min-w-0 flex-1 break-words">{current.question || t("No research goal saved")}</strong>
              <span data-testid="analysis-state" className="rounded-md bg-muted px-2 py-1">
                {stateName(displayAnalysisState(current))}
              </span>
            </div>
            {current.tasks.length > 0 && <TaskRows tasks={current.tasks} />}
            {p.mode === "full" && (
              <p className="text-muted-foreground">
                {t("Sample scope does not confirm coverage of every component or environment.")}
              </p>
            )}
            {!!current.pending_checks?.length && (
              <details>
                <summary className="cursor-pointer">
                  {t("Pending checks")} · {current.pending_checks.length}
                </summary>
                <ul className="max-h-40 list-disc overflow-y-auto pl-4">
                  {current.pending_checks.map((item) => (
                    <li key={item.id} className="break-words py-1">
                      {item.title}
                    </li>
                  ))}
                </ul>
              </details>
            )}
            <div className="flex flex-wrap gap-x-4 gap-y-1 text-muted-foreground">
              <span>
                {t("Reviewed")}: {current.counts.reviewed}
              </span>
              <span>
                {t("Awaiting review")}: {current.counts.unreviewed}
              </span>
              <span>
                {t("Hypotheses")}: {current.counts.hypotheses}
              </span>
              <span>
                {t("Conflicts")}: {current.counts.conflicts}
              </span>
              <span>
                {t("To-dos")}: {current.counts.todos}
              </span>
            </div>
            <div className="flex flex-wrap gap-x-4 gap-y-1 text-muted-foreground">
              <span className="inline-flex items-center gap-1">
                <Clock3 className="size-3" />
                {t("Last substantive result")}:{" "}
                {current.last_result_at ? when(current.last_result_at) : t("No recorded result")}
              </span>
              <span>
                {t("Last activity")}: {when(current.last_activity_at)}
              </span>
            </div>
            {current.conclusions.length > 0 ? (
              <div className="max-h-64 divide-y overflow-auto rounded-md border">
                {current.conclusions.map((c) => (
                  <div key={c.id} className="space-y-1 p-2">
                    <div className="flex items-start justify-between gap-2">
                      <b className="break-words">{c.title}</b>
                      <span className="shrink-0 text-muted-foreground">
                        {c.ledger_status === "reviewed" ? t("Reviewed") : t("Awaiting review")}
                      </span>
                    </div>
                    <p className="line-clamp-3 whitespace-pre-wrap break-words text-muted-foreground">{c.body}</p>
                    <div className="flex flex-wrap gap-1">
                      {c.node_ids.slice(0, 5).map((id) => (
                        <Button
                          key={id}
                          size="xs"
                          variant="outline"
                          className="max-w-full"
                          title={id}
                          onClick={() => p.onNode(id)}
                        >
                          <ArrowUpRight />
                          <span className="max-w-56 truncate">{id}</span>
                        </Button>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-muted-foreground">{t("No answer with evidence in this scope yet.")}</p>
            )}
            {current.tasks.some((x) => x.blocker) && (
              <ul className="space-y-1 text-amber-700 dark:text-amber-400">
                {current.tasks
                  .filter((x) => x.blocker)
                  .map((x) => (
                    <li key={x.id}>
                      #{x.id} · {x.blocker}
                    </li>
                  ))}
              </ul>
            )}
            {current.warnings.length > 0 && (
              <details>
                <summary className="cursor-pointer text-muted-foreground">
                  {t("Scope limitations")} · {current.warnings.length}
                </summary>
                <ul className="list-disc space-y-1 pl-4 pt-2 text-muted-foreground">
                  {current.warnings.map((w) => (
                    <li key={w}>{w}</li>
                  ))}
                </ul>
              </details>
            )}
            <p className="text-muted-foreground">
              {t("Node totals and activity do not prove the question is answered.")}
            </p>
          </>
        )}
        <div className="flex flex-wrap gap-2">
          <Button size="xs" variant="outline" onClick={p.onResearch}>
            {t("Research")}
          </Button>
          <Button size="xs" variant="outline" onClick={p.onTask}>
            {t("Tasks")}
          </Button>
          <Button size="xs" variant="ghost" disabled={loading || !query} onClick={retry}>
            <RefreshCw />
            {t("Refresh")}
          </Button>
        </div>
      </div>
    </section>
  );
}
