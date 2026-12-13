"use client";
import * as React from "react";
import { ArrowUpRight, RefreshCw, Target, Layers, FileSearch, Clock3 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { t } from "@/i18n";
import { apiFetch, errorMessage } from "@/lib/api-fetch";
import { analysisScopeQuery, validAnalysisSummary, type AnalysisMode, type AnalysisSummary } from "./analysis-summary";
import type { RevlabResearchLine } from "./types";
type Props = {
  targetId: string;
  projectId?: string;
  mode: AnalysisMode;
  lineId?: string;
  lines: RevlabResearchLine[];
  onMode: (mode: AnalysisMode) => void;
  onLine: (id: string) => void;
  onResearch: () => void;
  onTask: () => void;
  onNode: (id: string) => void;
};
export function AnalysisOutcomePanel(p: Props) {
  const [data, setData] = React.useState<AnalysisSummary | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");
  const [reload, retry] = React.useReducer((n: number) => n + 1, 0);
  const query = analysisScopeQuery(p.mode, p.projectId, p.lineId);
  const identity = JSON.stringify([p.targetId, query]);
  const [loaded, setLoaded] = React.useState("");
  React.useEffect(() => {
    let live = true;
    const ctl = new AbortController();
    setData(null);
    setLoaded("");
    setError("");
    if (!query) {
      setLoading(false);
      return () => {
        live = false;
        ctl.abort();
      };
    }
    async function fetchSummary() {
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
          setError(e instanceof Error ? e.message : t("Load failed"));
        }
      } finally {
        if (live) setLoading(false);
      }
    }
    void fetchSummary();
    const timer = setInterval(() => {
      if (!document.hidden) void fetchSummary();
    }, 15000);
    return () => {
      live = false;
      ctl.abort();
      clearInterval(timer);
    };
  }, [identity, reload]);
  const current = loaded === identity ? data : null;
  const states: Record<string, string> = {
    not_started: t("Not started"),
    running: t("Running"),
    paused: t("Paused"),
    blocked: t("Blocked"),
    partial: t("Partially answered"),
    reviewed: t("Reviewed"),
    failed: t("Failed"),
    unknown: t("Unknown"),
  };
  const when = (s?: string | null) => (s && !Number.isNaN(Date.parse(s)) ? new Date(s).toLocaleString() : t("Unknown"));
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
              value={p.lineId ?? ""}
              onChange={(e) => p.onLine(e.target.value)}
            >
              <option value="">{t("Select a research line")}</option>
              {p.lines.map((l) => (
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
                {states[current.state] ?? t("Unknown")}
              </span>
            </div>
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
                {t("Last substantive result")}: {when(current.last_result_at)}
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
