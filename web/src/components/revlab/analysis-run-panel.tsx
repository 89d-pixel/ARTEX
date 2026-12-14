"use client";

import * as React from "react";

import { ArrowUpRight, ChevronDown, Pause, Play, RefreshCw, Square } from "lucide-react";

import { Button } from "@/components/ui/button";
import { t } from "@/i18n";
import { apiFetch, errorMessage } from "@/lib/api-fetch";

import {
  type AnalysisIntent,
  actionRequest,
  actionsFor,
  canStart,
  type Draft,
  editDraft,
  matchesIntent,
  type Run,
  type RunAction,
  type RunPost,
  type RunScope,
  readPostedRun,
  readRuns,
  type Stage,
  stageIds,
  stageReason,
  startRequest,
} from "./analysis-runs";
import { RuntimeHistoryPanel } from "./runtime-history-panel";
import { useRuntimeSession } from "./runtime-session-context";
import { RuntimeSnapshotSection } from "./runtime-snapshot-section";

function statusLabel(status: Run["state"] | Stage["status"]) {
  return {
    pending: t("Pending"),
    queued: t("Queued"),
    running: t("Running"),
    waiting: t("Waiting"),
    paused: t("Paused"),
    failed: t("Failed"),
    completed: t("Completed"),
    cancelled: t("Cancelled"),
    skipped: t("Skipped"),
  }[status];
}

function statusColor(status: Run["state"] | Stage["status"]) {
  switch (status) {
    case "running":
      return "text-indigo-600 dark:text-indigo-300";
    case "completed":
      return "text-emerald-700 dark:text-emerald-400";
    case "paused":
    case "waiting":
      return "text-amber-700 dark:text-amber-400";
    case "failed":
      return "text-destructive";
    default:
      return "text-muted-foreground";
  }
}

function RunDetails({
  run,
  busy,
  revision,
  onAction,
  current,
  onSelectCurrent,
  onRuntimeWriting,
}: {
  run: Run;
  busy: boolean;
  current: boolean;
  onSelectCurrent: () => void;
  onRuntimeWriting: (active: boolean) => void;
  revision?: number;
  onAction: (action: RunAction) => void;
}) {
  const [expanded, setExpanded] = React.useState(false);
  const names = {
    inventory: t("Sample inventory"),
    static: t("Static analysis"),
    semantic: t("Semantic analysis"),
    dynamic: t("Dynamic analysis"),
    report: t("Report"),
  };
  const controls = {
    pause: [Pause, t("Pause")],
    resume: [Play, t("Resume")],
    cancel: [Square, t("Cancel run")],
  } as const;
  return (
    <div className="min-w-0 space-y-2 py-1" data-testid="analysis-run" data-run-id={run.id}>
      <div className="flex flex-wrap items-center gap-2">
        <strong className={statusColor(run.state)}>{statusLabel(run.state)}</strong>
        <span className="min-w-0 flex-1 basis-36 whitespace-pre-wrap [overflow-wrap:anywhere]">{run.goal}</span>
        {run.task_id?.trim() && (
          <a
            className="inline-flex max-w-full items-center gap-1 break-all text-indigo-600 hover:underline dark:text-indigo-300"
            href={`/function/tasks/detail?id=${encodeURIComponent(run.task_id)}`}
          >
            {t("Open task")} #{run.task_id}
            <ArrowUpRight className="size-3.5 shrink-0" />
          </a>
        )}
        <Button
          type="button"
          size="xs"
          variant="outline"
          disabled={busy || current}
          data-testid="runtime-select-run"
          onClick={onSelectCurrent}
        >
          {current ? t("Current runtime run") : t("Set as current run")}
        </Button>
        {actionsFor(run.state).map((action) => {
          const [Icon, label] = controls[action];
          return (
            <Button
              key={action}
              type="button"
              size="xs"
              variant="outline"
              disabled={busy}
              data-testid={`analysis-run-${action}`}
              onClick={() => onAction(action)}
            >
              <Icon />
              {label}
            </Button>
          );
        })}
      </div>
      <div className="flex flex-wrap gap-x-3 gap-y-1 text-muted-foreground">
        <span className="break-all">#{run.id}</span>
        <span>{run.strategy === "auto" ? t("Automatic") : t("Static only")}</span>
        <span>
          {t("Last activity")}: {new Date(run.updated_at).toLocaleString()}
        </span>
      </div>
      <ol className="grid grid-cols-[repeat(auto-fit,minmax(min(100%,9rem),1fr))] gap-2">
        {stageIds.map((id) => {
          const stage = run.stages.find((s) => s.id === id);
          if (!stage) return null;
          return (
            <li key={id} data-stage={id} className="min-w-0 space-y-1 border-t pt-1.5 [overflow-wrap:anywhere]">
              <div className="font-medium">{names[id]}</div>
              <span className={statusColor(stage.status)}>{statusLabel(stage.status)}</span>
              {stage.evidence_count !== undefined && (
                <span className="ml-2 text-muted-foreground">
                  {t("Evidence")}: {stage.evidence_count}
                </span>
              )}
              {stage.reason && (
                <p title={stage.reason} className="whitespace-pre-wrap text-muted-foreground">
                  {stageReason(stage.reason, t)}
                </p>
              )}
            </li>
          );
        })}
      </ol>
      <div className="min-w-0 border-t pt-1">
        <Button
          type="button"
          size="xs"
          variant="ghost"
          disabled={busy}
          aria-expanded={expanded}
          data-testid="runtime-toggle"
          onClick={() => setExpanded(!expanded)}
        >
          <ChevronDown className={expanded ? "rotate-180" : ""} />
          {t("Runtime snapshots")}
        </Button>
        {typeof run.runtime_state === "string" && run.runtime_state && (
          <span className="break-all text-muted-foreground">{stageReason(run.runtime_state, t)}</span>
        )}
        {expanded && current && (
          <RuntimeSnapshotSection run={run} revision={revision} disabled={busy} onWriting={onRuntimeWriting} />
        )}
        {expanded && !current && (
          <RuntimeHistoryPanel
            key={JSON.stringify([run.target_id, run.project_id, run.id, run.task_id])}
            run={run}
            revision={revision}
          />
        )}
      </div>
    </div>
  );
}

type Props = { scope: RunScope; revision?: number; onChanged: () => void; intent?: AnalysisIntent };

// The URL includes the complete scope. A change drops the draft and every old response together.
export function AnalysisRunPanel(props: Props) {
  return <ScopedRuns key={props.scope.listPath} {...props} />;
}

function ScopedRuns({ scope: initialScope, revision, onChanged, intent }: Props) {
  const runtimeSession = useRuntimeSession();
  const sessionWriting = React.useRef(false);
  sessionWriting.current = runtimeSession?.writing ?? false;
  const [scope] = React.useState(initialScope);
  const [runs, setRuns] = React.useState<Run[] | null>(null);
  const [draft, setDraft] = React.useState<Draft>({ goal: "", strategy: "auto" });
  const [failure, setFailure] = React.useState("");
  const [posting, setPosting] = React.useState(false);
  const [selectedRunId, setSelectedRunId] = React.useState("");
  const [runtimeWriting, setRuntimeWriting] = React.useState(false);
  const runtimeWrites = React.useRef(new Set<string>());
  const [loading, setLoading] = React.useState(false);
  const reading = React.useRef<AbortController | null>(null);
  const writing = React.useRef<AbortController | null>(null);
  const goalInput = React.useRef<HTMLTextAreaElement>(null);

  React.useEffect(() => {
    if (!intent || !matchesIntent(scope, intent)) return;
    if (!writing.current && runtimeWrites.current.size === 0) {
      setDraft((previous) => editDraft(previous, { goal: intent.goal, strategy: intent.strategy, runtime: undefined }));
      goalInput.current?.scrollIntoView({ block: "center" });
      goalInput.current?.focus({ preventScroll: true });
    }
    intent.consume();
  }, [intent, scope]);

  const refresh = React.useCallback(async () => {
    if (reading.current || writing.current || runtimeWrites.current.size > 0 || sessionWriting.current) return;
    const request = new AbortController();
    reading.current = request;
    const timer = setTimeout(() => request.abort(), 30000);
    setLoading(true);
    try {
      const res = await apiFetch(scope.listPath, { method: "GET", cache: "no-store", signal: request.signal });
      if (!res.ok) throw Error(await errorMessage(res, t("Load failed")));
      const next = readRuns(await res.json(), scope);
      if (!next || request.signal.aborted) throw Error(t("Invalid analysis run response"));
      if (reading.current !== request || sessionWriting.current) return;
      setRuns(next);
      setFailure("");
    } catch (error) {
      if (reading.current !== request) return;
      setFailure(!request.signal.aborted && error instanceof Error ? error.message : t("Load failed"));
    } finally {
      clearTimeout(timer);
      if (reading.current === request) {
        reading.current = null;
        setLoading(false);
      }
    }
  }, [scope]);

  React.useEffect(() => {
    if (runtimeSession?.writing) {
      reading.current?.abort();
      reading.current = null;
      setLoading(false);
    } else void refresh();
  }, [runtimeSession?.writing, refresh]);

  const onRuntimeWriting = React.useCallback((runId: string, active: boolean) => {
    if (active) {
      runtimeWrites.current.add(runId);
      reading.current?.abort();
      reading.current = null;
      setLoading(false);
    } else runtimeWrites.current.delete(runId);
    setRuntimeWriting(runtimeWrites.current.size > 0);
  }, []);

  React.useEffect(() => {
    if (!runtimeWriting) void refresh();
  }, [runtimeWriting, refresh]);

  React.useEffect(() => {
    const poll = () => {
      if (!document.hidden) void refresh();
    };
    const timer = setInterval(poll, 15000);
    document.addEventListener("visibilitychange", poll);
    return () => {
      clearInterval(timer);
      document.removeEventListener("visibilitychange", poll);
      reading.current?.abort();
      writing.current?.abort();
      reading.current = writing.current = null;
    };
  }, [refresh]);

  React.useEffect(() => {
    // A workspace revision invalidates any list request issued before it.
    if (revision !== undefined) {
      reading.current?.abort();
      reading.current = null;
    }
    void refresh();
  }, [refresh, revision]);

  async function submit(post: RunPost | null) {
    if (!post || !runs || writing.current || runtimeWrites.current.size > 0 || sessionWriting.current) return;
    // A poll started before this command must never overwrite the command's result.
    reading.current?.abort();
    reading.current = null;
    setLoading(false);
    const request = new AbortController();
    writing.current = request;
    const timer = setTimeout(() => request.abort(), 30000);
    setPosting(true);
    if ("idempotency_key" in post.body) setDraft({ ...draft, key: post.body.idempotency_key });
    try {
      const res = await apiFetch(post.path, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(post.body),
        signal: request.signal,
      });
      if (!res.ok) throw Error(await errorMessage(res, t("Analysis request failed")));
      const run = readPostedRun(await res.json(), scope, post);
      if (!run || request.signal.aborted) throw Error(t("Invalid analysis run response"));
      if (writing.current !== request) return;
      setRuns([run, ...runs.filter((item) => item.id !== run.id)]);
      if (!("runId" in post)) setDraft({ goal: "", strategy: draft.strategy });
      onChanged();
    } catch (error) {
      if (writing.current !== request) return;
      setRuns(null);
      setFailure(!request.signal.aborted && error instanceof Error ? error.message : t("Analysis request failed"));
    } finally {
      clearTimeout(timer);
      if (writing.current === request) {
        writing.current = null;
        setPosting(false);
      }
    }
  }

  const details = (run: Run) => (
    <RunDetails
      key={JSON.stringify([run.id, run.task_id])}
      run={run}
      revision={revision}
      busy={posting || runtimeWriting || (runtimeSession?.writing ?? false)}
      current={run.id === (runtimeSession?.run?.id ?? selectedRunId)}
      onSelectCurrent={() => {
        setSelectedRunId(run.id);
        runtimeSession?.selectRun(run);
      }}
      onRuntimeWriting={(active) => onRuntimeWriting(run.id, active)}
      onAction={(action) => void submit(actionRequest(scope, run, action))}
    />
  );
  return (
    <section
      className="min-w-0 space-y-2 border-b pb-3"
      data-testid="analysis-runs"
      aria-label={t("Automatic analysis")}
    >
      <div className="flex flex-wrap items-center gap-2">
        <h4 className="font-semibold">{t("Automatic analysis")}</h4>
        <Button
          type="button"
          size="xs"
          variant="ghost"
          disabled={posting || runtimeWriting || loading}
          title={t("Refresh")}
          aria-label={t("Refresh")}
          onClick={() => void refresh()}
        >
          <RefreshCw className={loading ? "animate-spin" : ""} />
        </Button>
      </div>
      {!selectedRunId && (
        <p className="text-muted-foreground">
          {t("Select a current run to collect runtime snapshots. History browsing does not change it.")}
        </p>
      )}
      <form
        className="flex flex-wrap items-center gap-2"
        onSubmit={(event) => {
          event.preventDefault();
          void submit(startRequest(scope, runs, draft, () => crypto.randomUUID()));
        }}
      >
        <textarea
          ref={goalInput}
          rows={2}
          className="min-h-8 min-w-0 flex-1 basis-52 resize-y rounded-md border bg-background px-2 py-1"
          required
          disabled={posting || runtimeWriting}
          data-testid="analysis-run-goal"
          aria-label={t("Analysis goal")}
          placeholder={t("Analysis goal")}
          value={draft.goal}
          onChange={(e) => setDraft(editDraft(draft, { goal: e.target.value }))}
        />
        <select
          className="h-8 max-w-full rounded-md border bg-background px-2"
          disabled={posting || runtimeWriting}
          data-testid="analysis-run-strategy"
          aria-label={t("Analysis strategy")}
          value={draft.strategy}
          onChange={(e) => setDraft(editDraft(draft, { strategy: e.target.value === "static" ? "static" : "auto" }))}
        >
          <option value="auto">{t("Automatic")}</option>
          <option value="static">{t("Static only")}</option>
        </select>
        <Button
          type="submit"
          size="sm"
          data-testid="analysis-run-start"
          disabled={posting || runtimeWriting || !canStart(runs, draft.goal)}
        >
          <Play />
          {t("Start analysis")}
        </Button>
      </form>
      {failure && (
        <p role="alert" className="break-words text-destructive">
          {failure}
        </p>
      )}
      {!runs && !failure && <p role="status">{t("Loading…")}</p>}
      {runs?.length === 0 && <p className="text-muted-foreground">{t("No analysis runs in this scope")}</p>}
      {runs?.[0] && details(runs[0])}
      {runs && runs.length > 1 && (
        <details>
          <summary className="cursor-pointer text-muted-foreground">
            {t("Previous runs")} · {runs.length - 1}
          </summary>
          <div className="max-h-80 divide-y overflow-y-auto">{runs.slice(1).map(details)}</div>
        </details>
      )}
    </section>
  );
}
