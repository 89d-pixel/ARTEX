"use client";

import * as React from "react";

import Link from "next/link";

import {
  ActivityIcon,
  AlertTriangleIcon,
  ArrowRightIcon,
  BinaryIcon,
  CheckIcon,
  CircleDashedIcon,
  CircleDotIcon,
  Code2Icon,
  FileTextIcon,
  GitBranchIcon,
  GitMergeIcon,
  type LucideIcon,
  MonitorPlayIcon,
  PackageCheckIcon,
  RefreshCwIcon,
  SparklesIcon,
  WaypointsIcon,
} from "lucide-react";

import { t } from "@/i18n";
import { cn } from "@/lib/utils";

import { stateName } from "./analysis-outcome-panel";
import { taskState } from "./analysis-summary";
import { summarizeLedgerEvidence } from "./contract-utils";
import { isAndroidTarget, isMobileTarget } from "./device-meta";
import type { LaunchTaskRequest } from "./launch-task-dialog";
import type {
  RevlabDevice,
  RevlabHost,
  RevlabProjectTask,
  RevlabProtectionPostureSummary,
  RevlabResearchWorkspace,
  RevlabTarget,
} from "./types";

export type WorkflowSub = "overview" | "code" | "graph" | "structs" | "screen" | "research" | "tasks" | "report";

export interface WorkflowOpenOptions {
  /** Stage 1: scroll/focus Artifact Identity & environment readiness card on Overview. */
  focusIdentity?: boolean;
  /** Stage 4: open CallGraph focused on static + dynamic cross-validation perspective. */
  focusCross?: boolean;
}

/**
 * Signals that only the call graph knows. The page fetches them once per relevant
 * change (project switch, task start/finish, node count change) — never on a timer —
 * so undefined means "not loaded yet", and error means "fetch failed (retryable)", NEVER "zero".
 */
export interface WorkflowGraphSignals {
  /** Authoritative total node count aligned with CallGraph & Report. */
  totalNodeCount?: number;
  /** Call-graph methods dynamically verified (stats.dynamic_verified_count / D: badge parity). */
  dynamicHitCount?: number;
  /** Feature flows that contain at least one dynamically hit node, i.e. static chains confirmed at runtime. */
  crossFlowCount?: number;
  /** Dynamically hit nodes that also carry a semantic (human / AI) name. */
  mappedSymbolCount?: number;
  /** Protection posture summary if available. */
  protectionSummary?: RevlabProtectionPostureSummary | null;
  loading?: boolean;
  /** Non-null when signal fetch failed; never treat as 0. */
  error?: string | null;
  onRetry?: () => void;
}

export type StageState =
  | "not_started"
  | "in_progress"
  | "partial"
  | "verified"
  | "error"
  | "loading"
  | "unknown"
  | "no_records";
type StageId = "ingest" | "static" | "dynamic" | "cross" | "report";

interface StageAction {
  label: string;
  run: () => void;
  variant?: "primary" | "retry" | "view";
}

interface Stage {
  id: StageId;
  index: number;
  title: string;
  icon: LucideIcon;
  state: StageState;
  detail: string;
  /** Amber text for "something needs attention" (e.g. mobile sample in, no device). */
  warn?: boolean;
  sub: WorkflowSub;
  openOpts?: WorkflowOpenOptions;
  action?: StageAction;
}

interface WorkflowPipelineProps {
  project: RevlabTarget;
  boundDevice?: RevlabDevice;
  hosts: RevlabHost[];
  tasks: RevlabProjectTask[];
  taskStatus?: "loading" | "error" | "ready";
  research: RevlabResearchWorkspace | null;
  graph?: WorkflowGraphSignals;
  onOpenSub: (sub: WorkflowSub, opts?: WorkflowOpenOptions) => void;
  onLaunchTask?: (req: LaunchTaskRequest) => void;
}

function taskDetailHref(id: string): string {
  return `/function/tasks/detail?id=${encodeURIComponent(id)}`;
}

/** Empty strings count as missing: a cleared research goal is "" on the server. */
function firstNonEmpty(...values: (string | undefined)[]): string | undefined {
  return values.find((v) => v?.trim());
}

function environmentText(boundDevice: RevlabDevice | undefined, onlineHosts: number, mobile: boolean): string {
  if (mobile) {
    if (boundDevice) return boundDevice.online ? t("Device bound") : t("Bound device offline");
    return onlineHosts > 0
      ? t("Hosts online: {count} · No device bound", { count: onlineHosts })
      : t("No host connected");
  }
  return onlineHosts > 0
    ? t("Hosts online: {count} · Host toolchain ready", { count: onlineHosts })
    : t("No host connected");
}

interface Derived {
  stages: Stage[];
  headline: { text: string; tone: "active" | "verified" | "partial" | "error" | "idle" };
  runningCount: number;
  firstRunningId?: string;
}

function deriveWorkflow(props: WorkflowPipelineProps): Derived {
  const { project, boundDevice, hosts, tasks, research, graph, onLaunchTask } = props;
  const mobile = isMobileTarget(project);
  const android = isAndroidTarget(project);

  // A task is linked to a sample, not to a workflow stage. Names and phases are not evidence.
  const taskStatus = props.taskStatus ?? "ready";
  const visibleTasks = taskStatus === "ready" ? tasks : [];
  const runningTasks = visibleTasks.filter((task) => taskState(task) === "running");
  const runningCount = runningTasks.length;
  const firstRunningId = runningTasks[0]?.id;
  const latest = visibleTasks[0];
  const taskText =
    taskStatus === "error"
      ? t("Read failed")
      : taskStatus === "loading"
        ? t("Loading…")
        : latest
          ? t("Latest task #{id} ({status})", { id: latest.id, status: stateName(taskState(latest)) })
          : t("No linked tasks in this scope");
  const canStart =
    taskStatus === "ready" &&
    !visibleTasks.some((task) =>
      ["running", "queued", "created", "paused", "blocked", "unknown"].includes(taskState(task)),
    );

  // ---- static / dynamic facts (NEVER treat fetch failure as 0) ----
  const nodeCount = graph?.totalNodeCount;
  const edgeCount = project.edge_count ?? 0;
  const flowCount = project.flow_count ?? 0;
  const hasStatic = nodeCount != null && nodeCount > 0;
  const graphError = graph?.error ?? null;
  const dynamicHits = graph?.dynamicHitCount;
  const hasDynamic = typeof dynamicHits === "number" && dynamicHits > 0;
  const verifiedText = t("{count} dynamically verified", { count: dynamicHits ?? "—" });
  const crossFlows = graph?.crossFlowCount ?? 0;
  const mapped = graph?.mappedSymbolCount ?? 0;

  // ---- research ----
  const lineCount = research ? research.lines.length : (project.research_line_count ?? 0);
  const allEntries = research ? research.lines.flatMap((l) => l.entries) : [];
  const entryCount = research ? allEntries.length : (project.research_entry_count ?? 0);
  const { checkpointCount, conflictCount, verified: ledgerVerified } = summarizeLedgerEvidence(allEntries);
  const factCount = research ? allEntries.filter((e) => e.kind === "fact").length : 0;
  const goal = firstNonEmpty(research?.research_goal, project.research_goal);

  const launch = (template: LaunchTaskRequest["template"], researchGoal?: string) =>
    onLaunchTask?.({
      target: project,
      researchGoal: researchGoal ?? goal,
      template,
      analysisStrategy: template === "full_mapping" ? "static" : "auto",
    });

  // ---- stage 1: intake & environment ----
  const onlineHosts = hosts.filter((h) => h.online).length;
  const hasSample = [project.sha256, project.rel_path, project.filename].some(Boolean);
  const envReady = mobile ? Boolean(boundDevice?.online) : onlineHosts > 0;
  const ingestState: StageState = !hasSample ? "not_started" : envReady ? "verified" : "partial";
  const ingest: Stage = {
    id: "ingest",
    index: 1,
    title: t("Sample intake and environment readiness"),
    icon: PackageCheckIcon,
    state: ingestState,
    detail: hasSample
      ? t("Sample imported · {environment}", { environment: environmentText(boundDevice, onlineHosts, mobile) })
      : t("Waiting for sample upload"),
    warn: hasSample && mobile && !boundDevice?.online,
    sub: "overview",
    openOpts: { focusIdentity: true },
  };

  // ---- stage 2: static analysis (indexed != verified!) ----
  const staticVerified = hasStatic && (flowCount > 0 || crossFlows > 0 || mapped > 0);
  const staticState: StageState = graphError
    ? "error"
    : graph?.loading
      ? "loading"
      : nodeCount == null
        ? "unknown"
        : staticVerified
          ? "verified"
          : hasStatic
            ? "partial"
            : "not_started";
  let staticDetail = t("Not started · No static model yet");
  if (graphError) {
    staticDetail = t("Failed to read graph signals (retryable)");
  } else if (graph?.loading || nodeCount == null) {
    staticDetail = graph?.loading ? t("Loading…") : t("Unknown");
  } else if (staticVerified) {
    staticDetail = t("Indexed {nodes} nodes · {flows} flows · {edges} edges", {
      nodes: nodeCount,
      flows: flowCount,
      edges: edgeCount,
    });
  } else if (hasStatic) {
    staticDetail = t("Indexed {nodes} nodes · awaiting cross-validation", { nodes: nodeCount });
  }
  const staticStage: Stage = {
    id: "static",
    index: 2,
    title: t("Static analysis"),
    icon: BinaryIcon,
    state: staticState,
    detail: staticDetail,
    sub: "code",
    action:
      staticState === "not_started" && canStart && onLaunchTask
        ? { label: t("Start static analysis"), run: () => launch("full_mapping") }
        : undefined,
  };

  // Keep sample task lifecycle separate from runtime evidence, including paused jobs.
  const dynamicVerified = hasDynamic && (crossFlows > 0 || mapped > 0);
  const dynamicState: StageState = graphError
    ? "error"
    : graph?.loading
      ? "loading"
      : dynamicHits == null || !Number.isSafeInteger(dynamicHits) || dynamicHits < 0
        ? "unknown"
        : dynamicVerified
          ? "verified"
          : hasDynamic
            ? "partial"
            : "no_records";
  const dynamicDetail = graphError
    ? t("Failed to read graph signals (retryable)")
    : graph?.loading
      ? t("Counting runtime hits…")
      : hasDynamic
        ? verifiedText
        : taskText;
  const dynamicStage: Stage = {
    id: "dynamic",
    index: 3,
    title: mobile ? t("Dynamic analysis") : t("Dynamic trace & emulation"),
    icon: ActivityIcon,
    state: dynamicState,
    detail: dynamicDetail,
    sub: mobile ? "screen" : "structs",
    action:
      graphError && graph?.onRetry
        ? { label: t("Retry"), run: graph.onRetry, variant: "retry" }
        : { label: t("View tasks"), run: () => props.onOpenSub("tasks"), variant: "view" },
  };

  // ---- stage 4: static & dynamic cross-validation (platform-neutral wording) ----
  const crossReady = hasStatic && hasDynamic;
  const crossVerified = crossReady && (crossFlows > 0 || mapped > 0);
  const crossState: StageState = graphError
    ? "error"
    : graph?.loading
      ? "loading"
      : dynamicHits == null || nodeCount == null
        ? "unknown"
        : crossVerified
          ? "verified"
          : crossReady
            ? "partial"
            : "not_started";
  const mappedSuffix = mapped > 0 ? ` · ${t("Symbol mappings: {count}", { count: mapped })}` : "";
  let crossDetail = hasStatic
    ? t("Waiting for runtime hits to cross-validate")
    : t("Static model and runtime hits required");
  if (graphError) {
    crossDetail = t("Failed to read graph signals (retryable)");
  } else if (crossState === "loading" || crossState === "unknown") {
    crossDetail = stateLabel(crossState);
  } else if (crossVerified && crossFlows > 0) {
    crossDetail = `${t("Cross-validated")} · ${t("Cross-validated flows: {count}", { count: crossFlows })}${mappedSuffix}`;
  } else if (crossVerified) {
    crossDetail = `${t("Cross-validated")}${mappedSuffix}`;
  } else if (crossReady) {
    crossDetail = `${t("Static and dynamic results ready · Awaiting flow correlation")}${mappedSuffix}`;
  }
  const layerHint = android ? t("Java/JNI/Native cross-layer chains") : t("static and runtime call chains");
  const crossGoal = `${t("Static and dynamic cross-validation")}: ${t("Correlate dynamically hit methods with static call chains and complete {scope} and symbol semantics.", { scope: layerHint })}${goal ? `\n${t("Research Goal")}: ${goal}` : ""}`;
  const crossStage: Stage = {
    id: "cross",
    index: 4,
    title: t("Static & dynamic cross-validation"),
    icon: GitMergeIcon,
    state: crossState,
    detail: crossDetail,
    sub: "graph",
    openOpts: { focusCross: true },
    action:
      graphError && graph?.onRetry
        ? { label: t("Retry"), run: graph.onRetry, variant: "retry" }
        : crossReady && canStart && !graph?.loading && !crossVerified && onLaunchTask
          ? { label: t("Start cross-validation"), run: () => launch("custom", crossGoal) }
          : undefined,
  };

  // ---- stage 5: evidence & report (entryCount > 0 is partial, NOT done!) ----
  const hasEvidence = allEntries.some((entry) => entry.kind !== "todo");
  const reportVerified = !graphError && !graph?.loading && dynamicHits != null && ledgerVerified;
  const reportState: StageState = reportVerified ? "verified" : hasEvidence ? "partial" : "not_started";
  const checkpointSuffix = checkpointCount > 0 ? ` · ${t("Checkpoints: {count}", { count: checkpointCount })}` : "";
  const conflictSuffix = conflictCount > 0 ? ` · ${t("Open conflicts: {count}", { count: conflictCount })}` : "";
  const reportDetail = reportVerified
    ? `${t("Verified conclusions: {checkpoints} checkpoints · {entries} evidence items", { checkpoints: checkpointCount, entries: entryCount })}`
    : hasEvidence
      ? `${t("Recorded {entries} items · {lines} threads", { entries: entryCount, lines: lineCount })}${factCount > 0 ? ` · ${t("{count} facts", { count: factCount })}` : ""}${checkpointSuffix}${conflictSuffix}`
      : t("No evidence yet · Click to add research notes");
  const reportStage: Stage = {
    id: "report",
    index: 5,
    title: t("Evidence and consolidated report"),
    icon: FileTextIcon,
    state: reportState,
    detail: reportDetail,
    warn: conflictCount > 0,
    sub: "report",
  };

  // ---- headline: honest current posture ----
  let headline: Derived["headline"];
  if (graphError) {
    headline = { text: t("Graph signal read failed — retry to verify progress"), tone: "error" };
  } else if (taskStatus !== "ready" || (latest && !["completed", "cancelled"].includes(taskState(latest)))) {
    headline = {
      text: taskText,
      tone:
        taskStatus === "error" || (latest && taskState(latest) === "failed")
          ? "error"
          : latest && taskState(latest) === "running"
            ? "active"
            : "idle",
    };
  } else if (crossVerified && reportVerified) {
    headline = { text: t("Cross-validated and ready for formal delivery"), tone: "verified" };
  } else if (crossVerified) {
    headline = { text: t("Cross-validated · awaiting verified checkpoints"), tone: "partial" };
  } else if (crossReady) {
    headline = { text: t("Static & dynamic data ready · awaiting correlation"), tone: "partial" };
  } else if (hasStatic) {
    headline = { text: t("Static model indexed · awaiting runtime verification"), tone: "partial" };
  } else if (hasDynamic) {
    headline = { text: t("Runtime hits captured · awaiting static model"), tone: "partial" };
  } else if (hasSample) {
    headline = { text: t("Sample ready, waiting for static analysis to start"), tone: "idle" };
  } else {
    headline = { text: t("Waiting for sample upload"), tone: "idle" };
  }

  return {
    stages: [ingest, staticStage, dynamicStage, crossStage, reportStage],
    headline,
    runningCount,
    firstRunningId,
  };
}

function quickLinks(mobile: boolean): { sub: WorkflowSub; label: string; icon: LucideIcon }[] {
  const list: { sub: WorkflowSub; label: string; icon: LucideIcon }[] = [
    { sub: "code", label: t("Code"), icon: Code2Icon },
    { sub: "graph", label: t("Call graph"), icon: WaypointsIcon },
  ];
  if (mobile) {
    list.push({ sub: "screen", label: t("Screen mirroring"), icon: MonitorPlayIcon });
  }
  list.push(
    { sub: "research", label: t("Research"), icon: GitBranchIcon },
    { sub: "report", label: t("Report"), icon: FileTextIcon },
  );
  return list;
}

function stateLabel(state: StageState): string {
  if (state === "loading") return t("Loading…");
  if (state === "unknown") return t("Unknown");
  if (state === "no_records") return t("No runtime records");
  switch (state) {
    case "verified":
      return t("Verified");
    case "in_progress":
      return t("In progress");
    case "partial":
      return t("Partial");
    case "error":
      return t("Read failed");
    case "not_started":
    default:
      return t("Not started");
  }
}

function StageMarker({ state, index }: { state: StageState; index: number }) {
  if (state === "verified") {
    return (
      <span className="flex size-7 shrink-0 items-center justify-center rounded-full bg-emerald-500 text-white shadow-sm">
        <CheckIcon className="size-4" strokeWidth={3} />
      </span>
    );
  }
  if (state === "in_progress") {
    return (
      <span className="relative flex size-7 shrink-0 items-center justify-center">
        <span className="absolute inline-flex size-full animate-ping rounded-full bg-sky-400/60" />
        <span className="relative flex size-7 items-center justify-center rounded-full bg-sky-500 text-xs font-semibold text-white">
          {index}
        </span>
      </span>
    );
  }
  if (state === "partial") {
    return (
      <span className="flex size-7 shrink-0 items-center justify-center rounded-full border border-amber-500/60 bg-amber-500/15 text-xs font-semibold text-amber-700 dark:text-amber-300">
        {index}
      </span>
    );
  }
  if (state === "error") {
    return (
      <span className="flex size-7 shrink-0 items-center justify-center rounded-full bg-red-500/15 text-red-600 ring-1 ring-red-500/40 dark:text-red-400">
        <AlertTriangleIcon className="size-3.5" />
      </span>
    );
  }
  return (
    <span className="flex size-7 shrink-0 items-center justify-center rounded-full border border-dashed border-muted-foreground/40 text-xs font-medium text-muted-foreground">
      {index}
    </span>
  );
}

function StageCard({
  stage,
  onOpenSub,
}: {
  stage: Stage;
  onOpenSub: (sub: WorkflowSub, opts?: WorkflowOpenOptions) => void;
}) {
  const Icon = stage.icon;
  const label = stateLabel(stage.state);
  return (
    <div
      className={cn(
        "group flex h-full flex-col rounded-lg border transition-colors",
        stage.state === "verified" && "border-emerald-500/30 bg-emerald-500/[0.04] dark:bg-emerald-500/[0.06]",
        stage.state === "in_progress" &&
          "border-sky-500/50 bg-sky-500/[0.06] shadow-[0_0_0_1px_rgba(14,165,233,0.15)] dark:bg-sky-500/10",
        stage.state === "partial" && "border-amber-500/35 bg-amber-500/[0.04] dark:bg-amber-500/[0.06]",
        stage.state === "error" && "border-red-500/40 bg-red-500/[0.05] dark:bg-red-500/[0.08]",
        stage.state === "not_started" && "border-dashed bg-muted/20",
      )}
    >
      <button
        type="button"
        data-testid={`workflow-stage-${stage.index}`}
        data-stage-target={stage.sub}
        data-stage-state={stage.state}
        onClick={() => onOpenSub(stage.sub, stage.openOpts)}
        className="flex flex-1 items-start gap-2.5 rounded-lg p-3 text-left outline-none focus-visible:ring-2 focus-visible:ring-sky-500/50"
        aria-label={`${stage.title}: ${label}, ${stage.detail}`}
      >
        <StageMarker state={stage.state} index={stage.index} />
        <span className="flex min-w-0 flex-1 flex-col gap-1">
          <span className="flex items-center gap-1.5">
            <Icon
              className={cn(
                "size-3.5 shrink-0",
                stage.state === "verified" && "text-emerald-600 dark:text-emerald-400",
                stage.state === "in_progress" && "text-sky-600 dark:text-sky-400",
                stage.state === "partial" && "text-amber-600 dark:text-amber-400",
                stage.state === "error" && "text-red-600 dark:text-red-400",
                stage.state === "not_started" && "text-muted-foreground",
              )}
            />
            <span
              className={cn(
                "truncate text-[13px] font-semibold",
                stage.state === "not_started" && "text-muted-foreground",
              )}
            >
              {stage.title}
            </span>
          </span>
          <span
            className={cn(
              "w-fit rounded-full px-1.5 py-px text-[10px] font-medium",
              stage.state === "verified" && "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300",
              stage.state === "in_progress" && "bg-sky-500/15 text-sky-700 dark:text-sky-300",
              stage.state === "partial" && "bg-amber-500/15 text-amber-700 dark:text-amber-300",
              stage.state === "error" && "bg-red-500/15 text-red-700 dark:text-red-300",
              ["not_started", "no_records", "loading", "unknown"].includes(stage.state) &&
                "bg-muted text-muted-foreground",
            )}
          >
            {label}
          </span>
          <span
            className={cn(
              "text-[11.5px] leading-snug",
              stage.state === "error"
                ? "text-red-700 dark:text-red-300"
                : stage.warn
                  ? "text-amber-700 dark:text-amber-300"
                  : stage.state === "in_progress"
                    ? "text-sky-700 dark:text-sky-300"
                    : "text-muted-foreground",
            )}
          >
            {stage.detail}
          </span>
        </span>
        <ArrowRightIcon className="mt-1 size-3.5 shrink-0 text-muted-foreground opacity-0 transition-opacity group-hover:opacity-100" />
      </button>
      {stage.action && (
        <div className="px-3 pb-3">
          <button
            type="button"
            onClick={stage.action.run}
            className={cn(
              "inline-flex h-7 w-full items-center justify-center gap-1 rounded-md px-2 text-xs font-medium transition-colors",
              stage.action.variant === "retry"
                ? "border border-red-500/40 bg-red-500/10 text-red-700 hover:bg-red-500/15 dark:text-red-300"
                : stage.action.variant === "view"
                  ? "border bg-background hover:bg-muted"
                  : "bg-indigo-600 text-white hover:bg-indigo-600/90",
            )}
          >
            {stage.action.variant === "retry" ? (
              <RefreshCwIcon className="size-3" />
            ) : stage.action.variant === "view" ? (
              <ArrowRightIcon className="size-3" />
            ) : (
              <SparklesIcon className="size-3" />
            )}
            {stage.action.label}
          </button>
        </div>
      )}
    </div>
  );
}

function Connector({ from, to }: { from: StageState; to: StageState }) {
  let lineClass = "bg-border";
  if (from === "verified" && to !== "not_started") lineClass = "bg-emerald-500/70";
  else if (from === "verified" || from === "partial") lineClass = "bg-gradient-to-r from-amber-500/50 to-border";
  return (
    <li aria-hidden className="hidden w-4 shrink-0 items-center lg:flex xl:w-6">
      <div className={cn("h-0.5 w-full rounded-full", lineClass)} />
    </li>
  );
}

function HeadlineIcon({ tone }: { tone: Derived["headline"]["tone"] }) {
  if (tone === "active") {
    return (
      <span className="relative flex size-2.5">
        <span className="absolute inline-flex size-full animate-ping rounded-full bg-sky-400 opacity-75" />
        <span className="relative inline-flex size-2.5 rounded-full bg-sky-500" />
      </span>
    );
  }
  if (tone === "verified") return <CheckIcon className="size-4" strokeWidth={3} />;
  if (tone === "partial") return <CircleDotIcon className="size-4" />;
  if (tone === "error") return <AlertTriangleIcon className="size-4" />;
  return <CircleDashedIcon className="size-4" />;
}

export function WorkflowPipeline(props: WorkflowPipelineProps) {
  const { onOpenSub, project } = props;
  const { stages, headline, runningCount, firstRunningId } = deriveWorkflow(props);
  const verifiedCount = stages.filter((s) => s.state === "verified").length;
  const partialCount = stages.filter((s) => s.state === "partial" || s.state === "in_progress").length;
  const links = quickLinks(isMobileTarget(project));

  return (
    <section className="rounded-xl border bg-card p-4" aria-label={t("Task pipeline")}>
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <span
            className={cn(
              "inline-flex h-8 items-center gap-2 rounded-full border px-3 text-sm font-semibold",
              headline.tone === "active" && "border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300",
              headline.tone === "verified" &&
                "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
              headline.tone === "partial" && "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300",
              headline.tone === "error" && "border-red-500/40 bg-red-500/10 text-red-700 dark:text-red-300",
              headline.tone === "idle" && "bg-muted/40 text-muted-foreground",
            )}
            aria-live="polite"
          >
            <HeadlineIcon tone={headline.tone} />
            {headline.text}
          </span>
          <span className="text-xs text-muted-foreground tabular-nums">
            {partialCount > 0
              ? t("{verified}/{total} verified · {partial} in progress/partial", {
                  verified: verifiedCount,
                  total: 5,
                  partial: partialCount,
                })
              : t("{verified}/{total} verified", { verified: verifiedCount, total: 5 })}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {runningCount > 0 && firstRunningId ? (
            <Link
              href={taskDetailHref(firstRunningId)}
              className="inline-flex h-7 items-center gap-1.5 rounded-full border border-sky-500/40 bg-sky-500/10 px-2.5 text-xs font-medium text-sky-700 hover:bg-sky-500/15 dark:text-sky-300"
            >
              <span className="size-1.5 animate-pulse rounded-full bg-sky-500" />
              {t("Running tasks: {count} · #{id}", { count: runningCount, id: firstRunningId })}
            </Link>
          ) : null}
          <button
            type="button"
            onClick={() => onOpenSub("tasks")}
            className="inline-flex h-7 items-center gap-1 rounded-md border px-2 text-xs hover:bg-muted"
          >
            <SparklesIcon className="size-3 text-sky-500" />
            {t("AI tasks")}
          </button>
          <span className="mx-0.5 hidden h-4 w-px bg-border sm:inline-block" />
          {links.map(({ sub, label, icon: Icon }) => (
            <button
              key={sub}
              type="button"
              onClick={() => onOpenSub(sub)}
              title={label}
              className="inline-flex h-7 items-center gap-1 rounded-md px-1.5 text-xs text-muted-foreground hover:bg-muted hover:text-foreground"
            >
              <Icon className="size-3.5" />
              <span className="hidden md:inline">{label}</span>
            </button>
          ))}
        </div>
      </div>

      <div
        className="mb-3 h-1 overflow-hidden rounded-full bg-muted"
        role="progressbar"
        aria-valuemin={0}
        aria-valuemax={5}
        aria-valuenow={verifiedCount}
        aria-label={t("Stage verification progress")}
      >
        <div
          className="h-full rounded-full bg-gradient-to-r from-emerald-500 to-sky-500 transition-[width] duration-500"
          style={{ width: `${((verifiedCount + partialCount * 0.4) / 5) * 100}%` }}
        />
      </div>

      <ol className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:flex lg:items-stretch lg:gap-0">
        {stages.map((stage, i) => (
          <React.Fragment key={stage.id}>
            {i > 0 && <Connector from={stages[i - 1].state} to={stage.state} />}
            <li className="min-w-0 lg:flex-1">
              <StageCard stage={stage} onOpenSub={onOpenSub} />
            </li>
          </React.Fragment>
        ))}
      </ol>
    </section>
  );
}
