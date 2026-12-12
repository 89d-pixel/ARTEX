"use client";

import * as React from "react";

import Link from "next/link";

import {
  ActivityIcon,
  ArrowRightIcon,
  BinaryIcon,
  CheckIcon,
  CircleDashedIcon,
  Code2Icon,
  FileTextIcon,
  GitBranchIcon,
  GitMergeIcon,
  type LucideIcon,
  MonitorPlayIcon,
  PackageCheckIcon,
  SparklesIcon,
  WaypointsIcon,
} from "lucide-react";

import { t } from "@/i18n";
import { cn } from "@/lib/utils";

import type { LaunchTaskRequest } from "./launch-task-dialog";
import { isRunningTaskStatus } from "./project-list";
import type { RevlabDevice, RevlabHost, RevlabProjectTask, RevlabResearchWorkspace, RevlabTarget } from "./types";

export type WorkflowSub = "overview" | "code" | "graph" | "screen" | "research" | "tasks" | "report";

/**
 * Signals that only the call graph knows. The page fetches them once per relevant
 * change (project switch, task start/finish, node count change) — never on a timer —
 * so undefined means "not loaded yet", not "zero".
 */
export interface WorkflowGraphSignals {
  /** Call-graph methods with hit_count > 0 (Frida / trace write-back). */
  dynamicHitCount?: number;
  /** Server capped the dynamic-only node list, so dynamicHitCount is a lower bound. */
  dynamicHitTruncated?: boolean;
  /** Feature flows that contain at least one dynamically hit node, i.e. static chains confirmed at runtime. */
  crossFlowCount?: number;
  /** Dynamically hit nodes that also carry a semantic (human / AI) name. */
  mappedSymbolCount?: number;
  loading?: boolean;
}

export type StageState = "done" | "active" | "pending";
type StageId = "ingest" | "static" | "dynamic" | "cross" | "report";
type TaskLane = "static" | "dynamic" | "hybrid";

interface StageAction {
  label: string;
  run: () => void;
}

interface Stage {
  id: StageId;
  index: number;
  title: string;
  icon: LucideIcon;
  state: StageState;
  detail: string;
  /** Amber text for "done but something needs attention" (e.g. sample in, no device). */
  warn?: boolean;
  sub: WorkflowSub;
  action?: StageAction;
}

interface WorkflowPipelineProps {
  project: RevlabTarget;
  boundDevice?: RevlabDevice;
  hosts: RevlabHost[];
  tasks: RevlabProjectTask[];
  research: RevlabResearchWorkspace | null;
  graph?: WorkflowGraphSignals;
  onOpenSub: (sub: WorkflowSub) => void;
  onLaunchTask?: (req: LaunchTaskRequest) => void;
}

// Task names default to the sample label but operators usually rename them after the
// template ("动态 Hook 签名", "Native 深度静态"). Hybrid is checked first because
// "动静态交叉" also contains "静态".
const HYBRID_RE = /交叉|混合|动静|hybrid|cross|综合验证/i;
const DYNAMIC_RE =
  /动态|dynamic|frida|hook|trace|追踪|插桩|运行时|runtime|unidbg|抓包|流量|traffic|8788|调试|debug|协议|protocol/i;
const STATIC_RE =
  /静态|static|分诊|triage|反编译|decompil|jadx|\bida\b|ghidra|调用图|mapping|映射|native|脱壳|unpack|反混淆|deobf|审计|audit/i;

function classifyTask(name: string | undefined, fallback: TaskLane): TaskLane {
  const text = name ?? "";
  if (HYBRID_RE.test(text)) return "hybrid";
  if (DYNAMIC_RE.test(text)) return "dynamic";
  if (STATIC_RE.test(text)) return "static";
  return fallback;
}

/** Server-side project phase is the best guess for tasks whose name says nothing. */
function laneFromPhase(phase: RevlabTarget["phase"]): TaskLane {
  if (phase === "dynamic") return "dynamic";
  if (phase === "hybrid") return "hybrid";
  return "static";
}

function taskDetailHref(id: string): string {
  return `/function/tasks/detail?id=${encodeURIComponent(id)}`;
}

/** Empty strings count as missing: a cleared research goal is "" on the server. */
function firstNonEmpty(...values: (string | undefined)[]): string | undefined {
  return values.find((v) => v?.trim());
}

function stageState(running: boolean, done: boolean): StageState {
  if (running) return "active";
  return done ? "done" : "pending";
}

function environmentText(boundDevice: RevlabDevice | undefined, onlineHosts: number): string {
  if (boundDevice) return boundDevice.online ? t("Device bound") : t("Bound device offline");
  return onlineHosts > 0
    ? t("Hosts online: {count} · No device bound", { count: onlineHosts })
    : t("No host connected");
}

interface Derived {
  stages: Stage[];
  headline: { text: string; tone: "active" | "done" | "idle" };
  runningCount: number;
  firstRunningId?: string;
}

function deriveWorkflow(props: WorkflowPipelineProps): Derived {
  const { project, boundDevice, hosts, tasks, research, graph, onLaunchTask } = props;

  // ---- running AI tasks by lane ----
  const runningTasks = tasks.filter((task) => isRunningTaskStatus(task.status) && !task.paused);
  const phaseLane = laneFromPhase(project.phase);
  const lanes = new Set<TaskLane>(runningTasks.map((task) => classifyTask(task.name, phaseLane)));
  // The target list (15s poll) can know about a running task before the task list refetches.
  const serverOnlyRunning = runningTasks.length === 0 && isRunningTaskStatus(project.active_task_status);
  if (serverOnlyRunning) lanes.add(phaseLane);
  const runningCount = runningTasks.length || (serverOnlyRunning ? 1 : 0);
  const firstRunningId = runningTasks[0]?.id ?? (serverOnlyRunning ? project.active_task_id : undefined);

  // ---- static / dynamic facts ----
  const nodeCount = project.node_count ?? 0;
  const edgeCount = project.edge_count ?? 0;
  const flowCount = project.flow_count ?? 0;
  const hasStatic = nodeCount > 0;
  const dynamicHits = graph?.dynamicHitCount ?? 0;
  const hasDynamic = dynamicHits > 0;
  const dynamicHitsText = `${dynamicHits}${graph?.dynamicHitTruncated ? "+" : ""}`;

  const staticRunning = lanes.has("static");
  const dynamicRunning = lanes.has("dynamic");
  const hybridRunning =
    lanes.has("hybrid") || (staticRunning && dynamicRunning) || (runningCount > 0 && hasStatic && hasDynamic);

  // ---- research ----
  const lineCount = research ? research.lines.length : (project.research_line_count ?? 0);
  const entryCount = research
    ? research.lines.reduce((sum, line) => sum + line.entries.length, 0)
    : (project.research_entry_count ?? 0);
  const checkpointCount = research
    ? research.lines.reduce((sum, line) => sum + line.entries.filter((e) => e.kind === "checkpoint").length, 0)
    : (project.research_checkpoint_count ?? 0);
  const goal = firstNonEmpty(research?.research_goal, project.research_goal);

  const launch = (template: LaunchTaskRequest["template"], researchGoal?: string) =>
    onLaunchTask?.({ target: project, researchGoal: researchGoal ?? goal, template });

  // ---- stage 1 ----
  const onlineHosts = hosts.filter((h) => h.online).length;
  const hasSample = [project.sha256, project.rel_path, project.filename].some(Boolean);
  const ingest: Stage = {
    id: "ingest",
    index: 1,
    title: t("Sample intake and environment readiness"),
    icon: PackageCheckIcon,
    state: stageState(false, hasSample),
    detail: hasSample
      ? t("Sample imported · {environment}", { environment: environmentText(boundDevice, onlineHosts) })
      : t("Waiting for sample upload"),
    warn: hasSample && !boundDevice?.online,
    sub: boundDevice ? "screen" : "overview",
  };

  // ---- stage 2 ----
  let staticDetail = t("Not started · No static model yet");
  if (staticRunning)
    staticDetail = hasStatic
      ? t("Running static analysis… Nodes so far: {count}", { count: nodeCount })
      : t("Running static analysis…");
  else if (hasStatic)
    staticDetail = t("Completed · Nodes: {nodes} / Flows: {flows} · Call edges: {edges}", {
      nodes: nodeCount,
      flows: flowCount,
      edges: edgeCount,
    });
  const staticStage: Stage = {
    id: "static",
    index: 2,
    title: t("Static analysis"),
    icon: BinaryIcon,
    state: stageState(staticRunning, hasStatic),
    detail: staticDetail,
    sub: hasStatic ? "graph" : "code",
    action:
      !staticRunning && !hasStatic && onLaunchTask
        ? { label: t("Start static analysis"), run: () => launch("full_mapping") }
        : undefined,
  };

  // ---- stage 3 ----
  const deviceOnline = Boolean(boundDevice?.online);
  const dynamicLoading = graph?.loading && graph.dynamicHitCount === undefined;
  let dynamicDetail = deviceOnline
    ? t("Awaiting capture · Click to open")
    : t("Awaiting capture · Bind an online device first");
  if (dynamicRunning)
    dynamicDetail = hasDynamic
      ? t("Running dynamic analysis… Hits: {count}", { count: dynamicHitsText })
      : t("Running dynamic analysis…");
  else if (dynamicLoading) dynamicDetail = t("Counting runtime hits…");
  else if (hasDynamic) dynamicDetail = t("Completed · Runtime hits: {count}", { count: dynamicHitsText });
  const dynamicStage: Stage = {
    id: "dynamic",
    index: 3,
    title: t("Dynamic analysis"),
    icon: ActivityIcon,
    state: stageState(dynamicRunning, hasDynamic),
    detail: dynamicDetail,
    warn: !dynamicRunning && !hasDynamic && !deviceOnline,
    // The Frida trace button lives in the call graph; without a device the screen tab is where binding happens.
    sub: deviceOnline ? "graph" : "screen",
    action:
      !dynamicRunning && !hasDynamic && hasStatic && deviceOnline && onLaunchTask
        ? { label: t("Start runtime hooking"), run: () => launch("protocol_crypto") }
        : undefined,
  };

  // ---- stage 4 ----
  const crossDone = hasStatic && hasDynamic;
  const crossFlows = graph?.crossFlowCount ?? 0;
  const mapped = graph?.mappedSymbolCount ?? 0;
  const mappedSuffix = mapped > 0 ? ` · ${t("Symbol mappings: {count}", { count: mapped })}` : "";
  let crossDetail = hasStatic
    ? t("Waiting for runtime hits to cross-validate")
    : t("Static model and runtime hits required");
  if (hybridRunning) crossDetail = t("Correlating static and dynamic analysis…");
  else if (crossDone && crossFlows > 0)
    crossDetail = `${t("Cross-validated")} · ${t("Cross-layer flows: {count}", { count: crossFlows })}${mappedSuffix}`;
  else if (crossDone)
    crossDetail = `${t("Static and dynamic results ready · Awaiting flow correlation")}${mappedSuffix}`;
  const crossGoal = `动静态交叉验证：把调用图中被动态命中的方法关联到静态功能链路，补全跨层（Java/JNI/Native）链路与符号语义。${goal ? `\n研究目标：${goal}` : ""}`;
  const crossStage: Stage = {
    id: "cross",
    index: 4,
    title: t("Static and dynamic analysis correlation"),
    icon: GitMergeIcon,
    state: stageState(hybridRunning, crossDone),
    detail: crossDetail,
    sub: "graph",
    action:
      crossDone && !hybridRunning && crossFlows === 0 && onLaunchTask
        ? { label: t("Start cross-validation"), run: () => launch("custom", crossGoal) }
        : undefined,
  };

  // ---- stage 5 ----
  const hasEvidence = entryCount > 0;
  const checkpointSuffix = checkpointCount > 0 ? ` · ${t("Checkpoints: {count}", { count: checkpointCount })}` : "";
  const reportStage: Stage = {
    id: "report",
    index: 5,
    title: t("Evidence and consolidated report"),
    icon: FileTextIcon,
    state: stageState(false, hasEvidence),
    detail: hasEvidence
      ? `${t("Evidence items: {entries} · Research threads: {lines}", { entries: entryCount, lines: lineCount })}${checkpointSuffix}`
      : t("No evidence yet · Click to add research notes"),
    sub: hasEvidence ? "report" : "research",
  };

  // ---- headline: what the operator is doing right now ----
  let headline: Derived["headline"];
  if (hybridRunning) headline = { text: t("Correlating static and dynamic analysis"), tone: "active" };
  else if (dynamicRunning) headline = { text: t("Running dynamic analysis"), tone: "active" };
  else if (staticRunning) headline = { text: t("Running static analysis"), tone: "active" };
  else if (crossDone)
    headline = {
      text:
        entryCount > 0
          ? t("Static and dynamic analysis correlation complete")
          : t("Static and dynamic analysis correlation complete, awaiting evidence"),
      tone: "done",
    };
  else if (hasStatic) headline = { text: t("Static model ready, awaiting runtime sampling"), tone: "done" };
  else if (hasDynamic) headline = { text: t("Runtime hits captured, awaiting static model"), tone: "done" };
  else if (hasSample) headline = { text: t("Sample ready, waiting for static analysis to start"), tone: "idle" };
  else headline = { text: t("Waiting for sample upload"), tone: "idle" };

  return {
    stages: [ingest, staticStage, dynamicStage, crossStage, reportStage],
    headline,
    runningCount,
    firstRunningId,
  };
}

const QUICK_LINKS: { sub: WorkflowSub; label: string; icon: LucideIcon }[] = [
  { sub: "code", label: t("Code"), icon: Code2Icon },
  { sub: "graph", label: t("Call graph"), icon: WaypointsIcon },
  { sub: "screen", label: t("Screen mirroring"), icon: MonitorPlayIcon },
  { sub: "research", label: t("Research"), icon: GitBranchIcon },
  { sub: "report", label: t("Report"), icon: FileTextIcon },
];

const STATE_LABEL: Record<StageState, string> = {
  done: t("Completed"),
  active: t("Analyzing"),
  pending: t("Awaiting execution"),
};

function StageMarker({ state, index }: { state: StageState; index: number }) {
  if (state === "done") {
    return (
      <span className="flex size-7 shrink-0 items-center justify-center rounded-full bg-emerald-500 text-white shadow-sm">
        <CheckIcon className="size-4" strokeWidth={3} />
      </span>
    );
  }
  if (state === "active") {
    return (
      <span className="relative flex size-7 shrink-0 items-center justify-center">
        <span className="absolute inline-flex size-full animate-ping rounded-full bg-sky-400/60" />
        <span className="relative flex size-7 items-center justify-center rounded-full bg-sky-500 text-xs font-semibold text-white">
          {index}
        </span>
      </span>
    );
  }
  return (
    <span className="flex size-7 shrink-0 items-center justify-center rounded-full border border-dashed border-muted-foreground/40 text-xs font-medium text-muted-foreground">
      {index}
    </span>
  );
}

function StageCard({ stage, onOpenSub }: { stage: Stage; onOpenSub: (sub: WorkflowSub) => void }) {
  const Icon = stage.icon;
  return (
    <div
      className={cn(
        "group flex h-full flex-col rounded-lg border transition-colors",
        stage.state === "done" && "border-emerald-500/30 bg-emerald-500/[0.04] dark:bg-emerald-500/[0.06]",
        stage.state === "active" &&
          "border-sky-500/50 bg-sky-500/[0.06] shadow-[0_0_0_1px_rgba(14,165,233,0.15)] dark:bg-sky-500/10",
        stage.state === "pending" && "border-dashed bg-muted/20",
      )}
    >
      <button
        type="button"
        onClick={() => onOpenSub(stage.sub)}
        className="flex flex-1 items-start gap-2.5 rounded-lg p-3 text-left outline-none focus-visible:ring-2 focus-visible:ring-sky-500/50"
        aria-label={`${stage.title}：${STATE_LABEL[stage.state]}，${stage.detail}`}
      >
        <StageMarker state={stage.state} index={stage.index} />
        <span className="flex min-w-0 flex-1 flex-col gap-1">
          <span className="flex items-center gap-1.5">
            <Icon
              className={cn(
                "size-3.5 shrink-0",
                stage.state === "done" && "text-emerald-600 dark:text-emerald-400",
                stage.state === "active" && "text-sky-600 dark:text-sky-400",
                stage.state === "pending" && "text-muted-foreground",
              )}
            />
            <span
              className={cn("truncate text-[13px] font-semibold", stage.state === "pending" && "text-muted-foreground")}
            >
              {stage.title}
            </span>
          </span>
          <span
            className={cn(
              "w-fit rounded-full px-1.5 py-px text-[10px] font-medium",
              stage.state === "done" && "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300",
              stage.state === "active" && "bg-sky-500/15 text-sky-700 dark:text-sky-300",
              stage.state === "pending" && "bg-muted text-muted-foreground",
            )}
          >
            {STATE_LABEL[stage.state]}
          </span>
          <span
            className={cn(
              "text-[11.5px] leading-snug",
              stage.warn ? "text-amber-700 dark:text-amber-300" : "text-muted-foreground",
              stage.state === "active" && "text-sky-700 dark:text-sky-300",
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
            className="inline-flex h-7 w-full items-center justify-center gap-1 rounded-md bg-indigo-600 px-2 text-xs font-medium text-white transition-colors hover:bg-indigo-600/90"
          >
            <SparklesIcon className="size-3" />
            {stage.action.label}
          </button>
        </div>
      )}
    </div>
  );
}

function Connector({ from, to }: { from: StageState; to: StageState }) {
  // Solid green once both ends have progressed; a fading half-line while the next step is still pending.
  let lineClass = "bg-border";
  if (from === "done" && to !== "pending") lineClass = "bg-emerald-500/70";
  else if (from !== "pending") lineClass = "bg-gradient-to-r from-emerald-500/60 to-border";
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
  if (tone === "done") return <CheckIcon className="size-4" strokeWidth={3} />;
  return <CircleDashedIcon className="size-4" />;
}

export function WorkflowPipeline(props: WorkflowPipelineProps) {
  const { onOpenSub } = props;
  const { stages, headline, runningCount, firstRunningId } = deriveWorkflow(props);
  const doneCount = stages.filter((s) => s.state === "done").length;

  return (
    <section className="rounded-xl border bg-card p-4" aria-label={t("Task pipeline")}>
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <span
            className={cn(
              "inline-flex h-8 items-center gap-2 rounded-full border px-3 text-sm font-semibold",
              headline.tone === "active" && "border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300",
              headline.tone === "done" &&
                "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
              headline.tone === "idle" && "bg-muted/40 text-muted-foreground",
            )}
            aria-live="polite"
          >
            <HeadlineIcon tone={headline.tone} />
            {headline.text}
          </span>
          <span className="text-xs text-muted-foreground tabular-nums">
            {t("Task pipeline · {done}/{total} completed", { done: doneCount, total: 5 })}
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
          {QUICK_LINKS.map(({ sub, label, icon: Icon }) => (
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
        aria-valuenow={doneCount}
        aria-label={t("Stage completion")}
      >
        <div
          className="h-full rounded-full bg-gradient-to-r from-emerald-500 to-sky-500 transition-[width] duration-500"
          style={{ width: `${(doneCount / 5) * 100}%` }}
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
