"use client";

import * as React from "react";

import Link from "next/link";

import {
  AlertTriangleIcon,
  ArrowRightIcon,
  BinaryIcon,
  BookOpenIcon,
  BotIcon,
  BrainIcon,
  CheckCircle2Icon,
  CheckIcon,
  CopyIcon,
  CpuIcon,
  FileTextIcon,
  FlagIcon,
  GitBranchIcon,
  HistoryIcon,
  Loader2Icon,
  MonitorPlayIcon,
  NetworkIcon,
  PackageSearchIcon,
  PlugIcon,
  SaveIcon,
  ServerIcon,
  ShieldAlertIcon,
  SmartphoneIcon,
  SparklesIcon,
  StethoscopeIcon,
  SwordsIcon,
  TargetIcon,
  TerminalIcon,
  UploadIcon,
  WaypointsIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { cn, copyText } from "@/lib/utils";

import { stateName } from "./analysis-outcome-panel";
import { taskState } from "./analysis-summary";
import { getHostToolConfig, sampleRelPath, updateProjectResearchGoal } from "./api";
import { normalizeDetectedTechniques } from "./contract-utils";
import { hostOsLabel, isMobileTarget, kindMeta, present, targetLabel } from "./device-meta";
import type { LaunchTaskRequest } from "./launch-task-dialog";
import { projectKindLabel, shortSha } from "./project-list";
import type {
  RevlabCustomToolSpec,
  RevlabDevice,
  RevlabHost,
  RevlabProjectTask,
  RevlabProtectionTechniqueSummary,
  RevlabResearchWorkspace,
  RevlabTarget,
  RevlabTool,
} from "./types";
import {
  type WorkflowGraphSignals,
  type WorkflowOpenOptions,
  WorkflowPipeline,
  type WorkflowSub,
} from "./workflow-pipeline";

interface ProjectOverviewProps {
  outcome?: React.ReactNode;
  project: RevlabTarget;
  businessProjectId?: string;
  boundDevice?: RevlabDevice;
  hosts: RevlabHost[];
  tools: RevlabTool[];
  tasks: RevlabProjectTask[];
  taskStatus?: "loading" | "error" | "ready";
  research: RevlabResearchWorkspace | null;
  activeLineId?: string;
  lastWorkSub?: "graph" | "code" | "research";
  /** Call-graph derived live signals (dynamic hits, cross-validated flows) for the workflow pipeline. */
  graphSignals?: WorkflowGraphSignals;
  onResearchGoalSaved: (goal: string) => void;
  onLaunchTask: (req: LaunchTaskRequest) => void;
  onOpenSub: (sub: WorkflowSub, opts?: WorkflowOpenOptions) => void;
  onAddSample: (source: "upload" | "device") => void;
  onOpenDeviceCenter: () => void;
  onOpenDoctor?: () => void;
}

function isToolRelevantForTarget(tool: RevlabTool, target: RevlabTarget): boolean {
  const plat = String(target.platform ?? "").toLowerCase();
  const kind = String(target.kind ?? "").toLowerCase();
  const toolPlats = (tool.platforms ?? []).map((p) => String(p).toLowerCase());
  if (toolPlats.length === 0 || toolPlats.includes("any")) return true;
  if (plat && toolPlats.includes(plat)) return true;
  if (
    (kind === "elf" ||
      kind === "shared_object" ||
      kind === "pe" ||
      kind === "dll" ||
      kind === "macho" ||
      kind === "dylib") &&
    toolPlats.includes("native")
  ) {
    return true;
  }
  if ((kind === "pe" || kind === "dll") && toolPlats.includes("windows")) return true;
  if ((kind === "macho" || kind === "dylib") && toolPlats.includes("macos")) return true;
  if ((kind === "elf" || kind === "shared_object") && toolPlats.includes("linux")) return true;
  if ((kind === "apk" || kind === "aab" || kind === "dex") && toolPlats.includes("android")) return true;
  if (kind === "ipa" && toolPlats.includes("ios")) return true;
  return false;
}

function isHostPreferredForTarget(host: RevlabHost, target: RevlabTarget): boolean {
  const plat = String(target.platform ?? "").toLowerCase();
  const kind = String(target.kind ?? "").toLowerCase();
  if (plat === "windows" || kind === "pe" || kind === "dll") return host.os === "windows";
  if (plat === "macos" || plat === "ios" || kind === "macho" || kind === "dylib" || kind === "ipa") {
    return host.os === "darwin";
  }
  if (plat === "linux" || kind === "elf") return host.os === "linux";
  return true;
}

function formatRecognitionConfidence(conf: RevlabTarget["recognition_confidence"]): string | null {
  if (typeof conf === "number" && Number.isFinite(conf)) {
    const pct = conf <= 1 ? Math.round(conf * 100) : Math.round(conf);
    return `${pct}%`;
  }
  if (typeof conf === "string" && conf.trim()) return conf.trim();
  return null;
}

function workSubLabel(sub: "graph" | "code" | "research"): string {
  switch (sub) {
    case "code":
      return t("Code reader");
    case "research":
      return t("Research workspace");
    case "graph":
    default:
      return t("Call graph");
  }
}

export function ProjectOverview({
  project,
  businessProjectId,
  boundDevice,
  hosts,
  tools,
  tasks,
  taskStatus = "ready",
  research,
  activeLineId,
  outcome,
  lastWorkSub = "graph",
  graphSignals,
  onResearchGoalSaved,
  onLaunchTask,
  onOpenSub,
  onAddSample,
  onOpenDeviceCenter,
  onOpenDoctor,
}: ProjectOverviewProps) {
  const initialGoal = research?.research_goal ?? project.research_goal ?? "";
  const [goalDraft, setGoalDraft] = React.useState(initialGoal);
  const [savingGoal, setSavingGoal] = React.useState(false);
  const [hostCustomTools, setHostCustomTools] = React.useState<RevlabCustomToolSpec[]>([]);

  const mobile = isMobileTarget(project);

  // biome-ignore lint/correctness/useExhaustiveDependencies: project.id resets an unsaved draft when switching projects with equal goals.
  React.useEffect(() => {
    setGoalDraft(research?.research_goal ?? project.research_goal ?? "");
  }, [project.id, research?.research_goal, project.research_goal]);

  const onlineHosts = React.useMemo(() => hosts.filter((h) => h.online), [hosts]);
  const primaryOnlineHost = React.useMemo(
    () => onlineHosts.find((h) => isHostPreferredForTarget(h, project)) ?? onlineHosts[0],
    [onlineHosts, project],
  );

  // Probe custom_tools from the primary online host when available (best-effort, non-blocking).
  React.useEffect(() => {
    if (!primaryOnlineHost) {
      setHostCustomTools([]);
      return;
    }
    if (Array.isArray(primaryOnlineHost.custom_tools) && primaryOnlineHost.custom_tools.length > 0) {
      setHostCustomTools(primaryOnlineHost.custom_tools);
      return;
    }
    let cancelled = false;
    getHostToolConfig(primaryOnlineHost.id)
      .then((cfg) => {
        if (!cancelled) setHostCustomTools(cfg.custom_tools ?? []);
      })
      .catch(() => {
        if (!cancelled) setHostCustomTools([]);
      });
    return () => {
      cancelled = true;
    };
  }, [primaryOnlineHost]);

  const goalDirty = goalDraft.trim() !== initialGoal.trim();

  const saveGoal = async () => {
    setSavingGoal(true);
    try {
      const res = await updateProjectResearchGoal(project.id, goalDraft.trim(), businessProjectId);
      onResearchGoalSaved(res.research_goal);
      toast.success(t("Project research goal saved"));
    } catch (e) {
      toast.error(t("Failed to save research goal: {error}", { error: e instanceof Error ? e.message : String(e) }));
    } finally {
      setSavingGoal(false);
    }
  };

  // Build actual probed tools + custom_tools dynamically (NO hardcoded whitelist!), prioritized by target relevance.
  const readyTools = React.useMemo(() => {
    const catalogById = new Map(tools.map((tool) => [tool.id.toLowerCase(), tool]));
    const probed = new Map<string, { id: string; label: string; relevant: boolean; custom?: boolean }>();

    for (const h of onlineHosts) {
      for (const rawId of h.tools ?? []) {
        const key = rawId.toLowerCase();
        if (!key || probed.has(key)) continue;
        const cat = catalogById.get(key);
        const relevant = cat ? isToolRelevantForTarget(cat, project) : true;
        probed.set(key, {
          id: rawId,
          label: rawId,
          relevant,
        });
      }
      for (const ct of h.custom_tools ?? []) {
        if (ct.available === false) continue;
        const key = `custom:${ct.id.toLowerCase()}`;
        if (probed.has(key)) continue;
        const platMatch =
          !ct.platforms?.length ||
          ct.platforms.some((p) => {
            const lp = p.toLowerCase();
            return lp === "any" || lp === String(project.platform).toLowerCase() || lp === "native";
          });
        probed.set(key, {
          id: ct.id,
          label: ct.name || ct.id,
          relevant: platMatch,
          custom: true,
        });
      }
    }

    for (const ct of hostCustomTools) {
      if (ct.available === false) continue;
      const key = `custom:${ct.id.toLowerCase()}`;
      if (probed.has(key)) continue;
      const platMatch =
        !ct.platforms?.length ||
        ct.platforms.some((p) => {
          const lp = p.toLowerCase();
          return lp === "any" || lp === String(project.platform).toLowerCase() || lp === "native";
        });
      probed.set(key, {
        id: ct.id,
        label: ct.name || ct.id,
        relevant: platMatch,
        custom: true,
      });
    }

    const all = [...probed.values()];
    const relevantOnly = all.filter((x) => x.relevant);
    const ordered = (relevantOnly.length > 0 ? relevantOnly : all).sort((a, b) => {
      if (Boolean(a.custom) !== Boolean(b.custom)) return a.custom ? 1 : -1;
      return a.label.localeCompare(b.label);
    });
    return ordered;
  }, [onlineHosts, tools, project, hostCustomTools]);

  // Dynamic skill count derived from server tool catalog
  const skillCount = React.useMemo(() => {
    const skills = new Set<string>();
    for (const tool of tools) {
      if (tool.skill?.trim()) skills.add(tool.skill.trim());
    }
    return skills.size;
  }, [tools]);

  const lines = research?.lines ?? [];
  const activeLine = lines.find((l) => l.id === activeLineId) ?? lines.find((l) => l.status === "active") ?? lines[0];
  const allEntries = lines.flatMap((l) => l.entries);
  const lineCount = research ? lines.length : (project.research_line_count ?? 0);
  const entryCount = research ? allEntries.length : (project.research_entry_count ?? 0);
  const checkpointCount = research
    ? allEntries.filter((e) => e.kind === "checkpoint").length
    : (project.research_checkpoint_count ?? 0);
  const confirmedCount = research
    ? allEntries.filter((e) => e.kind === "fact" || e.kind === "checkpoint").length
    : checkpointCount;
  const openHypothesisCount = research ? allEntries.filter((e) => e.kind === "hypothesis").length : 0;
  const openConflictCount = research ? allEntries.filter((e) => e.kind === "conflict").length : 0;
  const openTodoCount = research ? allEntries.filter((e) => e.kind === "todo").length : 0;
  const latestTask = taskStatus === "ready" ? tasks[0] : undefined;

  const detectedTechniques: RevlabProtectionTechniqueSummary[] = React.useMemo(() => {
    const fromProject = project.protection_summary?.detected_techniques;
    if (Array.isArray(fromProject) && fromProject.length > 0) return normalizeDetectedTechniques(fromProject);
    const fromSignals = graphSignals?.protectionSummary?.detected_techniques;
    if (Array.isArray(fromSignals) && fromSignals.length > 0) return normalizeDetectedTechniques(fromSignals);
    return [];
  }, [project.protection_summary, graphSignals?.protectionSummary]);

  const hasConfirmedProtections = detectedTechniques.some((tech) => tech.status === "detected");
  const resolvedNodeCount = graphSignals?.totalNodeCount;
  const resolvedDynamicHits = graphSignals?.dynamicHitCount;

  const relPath = sampleRelPath(project);
  const confidenceText = formatRecognitionConfidence(project.recognition_confidence);
  const recognitionSourceText = present(project.recognition_source) ?? t("Intake feature triage");

  const resumeSub: "graph" | "code" | "research" =
    lastWorkSub === "graph" && (project.node_count ?? 0) === 0 && entryCount > 0 ? "research" : lastWorkSub;

  const debuggerTools = React.useMemo(() => {
    const debugKeys = new Set([
      "ida",
      "ghidra",
      "neverd",
      "lldb",
      "gdb",
      "x64dbg",
      "windbg",
      "frida",
      "unicorn",
      "qiling",
      "unidbg",
      "radare2",
      "r2",
    ]);
    return readyTools.filter((item) => debugKeys.has(item.id.toLowerCase()) || item.custom);
  }, [readyTools]);

  return (
    <div className="flex flex-col gap-4">
      {outcome}
      {/* Session Resume Card (研究接班卡) */}
      <section
        aria-label={t("Session Resume Card")}
        className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-indigo-500/25 bg-gradient-to-r from-indigo-500/[0.06] via-card to-card px-4 py-3"
      >
        <div className="flex min-w-0 flex-1 flex-col gap-1">
          <div className="flex flex-wrap items-center gap-2">
            <HistoryIcon className="size-4 shrink-0 text-indigo-500" />
            <span className="text-sm font-semibold">{t("Session Resume")}</span>
            {activeLine ? (
              <Badge variant="outline" className="h-5 max-w-[260px] truncate px-1.5 text-[11px]">
                {t("Active line: {title}", { title: activeLine.title })}
              </Badge>
            ) : (
              <Badge variant="secondary" className="h-5 px-1.5 text-[11px]">
                {t("No active research line")}
              </Badge>
            )}
            {latestTask && (
              <Badge variant="outline" className="h-5 gap-1 px-1.5 font-mono text-[10.5px]">
                <SparklesIcon className="size-2.5 text-sky-500" />#{latestTask.id} · {stateName(taskState(latestTask))}
              </Badge>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
            <span className="inline-flex items-center gap-1">
              <CheckCircle2Icon className="size-3.5 text-emerald-500" />
              {t("Confirmed conclusions: {count}", { count: confirmedCount })}
            </span>
            <span className="inline-flex items-center gap-1">
              <FlagIcon className="size-3.5 text-sky-500" />
              {t("Open hypotheses: {count}", { count: openHypothesisCount })}
            </span>
            {openConflictCount > 0 && (
              <span className="inline-flex items-center gap-1 font-medium text-rose-600 dark:text-rose-400">
                <AlertTriangleIcon className="size-3.5" />
                {t("Open conflicts: {count}", { count: openConflictCount })}
              </span>
            )}
            {openTodoCount > 0 && (
              <span className="inline-flex items-center gap-1">{t("To-dos: {count}", { count: openTodoCount })}</span>
            )}
          </div>
        </div>
        <div className="flex shrink-0 flex-wrap items-center gap-2">
          <Button
            size="sm"
            className="h-8 gap-1.5 bg-indigo-600 text-xs text-white hover:bg-indigo-600/90"
            onClick={() => onOpenSub(resumeSub)}
          >
            {t("Resume last session")}
            <span className="hidden opacity-85 sm:inline">· {workSubLabel(resumeSub)}</span>
            <ArrowRightIcon className="size-3.5" />
          </Button>
        </div>
      </section>

      {/* Workflow pipeline: honest stage posture */}
      <WorkflowPipeline
        project={project}
        boundDevice={boundDevice}
        hosts={hosts}
        tasks={tasks}
        taskStatus={taskStatus}
        research={research}
        graph={graphSignals}
        onOpenSub={onOpenSub}
        onLaunchTask={onLaunchTask}
      />

      {/* Research Goal + Primary Action */}
      <div className="rounded-xl border bg-card p-4">
        <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <TargetIcon className="size-4 text-indigo-500" />
            <h2 className="text-sm font-semibold">{t("Research goal & core questions")}</h2>
            {!goalDirty && initialGoal && (
              <Badge variant="secondary" className="h-5 gap-1 px-1.5 text-[11px]">
                <CheckIcon className="size-3 text-emerald-500" />
                {t("Persisted")}
              </Badge>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Button
              size="sm"
              variant="outline"
              className="h-8"
              disabled={savingGoal || !goalDirty}
              onClick={() => void saveGoal()}
            >
              {savingGoal ? <Loader2Icon className="size-3.5 animate-spin" /> : <SaveIcon className="size-3.5" />}
              {t("Save goal")}
            </Button>
            <Button
              size="sm"
              className="h-8 bg-indigo-600 text-white hover:bg-indigo-600/90"
              onClick={() =>
                onLaunchTask({
                  target: project,
                  researchGoal: goalDraft.trim() || undefined,
                  template: goalDraft.trim() ? "custom" : "full_mapping",
                })
              }
            >
              <SparklesIcon className="size-3.5" />
              {t("Launch AI reverse-engineering task")}
            </Button>
          </div>
        </div>
        <Textarea
          value={goalDraft}
          onChange={(e) => setGoalDraft(e.target.value)}
          rows={3}
          placeholder={
            mobile
              ? t(
                  "Describe your core research question, e.g. locate request signing flow, verify key provenance, and produce a reproducible script…",
                )
              : t(
                  "Describe your core research question, e.g. trace parser/protocol handlers, recover obfuscated crypto routines, or audit binary security boundaries…",
                )
          }
          className="text-sm leading-relaxed"
        />
        <p className="mt-2 text-xs text-muted-foreground">
          {t(
            "Shared across Web, macOS, and Windows desktop clients once saved; launching an AI task automatically carries the sample path, environment, and research goal.",
          )}
        </p>
      </div>

      {/* Progress KPI strip */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <button
          type="button"
          data-testid="overview-kpi-graph"
          data-overview-nodes={resolvedNodeCount}
          data-coverage-state={graphSignals?.error ? "error" : resolvedDynamicHits == null ? "loading" : "ready"}
          data-overview-dynamic-hits={typeof resolvedDynamicHits === "number" ? resolvedDynamicHits : ""}
          onClick={() => onOpenSub("graph")}
          className="flex flex-col gap-1 rounded-xl border bg-card p-3.5 text-left transition-colors hover:border-indigo-500/40"
        >
          <span className="flex items-center gap-1.5 text-xs text-muted-foreground">
            <WaypointsIcon className="size-3.5 text-indigo-500" />
            {t("Call graph & feature flows")}
          </span>
          <span className="text-lg font-semibold tabular-nums">
            {t("{nodes} nodes · {flows} flows", { nodes: resolvedNodeCount ?? "—", flows: project.flow_count ?? "—" })}
          </span>
          <span className="text-[11px] text-muted-foreground">
            {t("{edges} edges · {sinks} behavior sinks", {
              edges: project.edge_count ?? "—",
              sinks: project.sink_count ?? "—",
            })}
          </span>
          <span className="text-[11px] text-muted-foreground" data-testid="overview-verified">
            {graphSignals?.error
              ? t("Dynamic signal read failed (retry in pipeline)")
              : typeof resolvedDynamicHits === "number"
                ? t("{count} dynamically verified", { count: resolvedDynamicHits })
                : t("Counting runtime hits…")}
          </span>
        </button>

        <button
          type="button"
          onClick={() => onOpenSub("research")}
          className="flex flex-col gap-1 rounded-xl border bg-card p-3.5 text-left transition-colors hover:border-emerald-500/40"
        >
          <span className="flex items-center gap-1.5 text-xs text-muted-foreground">
            <GitBranchIcon className="size-3.5 text-emerald-500" />
            {t("Research lines & evidence")}
          </span>
          <span className="text-lg font-semibold tabular-nums">
            {t("{lines} lines · {entries} entries", { lines: lineCount, entries: entryCount })}
          </span>
          <span className="flex items-center gap-1 text-[11px] text-muted-foreground">
            <FlagIcon className="size-3 text-violet-500" />
            {t("{count} checkpoints", { count: checkpointCount })}
          </span>
        </button>

        <button
          type="button"
          onClick={() => onOpenSub("tasks")}
          className="flex flex-col gap-1 rounded-xl border bg-card p-3.5 text-left transition-colors hover:border-sky-500/40"
        >
          <span className="flex items-center gap-1.5 text-xs text-muted-foreground">
            <SparklesIcon className="size-3.5 text-sky-500" />
            {t("Linked ARTEX tasks")}
          </span>
          <span className="text-lg font-semibold tabular-nums">
            {taskStatus === "error"
              ? t("Read failed")
              : taskStatus === "loading"
                ? t("Loading…")
                : t("{count} tasks", { count: tasks.length })}
          </span>
          {taskStatus === "ready" && (
            <span className="text-[11px] text-muted-foreground">
              {latestTask
                ? t("Latest task #{id} ({status})", { id: latestTask.id, status: stateName(taskState(latestTask)) })
                : t("No linked tasks in this scope")}
            </span>
          )}
        </button>

        <button
          type="button"
          onClick={() => onOpenSub("report")}
          className="flex flex-col gap-1 rounded-xl border bg-card p-3.5 text-left transition-colors hover:border-amber-500/40"
        >
          <span className="flex items-center gap-1.5 text-xs text-muted-foreground">
            <FileTextIcon className="size-3.5 text-amber-500" />
            {t("Delivery report")}
          </span>
          <span className="text-lg font-semibold">Markdown / JSON / SARIF</span>
          <span className="text-[11px] text-muted-foreground">
            {t("Pre-delivery quality check, baselines, and multi-audience export")}
          </span>
        </button>
      </div>

      {/* Three-column summary: Artifact Identity | Runtime/Host Environment | Toolchain & Capabilities */}
      <div className="grid gap-4 lg:grid-cols-3">
        {/* Artifact Identity Card (样本身份证) */}
        <section
          data-testid="artifact-identity-card"
          tabIndex={-1}
          className="flex flex-col gap-3 rounded-xl border bg-card p-4"
          aria-label={t("Artifact Identity Card")}
        >
          <div className="flex items-center justify-between gap-2">
            <h3 className="flex items-center gap-1.5 text-sm font-semibold">
              <BinaryIcon className="size-4 text-indigo-500" />
              {t("Artifact Identity")}
            </h3>
            <Badge variant="outline" className="font-mono text-[11px]">
              {projectKindLabel(project.kind)} / {project.platform}
              {present(project.arch) ? ` · ${project.arch}` : ""}
            </Badge>
          </div>
          <dl className="grid grid-cols-[78px_minmax(0,1fr)] gap-x-2 gap-y-1.5 text-xs">
            <dt className="text-muted-foreground">{t("Sample name")}</dt>
            <dd className="truncate font-medium" title={targetLabel(project)}>
              {targetLabel(project)}
            </dd>
            {present(project.package_name) && (
              <>
                <dt className="text-muted-foreground">{mobile ? t("Package / ID") : t("Identifier")}</dt>
                <dd className="truncate font-mono">{project.package_name}</dd>
              </>
            )}
            <dt className="text-muted-foreground">SHA-256</dt>
            <dd className="flex min-w-0 items-center gap-1 font-mono" title={project.sha256}>
              <span className="truncate">{shortSha(project.sha256)}</span>
              {project.sha256 && (
                <button
                  type="button"
                  onClick={async () => {
                    const ok = await copyText(project.sha256);
                    if (ok) toast.success(t("Copied SHA-256"));
                  }}
                  className="shrink-0 rounded p-0.5 text-muted-foreground hover:bg-muted hover:text-foreground"
                  title={t("Copy full SHA-256")}
                  aria-label={t("Copy full SHA-256")}
                >
                  <CopyIcon className="size-3" />
                </button>
              )}
            </dd>
            <dt className="text-muted-foreground">{t("Recognition")}</dt>
            <dd className="truncate text-muted-foreground">
              <span className="text-foreground">{recognitionSourceText}</span>
              {confidenceText ? ` (${confidenceText})` : ""}
            </dd>
            <dt className="text-muted-foreground">{t("Workspace path")}</dt>
            <dd className="truncate font-mono" title={relPath}>
              {relPath ?? "—"}
            </dd>
            <dt className="text-muted-foreground">
              {detectedTechniques.length > 0 && !hasConfirmedProtections
                ? t("Suspected protections")
                : t("Protections")}
            </dt>
            <dd className="flex flex-wrap gap-1">
              {detectedTechniques.length > 0 ? (
                detectedTechniques.map((tech) => {
                  const isDetected = tech.status === "detected";
                  return (
                    <Badge
                      key={tech.id}
                      data-protection-status={tech.status}
                      className={cn(
                        "h-5 gap-1 px-1.5 text-[10px]",
                        isDetected
                          ? "bg-rose-500/15 text-rose-700 dark:text-rose-300"
                          : "border border-dashed border-amber-500/50 bg-amber-500/10 text-amber-800 dark:text-amber-300",
                      )}
                      title={`${isDetected ? t("Detected") : t("Suspected")} · ${tech.matched_signals?.join(", ") || tech.label}`}
                    >
                      <ShieldAlertIcon className="size-2.5 shrink-0" />
                      <span className="font-semibold">{isDetected ? t("Detected") : t("Suspected")}</span>
                      <span>·</span>
                      <span>{tech.label}</span>
                      {tech.evidence_node_count > 0 ? ` (${tech.evidence_node_count})` : ""}
                    </Badge>
                  );
                })
              ) : (
                <>
                  {project.is_packed ? (
                    <Badge className="h-5 bg-amber-500/15 px-1.5 text-[10px] text-amber-700 dark:text-amber-300">
                      {t("Packed")}
                      {project.packer ? `: ${project.packer}` : ""}
                    </Badge>
                  ) : (
                    <Badge variant="secondary" className="h-5 px-1.5 text-[10px]">
                      {t("No packer detected")}
                    </Badge>
                  )}
                  {project.obfuscation_level && project.obfuscation_level !== "none" && (
                    <Badge className="h-5 bg-violet-500/15 px-1.5 text-[10px] text-violet-700 dark:text-violet-300">
                      {t("Obfuscation {level}", { level: project.obfuscation_level })}
                    </Badge>
                  )}
                </>
              )}
            </dd>
          </dl>
          <div className="mt-auto flex flex-wrap gap-2 pt-2">
            <Button size="sm" variant="outline" className="h-7 text-xs" onClick={() => onAddSample("upload")}>
              <UploadIcon className="size-3" />
              {t("Upload new sample")}
            </Button>
            {mobile && (
              <Button size="sm" variant="outline" className="h-7 text-xs" onClick={() => onAddSample("device")}>
                <PackageSearchIcon className="size-3" />
                {t("Import from emulator")}
              </Button>
            )}
          </div>
        </section>

        {/* Card 2: Mobile Device Card (mobile only) OR Host Debugger & Emulation Readiness Card (non-mobile) */}
        {mobile ? (
          <section className="flex flex-col gap-3 rounded-xl border bg-card p-4">
            <div className="flex items-center justify-between gap-2">
              <h3 className="flex items-center gap-1.5 text-sm font-semibold">
                <SmartphoneIcon className="size-4 text-emerald-500" />
                {t("Bound device & mobile runtime")}
              </h3>
              {boundDevice ? (
                <Badge
                  className={cn(
                    "h-5 px-1.5 text-[10px]",
                    boundDevice.online
                      ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                      : "bg-muted text-muted-foreground",
                  )}
                >
                  {boundDevice.online ? t("Online") : t("Offline")}
                </Badge>
              ) : (
                <Badge variant="outline" className="h-5 px-1.5 text-[10px]">
                  {t("Unbound")}
                </Badge>
              )}
            </div>
            {boundDevice ? (
              <dl className="grid grid-cols-[72px_minmax(0,1fr)] gap-x-2 gap-y-1.5 text-xs">
                <dt className="text-muted-foreground">{t("Device")}</dt>
                <dd className="truncate font-medium">{boundDevice.name}</dd>
                <dt className="text-muted-foreground">{t("Platform")}</dt>
                <dd className="truncate">
                  {kindMeta(boundDevice.kind).label} · {boundDevice.platform}
                  {boundDevice.abi ? ` (${boundDevice.abi})` : ""}
                </dd>
                <dt className="text-muted-foreground">{t("Host")}</dt>
                <dd className="truncate font-mono">
                  {present(boundDevice.host_name) ?? boundDevice.host_id ?? "—"}
                  {boundDevice.host_os ? ` · ${boundDevice.host_os}` : ""}
                </dd>
                <dt className="text-muted-foreground">{t("ADB / Serial")}</dt>
                <dd className="truncate font-mono">{boundDevice.adb_addr || boundDevice.id}</dd>
              </dl>
            ) : (
              <p className="text-xs leading-relaxed text-muted-foreground">
                {t(
                  "No emulator or mobile device bound yet. Select an online device from the top bar (MuMu, LDPlayer, AVD, or USB device) for Frida tracing, live screen mirroring, and :8788 traffic capture.",
                )}
              </p>
            )}
            <div className="mt-auto flex flex-wrap gap-2 pt-2">
              <Button size="sm" variant="outline" className="h-7 text-xs" onClick={() => onOpenSub("screen")}>
                <MonitorPlayIcon className="size-3" />
                {t("Open live screen")}
              </Button>
              <Button size="sm" variant="outline" className="h-7 text-xs" onClick={onOpenDeviceCenter}>
                <CpuIcon className="size-3" />
                {t("Device Center")}
              </Button>
            </div>
          </section>
        ) : (
          <section className="flex flex-col gap-3 rounded-xl border bg-card p-4">
            <div className="flex items-center justify-between gap-2">
              <h3 className="flex items-center gap-1.5 text-sm font-semibold">
                <TerminalIcon className="size-4 text-emerald-500" />
                {t("Host debugging & emulation readiness")}
              </h3>
              <Badge
                className={cn(
                  "h-5 px-1.5 text-[10px]",
                  primaryOnlineHost
                    ? "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300"
                    : "bg-muted text-muted-foreground",
                )}
              >
                {primaryOnlineHost ? t("Host ready") : t("No host online")}
              </Badge>
            </div>
            {primaryOnlineHost ? (
              <dl className="grid grid-cols-[78px_minmax(0,1fr)] gap-x-2 gap-y-1.5 text-xs">
                <dt className="text-muted-foreground">{t("Preferred host")}</dt>
                <dd className="truncate font-medium">{primaryOnlineHost.name || primaryOnlineHost.id}</dd>
                <dt className="text-muted-foreground">{t("OS / Arch")}</dt>
                <dd className="truncate font-mono">
                  {hostOsLabel(primaryOnlineHost.os)} · {primaryOnlineHost.arch}
                </dd>
                <dt className="text-muted-foreground">{t("Debug / Emul")}</dt>
                <dd className="flex flex-wrap gap-1">
                  {debuggerTools.length > 0 ? (
                    debuggerTools.slice(0, 8).map((item) => (
                      <Badge key={item.id} variant="outline" className="h-5 px-1.5 font-mono text-[10px]">
                        {item.label}
                      </Badge>
                    ))
                  ) : (
                    <span className="text-muted-foreground">
                      {t("Static analysis available; probe host for debuggers")}
                    </span>
                  )}
                </dd>
              </dl>
            ) : (
              <p className="text-xs leading-relaxed text-muted-foreground">
                {t(
                  "No online revlab-hostd detected for this binary target. Start the desktop daemon to enable local disassemblers, debuggers, and emulation (IDA Pro, Ghidra, LLDB, x64dbg, Unicorn, Qiling).",
                )}
              </p>
            )}
            <div className="mt-auto flex flex-wrap gap-2 pt-2">
              <Button size="sm" variant="outline" className="h-7 text-xs" onClick={() => onOpenSub("code")}>
                <BinaryIcon className="size-3" />
                {t("Code reader")}
              </Button>
              {onOpenDoctor && (
                <Button size="sm" variant="outline" className="h-7 text-xs" onClick={onOpenDoctor}>
                  <StethoscopeIcon className="size-3" />
                  {t("Environment Doctor")}
                </Button>
              )}
            </div>
          </section>
        )}

        {/* Analysis Configuration & Probed Toolchain */}
        <section className="flex flex-col gap-3 rounded-xl border bg-card p-4">
          <div className="flex items-center justify-between gap-2">
            <h3 className="flex items-center gap-1.5 text-sm font-semibold">
              <SwordsIcon className="size-4 text-sky-500" />
              {t("Analysis config & probed toolchain")}
            </h3>
            <Badge variant="secondary" className="h-5 px-1.5 text-[10px]">
              {t("{online}/{total} hosts online", { online: onlineHosts.length, total: hosts.length })}
            </Badge>
          </div>
          <div className="space-y-2 text-xs">
            <div>
              <div className="mb-1 text-muted-foreground">{t("Probed tools relevant to this target")}</div>
              <div className="flex flex-wrap gap-1">
                {readyTools.length > 0 ? (
                  <>
                    {readyTools.slice(0, 12).map((item) => (
                      <Badge
                        key={`${item.custom ? "c" : "p"}-${item.id}`}
                        variant={item.custom ? "secondary" : "outline"}
                        className="h-5 px-1.5 font-mono text-[10px]"
                      >
                        {item.label}
                      </Badge>
                    ))}
                    {readyTools.length > 12 && (
                      <Badge variant="outline" className="h-5 px-1.5 font-mono text-[10px] text-muted-foreground">
                        +{readyTools.length - 12}
                      </Badge>
                    )}
                  </>
                ) : (
                  <span className="text-muted-foreground">
                    {onlineHosts.length > 0
                      ? t("Host connected — inspect detailed tool paths in Environment Doctor")
                      : t("No revlab-hostd connected — launch macOS or Windows desktop app")}
                  </span>
                )}
              </div>
            </div>
            <div className="flex items-center justify-between text-muted-foreground">
              <span>{t("Catalog & reference")}</span>
              <span className="font-mono text-foreground">
                {mobile
                  ? t("{count} tools · MASTG / MASVS", { count: tools.length })
                  : t("{count} tools · {platform}", { count: tools.length, platform: project.platform })}
              </span>
            </div>
          </div>
          <div className="mt-auto grid grid-cols-2 gap-1.5 pt-2">
            <Button asChild size="sm" variant="outline" className="h-7 justify-start text-xs">
              <Link href="/system/llm">
                <BrainIcon className="size-3" />
                {t("Model config")}
              </Link>
            </Button>
            <Button asChild size="sm" variant="outline" className="h-7 justify-start text-xs">
              <Link href="/system/skills">
                <BotIcon className="size-3" />
                {skillCount > 0 ? t("Skills ({count})", { count: skillCount }) : t("Skills")}
              </Link>
            </Button>
            <Button asChild size="sm" variant="outline" className="h-7 justify-start text-xs">
              <Link href="/system/mcp">
                <PlugIcon className="size-3" />
                {t("MCP channels")}
              </Link>
            </Button>
            {mobile ? (
              <Button asChild size="sm" variant="outline" className="h-7 justify-start text-xs">
                <Link href="/function/traffic">
                  <NetworkIcon className="size-3" />
                  {t(":8788 traffic")}
                </Link>
              </Button>
            ) : (
              <Button
                size="sm"
                variant="outline"
                className="h-7 justify-start text-xs"
                onClick={() => onOpenSub("graph")}
              >
                <WaypointsIcon className="size-3" />
                {t("Call graph")}
              </Button>
            )}
            <Button asChild size="sm" variant="outline" className="h-7 justify-start text-xs">
              <Link href="/function/assets">
                <ServerIcon className="size-3" />
                {t("Asset graph")}
              </Link>
            </Button>
            <Button asChild size="sm" variant="outline" className="h-7 justify-start text-xs">
              <Link href="/system/tools">
                <BookOpenIcon className="size-3" />
                {t("Tool manager")}
              </Link>
            </Button>
          </div>
        </section>
      </div>
    </div>
  );
}
