"use client";

import * as React from "react";

import Link from "next/link";

import {
  BinaryIcon,
  BookOpenIcon,
  BotIcon,
  BrainIcon,
  CheckIcon,
  CpuIcon,
  FileTextIcon,
  FlagIcon,
  GitBranchIcon,
  Loader2Icon,
  MonitorPlayIcon,
  NetworkIcon,
  PackageSearchIcon,
  PlugIcon,
  SaveIcon,
  ServerIcon,
  SmartphoneIcon,
  SparklesIcon,
  SwordsIcon,
  TargetIcon,
  UploadIcon,
  WaypointsIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { cn } from "@/lib/utils";

import { sampleRelPath, updateProjectResearchGoal } from "./api";
import { kindMeta, present, targetLabel } from "./device-meta";
import type { LaunchTaskRequest } from "./launch-task-dialog";
import { projectKindLabel, shortSha } from "./project-list";
import type {
  RevlabDevice,
  RevlabHost,
  RevlabProjectTask,
  RevlabResearchWorkspace,
  RevlabTarget,
  RevlabTool,
} from "./types";
import { type WorkflowGraphSignals, WorkflowPipeline } from "./workflow-pipeline";

interface ProjectOverviewProps {
  project: RevlabTarget;
  businessProjectId?: string;
  boundDevice?: RevlabDevice;
  hosts: RevlabHost[];
  tools: RevlabTool[];
  tasks: RevlabProjectTask[];
  research: RevlabResearchWorkspace | null;
  /** Call-graph derived live signals (dynamic hits, cross-validated flows) for the workflow pipeline. */
  graphSignals?: WorkflowGraphSignals;
  onResearchGoalSaved: (goal: string) => void;
  onLaunchTask: (req: LaunchTaskRequest) => void;
  onOpenSub: (sub: "overview" | "code" | "graph" | "screen" | "research" | "tasks" | "report") => void;
  onAddSample: (source: "upload" | "device") => void;
  onOpenDeviceCenter: () => void;
}

const KEY_TOOLS = ["neverd", "ida", "ghidra", "jadx", "frida", "unicorn", "adb", "scrcpy", "r2", "x64dbg"];

export function ProjectOverview({
  project,
  businessProjectId,
  boundDevice,
  hosts,
  tools,
  tasks,
  research,
  graphSignals,
  onResearchGoalSaved,
  onLaunchTask,
  onOpenSub,
  onAddSample,
  onOpenDeviceCenter,
}: ProjectOverviewProps) {
  const initialGoal = research?.research_goal ?? project.research_goal ?? "";
  const [goalDraft, setGoalDraft] = React.useState(initialGoal);
  const [savingGoal, setSavingGoal] = React.useState(false);

  // biome-ignore lint/correctness/useExhaustiveDependencies: project.id resets an unsaved draft when switching projects with equal goals.
  React.useEffect(() => {
    setGoalDraft(research?.research_goal ?? project.research_goal ?? "");
  }, [project.id, research?.research_goal, project.research_goal]);

  const goalDirty = goalDraft.trim() !== initialGoal.trim();

  const saveGoal = async () => {
    setSavingGoal(true);
    try {
      const res = await updateProjectResearchGoal(project.id, goalDraft.trim(), businessProjectId);
      onResearchGoalSaved(res.research_goal);
      toast.success("项目研究目标已保存");
    } catch (e) {
      toast.error(`保存研究目标失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setSavingGoal(false);
    }
  };

  const onlineHosts = hosts.filter((h) => h.online);
  const detectedToolSet = new Set(onlineHosts.flatMap((h) => (h.tools ?? []).map((item) => item.toLowerCase())));
  const matchedTools = KEY_TOOLS.filter((needle) => [...detectedToolSet].some((toolName) => toolName.includes(needle)));

  const lineCount = research ? research.lines.length : (project.research_line_count ?? 0);
  const entryCount = research
    ? research.lines.reduce((sum, l) => sum + l.entries.length, 0)
    : (project.research_entry_count ?? 0);
  const checkpointCount = research
    ? research.lines.reduce((sum, l) => sum + l.entries.filter((e) => e.kind === "checkpoint").length, 0)
    : (project.research_checkpoint_count ?? 0);

  const relPath = sampleRelPath(project);

  return (
    <div className="flex flex-col gap-4">
      {/* Workflow pipeline: which stage the project is in right now */}
      <WorkflowPipeline
        project={project}
        boundDevice={boundDevice}
        hosts={hosts}
        tasks={tasks}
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
            <h2 className="text-sm font-semibold">研究目标与核心问题</h2>
            {!goalDirty && initialGoal && (
              <Badge variant="secondary" className="h-5 gap-1 px-1.5 text-[11px]">
                <CheckIcon className="size-3 text-emerald-500" />
                已持久化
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
              保存目标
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
              按研究目标启动 AI 逆向任务
            </Button>
          </div>
        </div>
        <Textarea
          value={goalDraft}
          onChange={(e) => setGoalDraft(e.target.value)}
          rows={3}
          placeholder="写下你要研究的核心问题，例如：定位登录请求签名生成路径、确认 libsign.so 中的密钥来源并产出可对拍的 Python 复现脚本…"
          className="text-sm leading-relaxed"
        />
        <p className="mt-2 text-xs text-muted-foreground">
          保存后在 Web、macOS 桌面端和 Windows 桌面端共享；点击「启动 AI
          逆向任务」会自动带入样本路径、绑定设备与当前研究目标。
        </p>
      </div>

      {/* Progress KPI strip */}
      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <button
          type="button"
          onClick={() => onOpenSub("graph")}
          className="flex flex-col gap-1 rounded-xl border bg-card p-3.5 text-left transition-colors hover:border-indigo-500/40"
        >
          <span className="flex items-center gap-1.5 text-xs text-muted-foreground">
            <WaypointsIcon className="size-3.5 text-indigo-500" />
            调用图与功能链路
          </span>
          <span className="text-lg font-semibold tabular-nums">
            {project.node_count ?? 0} 节点 · {project.flow_count ?? 0} 链路
          </span>
          <span className="text-[11px] text-muted-foreground">
            {project.edge_count ?? 0} 调用边 · {project.sink_count ?? 0} 敏感行为 Sink
          </span>
        </button>

        <button
          type="button"
          onClick={() => onOpenSub("research")}
          className="flex flex-col gap-1 rounded-xl border bg-card p-3.5 text-left transition-colors hover:border-emerald-500/40"
        >
          <span className="flex items-center gap-1.5 text-xs text-muted-foreground">
            <GitBranchIcon className="size-3.5 text-emerald-500" />
            研究线与证据笔记
          </span>
          <span className="text-lg font-semibold tabular-nums">
            {lineCount} 研究线 · {entryCount} 条记录
          </span>
          <span className="flex items-center gap-1 text-[11px] text-muted-foreground">
            <FlagIcon className="size-3 text-violet-500" />
            {checkpointCount} 个检查点 · 支持本地十万级目录引用
          </span>
        </button>

        <button
          type="button"
          onClick={() => onOpenSub("tasks")}
          className="flex flex-col gap-1 rounded-xl border bg-card p-3.5 text-left transition-colors hover:border-sky-500/40"
        >
          <span className="flex items-center gap-1.5 text-xs text-muted-foreground">
            <SparklesIcon className="size-3.5 text-sky-500" />
            ARTEX 关联任务
          </span>
          <span className="text-lg font-semibold tabular-nums">{tasks.length} 个任务</span>
          <span className="text-[11px] text-muted-foreground">
            {project.active_task_id
              ? `最近任务 #${project.active_task_id} (${project.active_task_status ?? "已记录"})`
              : "尚未启动自动化任务"}
          </span>
        </button>

        <button
          type="button"
          onClick={() => onOpenSub("report")}
          className="flex flex-col gap-1 rounded-xl border bg-card p-3.5 text-left transition-colors hover:border-amber-500/40"
        >
          <span className="flex items-center gap-1.5 text-xs text-muted-foreground">
            <FileTextIcon className="size-3.5 text-amber-500" />
            综合研究报告
          </span>
          <span className="text-lg font-semibold">Markdown + Mermaid</span>
          <span className="text-[11px] text-muted-foreground">汇总样本、调用链、研究证据与任务发现</span>
        </button>
      </div>

      {/* Three-column summary: Sample | Bound Device | Analysis Config */}
      <div className="grid gap-4 lg:grid-cols-3">
        {/* Sample / Study Object */}
        <section className="flex flex-col gap-3 rounded-xl border bg-card p-4">
          <div className="flex items-center justify-between gap-2">
            <h3 className="flex items-center gap-1.5 text-sm font-semibold">
              <BinaryIcon className="size-4 text-indigo-500" />
              研究对象
            </h3>
            <Badge variant="outline" className="font-mono text-[11px]">
              {projectKindLabel(project.kind)} / {project.platform}
            </Badge>
          </div>
          <dl className="grid grid-cols-[68px_minmax(0,1fr)] gap-x-2 gap-y-1.5 text-xs">
            <dt className="text-muted-foreground">样本名称</dt>
            <dd className="truncate font-medium" title={targetLabel(project)}>
              {targetLabel(project)}
            </dd>
            <dt className="text-muted-foreground">包名/标识</dt>
            <dd className="truncate font-mono">{present(project.package_name) ?? "—"}</dd>
            <dt className="text-muted-foreground">SHA-256</dt>
            <dd className="truncate font-mono" title={project.sha256}>
              {shortSha(project.sha256)}
            </dd>
            <dt className="text-muted-foreground">工作区路径</dt>
            <dd className="truncate font-mono" title={relPath}>
              {relPath ?? "—"}
            </dd>
            <dt className="text-muted-foreground">保护特征</dt>
            <dd className="flex flex-wrap gap-1">
              {project.is_packed ? (
                <Badge className="h-5 bg-amber-500/15 px-1.5 text-[10px] text-amber-700 dark:text-amber-300">
                  加壳{project.packer ? `: ${project.packer}` : ""}
                </Badge>
              ) : (
                <Badge variant="secondary" className="h-5 px-1.5 text-[10px]">
                  未检出壳
                </Badge>
              )}
              {project.obfuscation_level && project.obfuscation_level !== "none" && (
                <Badge className="h-5 bg-violet-500/15 px-1.5 text-[10px] text-violet-700 dark:text-violet-300">
                  混淆 {project.obfuscation_level}
                </Badge>
              )}
            </dd>
          </dl>
          <div className="mt-auto flex flex-wrap gap-2 pt-2">
            <Button size="sm" variant="outline" className="h-7 text-xs" onClick={() => onAddSample("upload")}>
              <UploadIcon className="size-3" />
              上传新样本
            </Button>
            <Button size="sm" variant="outline" className="h-7 text-xs" onClick={() => onAddSample("device")}>
              <PackageSearchIcon className="size-3" />
              从模拟器导入
            </Button>
          </div>
        </section>

        {/* Bound Device */}
        <section className="flex flex-col gap-3 rounded-xl border bg-card p-4">
          <div className="flex items-center justify-between gap-2">
            <h3 className="flex items-center gap-1.5 text-sm font-semibold">
              <SmartphoneIcon className="size-4 text-emerald-500" />
              绑定设备与动态环境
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
                {boundDevice.online ? "在线" : "离线"}
              </Badge>
            ) : (
              <Badge variant="outline" className="h-5 px-1.5 text-[10px]">
                未绑定
              </Badge>
            )}
          </div>
          {boundDevice ? (
            <dl className="grid grid-cols-[68px_minmax(0,1fr)] gap-x-2 gap-y-1.5 text-xs">
              <dt className="text-muted-foreground">设备名称</dt>
              <dd className="truncate font-medium">{boundDevice.name}</dd>
              <dt className="text-muted-foreground">类型/平台</dt>
              <dd className="truncate">
                {kindMeta(boundDevice.kind).label} · {boundDevice.platform}
                {boundDevice.abi ? ` (${boundDevice.abi})` : ""}
              </dd>
              <dt className="text-muted-foreground">所属宿主</dt>
              <dd className="truncate font-mono">
                {present(boundDevice.host_name) ?? boundDevice.host_id ?? "—"}
                {boundDevice.host_os ? ` · ${boundDevice.host_os}` : ""}
              </dd>
              <dt className="text-muted-foreground">ADB 地址</dt>
              <dd className="truncate font-mono">{boundDevice.adb_addr || boundDevice.id}</dd>
            </dl>
          ) : (
            <p className="text-xs leading-relaxed text-muted-foreground">
              尚未绑定模拟器或真机。你可以在顶部栏直接选择在线设备（如 MuMu、雷电、AVD 或 USB 真机），用于 Frida
              动态追踪、实时投屏接管和 :8788 流量取证。
            </p>
          )}
          <div className="mt-auto flex flex-wrap gap-2 pt-2">
            <Button size="sm" variant="outline" className="h-7 text-xs" onClick={() => onOpenSub("screen")}>
              <MonitorPlayIcon className="size-3" />
              打开实时投屏
            </Button>
            <Button size="sm" variant="outline" className="h-7 text-xs" onClick={onOpenDeviceCenter}>
              <CpuIcon className="size-3" />
              设备中心
            </Button>
          </div>
        </section>

        {/* Analysis Configuration (Model / Tools / Skills / Knowledge) */}
        <section className="flex flex-col gap-3 rounded-xl border bg-card p-4">
          <div className="flex items-center justify-between gap-2">
            <h3 className="flex items-center gap-1.5 text-sm font-semibold">
              <SwordsIcon className="size-4 text-sky-500" />
              分析配置与三端能力
            </h3>
            <Badge variant="secondary" className="h-5 px-1.5 text-[10px]">
              {onlineHosts.length}/{hosts.length} 宿主在线
            </Badge>
          </div>
          <div className="space-y-2 text-xs">
            <div>
              <div className="mb-1 text-muted-foreground">本机/远端宿主已就绪工具</div>
              <div className="flex flex-wrap gap-1">
                {matchedTools.length > 0 ? (
                  matchedTools.map((tool) => (
                    <Badge key={tool} variant="outline" className="h-5 px-1.5 font-mono text-[10px] uppercase">
                      {tool}
                    </Badge>
                  ))
                ) : (
                  <span className="text-muted-foreground">
                    {onlineHosts.length > 0
                      ? "已连接宿主，可在「环境体检」查看详细工具路径"
                      : "未连接 revlab-hostd，可打开 macOS / Windows 桌面端自动拉起"}
                  </span>
                )}
              </div>
            </div>
            <div className="flex items-center justify-between text-muted-foreground">
              <span>武器库目录 / 知识库</span>
              <span className="font-mono text-foreground">{tools.length} 工具 · MASTG / MASVS</span>
            </div>
          </div>
          <div className="mt-auto grid grid-cols-2 gap-1.5 pt-2">
            <Button asChild size="sm" variant="outline" className="h-7 justify-start text-xs">
              <Link href="/system/llm">
                <BrainIcon className="size-3" />
                模型配置
              </Link>
            </Button>
            <Button asChild size="sm" variant="outline" className="h-7 justify-start text-xs">
              <Link href="/system/skills">
                <BotIcon className="size-3" />
                技能 (7 RevLab)
              </Link>
            </Button>
            <Button asChild size="sm" variant="outline" className="h-7 justify-start text-xs">
              <Link href="/system/mcp">
                <PlugIcon className="size-3" />
                MCP 通道
              </Link>
            </Button>
            <Button asChild size="sm" variant="outline" className="h-7 justify-start text-xs">
              <Link href="/function/traffic">
                <NetworkIcon className="size-3" />
                :8788 流量
              </Link>
            </Button>
            <Button asChild size="sm" variant="outline" className="h-7 justify-start text-xs">
              <Link href="/function/assets">
                <ServerIcon className="size-3" />
                原生资产图
              </Link>
            </Button>
            <Button asChild size="sm" variant="outline" className="h-7 justify-start text-xs">
              <Link href="/system/tools">
                <BookOpenIcon className="size-3" />
                工具管理
              </Link>
            </Button>
          </div>
        </section>
      </div>
    </div>
  );
}
