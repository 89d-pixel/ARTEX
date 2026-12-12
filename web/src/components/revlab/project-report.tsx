"use client";

import * as React from "react";

import { CheckIcon, CopyIcon, DownloadIcon, FileTextIcon, Loader2Icon, RefreshCwIcon } from "lucide-react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

import { getCallGraphReport, sampleRelPath } from "./api";
import { present, targetLabel } from "./device-meta";
import { projectKindLabel } from "./project-list";
import type {
  CallGraphReport,
  RevlabDevice,
  RevlabProjectTask,
  RevlabResearchEntry,
  RevlabResearchWorkspace,
  RevlabTarget,
} from "./types";

interface ProjectReportProps {
  project: RevlabTarget;
  boundDevice?: RevlabDevice;
  research: RevlabResearchWorkspace | null;
  tasks: RevlabProjectTask[];
}

const KIND_LABELS: Record<RevlabResearchEntry["kind"], string> = {
  checkpoint: "检查点",
  fact: "事实",
  conflict: "矛盾",
  hypothesis: "假设",
  todo: "待办",
};

function buildComprehensiveMarkdown(opts: {
  project: RevlabTarget;
  boundDevice?: RevlabDevice;
  research: RevlabResearchWorkspace | null;
  tasks: RevlabProjectTask[];
  graphReport: CallGraphReport | null;
}): string {
  const { project, boundDevice, research, tasks, graphReport } = opts;
  const lines: string[] = [];

  lines.push(`# ARTEX RevLab 综合研究报告 · ${targetLabel(project)}`);
  lines.push("");
  lines.push(`> 生成时间：${new Date().toLocaleString("zh-CN")}`);
  lines.push("");
  lines.push("## 1. 项目与样本信息");
  lines.push("");
  lines.push(`- **项目 ID**：\`${project.id}\``);
  lines.push(`- **样本名称**：${targetLabel(project)}`);
  lines.push(`- **类型 / 平台**：\`${projectKindLabel(project.kind)}\` / \`${project.platform}\``);
  if (present(project.package_name)) lines.push(`- **包名 / Bundle ID**：\`${project.package_name}\``);
  if (project.sha256) lines.push(`- **SHA-256**：\`${project.sha256}\``);
  const rel = sampleRelPath(project);
  if (rel) lines.push(`- **工作区路径**：\`${rel}\``);
  if (project.is_packed) lines.push(`- **加壳特征**：${project.packer || "检测到加壳"}`);
  if (project.obfuscation_level && project.obfuscation_level !== "none") {
    lines.push(`- **混淆级别**：${project.obfuscation_level}`);
  }
  if (boundDevice) {
    lines.push(`- **绑定设备**：${boundDevice.name} (\`${boundDevice.id}\`, ${boundDevice.online ? "在线" : "离线"})`);
  }
  lines.push("");

  const goal = (research?.research_goal ?? project.research_goal ?? "").trim();
  lines.push("## 2. 研究目标");
  lines.push("");
  lines.push(goal || "_尚未填写研究目标。_");
  lines.push("");

  lines.push("## 3. 研究线与证据结论");
  lines.push("");
  const researchLines = research?.lines ?? [];
  if (researchLines.length === 0) {
    lines.push("_暂无研究线记录。_");
    lines.push("");
  } else {
    for (const rl of researchLines) {
      lines.push(`### ${rl.title}（${rl.entries.length} 条记录）`);
      if (rl.summary) {
        lines.push("");
        lines.push(rl.summary);
      }
      lines.push("");
      if (rl.entries.length === 0) {
        lines.push("_该研究线暂无记录。_");
        lines.push("");
        continue;
      }
      for (const entry of rl.entries) {
        const badge = KIND_LABELS[entry.kind] ?? entry.kind;
        lines.push(`- **[${badge}] ${entry.title || "未命名记录"}**`);
        if (entry.body) {
          for (const bodyLine of entry.body.split("\n")) {
            lines.push(`  ${bodyLine}`);
          }
        }
        const sources = entry.source
          .split("\n")
          .map((s) => s.trim())
          .filter(Boolean);
        if (sources.length > 0) {
          lines.push(`  - 证据来源：${sources.map((s) => `\`${s}\``).join("、")}`);
        }
      }
      lines.push("");
    }
  }

  lines.push("## 4. 关联 ARTEX AI 分析任务");
  lines.push("");
  if (tasks.length === 0) {
    lines.push("_暂无关联 AI 任务。_");
    lines.push("");
  } else {
    lines.push("| 任务 ID | 名称 | 状态 | 目标达成 | 发现数 |");
    lines.push("|---|---|---|---|---|");
    for (const task of tasks) {
      const f =
        typeof task.findings === "number"
          ? task.findings
          : task.findings
            ? (task.findings.critical ?? 0) +
              (task.findings.high ?? 0) +
              (task.findings.medium ?? 0) +
              (task.findings.low ?? 0)
            : 0;
      const g = task.goals_total ? `${task.goals_met ?? 0}/${task.goals_total}` : "—";
      lines.push(
        `| #${task.id} | ${(task.name || "未命名任务").replace(/\|/g, "\\|")} | ${task.status} | ${g} | ${f} |`,
      );
    }
    lines.push("");
  }

  lines.push("## 5. 调用图与行为链路报告");
  lines.push("");
  if (graphReport?.markdown?.trim()) {
    lines.push(graphReport.markdown.trim());
  } else {
    lines.push("_调用图尚未生成或无节点数据。可在「调用图与行为链路」页签执行静态骨架分析或启动 AI 分析。_");
  }
  lines.push("");

  return lines.join("\n");
}

export function ProjectReport({ project, boundDevice, research, tasks }: ProjectReportProps) {
  const [graphReport, setGraphReport] = React.useState<CallGraphReport | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [mode, setMode] = React.useState<"preview" | "source">("preview");
  const [copied, setCopied] = React.useState(false);

  const loadGraphReport = React.useCallback(async () => {
    setLoading(true);
    try {
      const rep = await getCallGraphReport(project.id);
      setGraphReport(rep);
    } catch {
      setGraphReport(null);
    } finally {
      setLoading(false);
    }
  }, [project.id]);

  React.useEffect(() => {
    void loadGraphReport();
  }, [loadGraphReport]);

  const markdown = React.useMemo(
    () => buildComprehensiveMarkdown({ project, boundDevice, research, tasks, graphReport }),
    [project, boundDevice, research, tasks, graphReport],
  );

  const copyMarkdown = async () => {
    try {
      await navigator.clipboard.writeText(markdown);
      setCopied(true);
      toast.success("已复制综合报告 Markdown");
      setTimeout(() => setCopied(false), 1800);
    } catch {
      toast.error("无法写入剪贴板，请切换到源码视图手动复制");
    }
  };

  const downloadMarkdown = () => {
    const blob = new Blob([markdown], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `revlab-report-${project.id}.md`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10_000);
    toast.success("已触发综合报告下载（桌面端如未弹出保存框，可直接点「复制 Markdown」）");
  };

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-2 rounded-xl border bg-muted/20 px-3 py-2">
        <div className="inline-flex h-8 items-center rounded-lg bg-muted p-0.5 text-xs">
          <button
            type="button"
            onClick={() => setMode("preview")}
            className={cn(
              "h-7 rounded-md px-3 font-medium transition-colors",
              mode === "preview" ? "bg-background text-foreground shadow-xs" : "text-muted-foreground",
            )}
          >
            报告预览
          </button>
          <button
            type="button"
            onClick={() => setMode("source")}
            className={cn(
              "h-7 rounded-md px-3 font-medium transition-colors",
              mode === "source" ? "bg-background text-foreground shadow-xs" : "text-muted-foreground",
            )}
          >
            Markdown 源码
          </button>
        </div>
        <div className="ml-auto flex flex-wrap items-center gap-2">
          <Button
            size="sm"
            variant="outline"
            className="h-8 text-xs"
            disabled={loading}
            onClick={() => void loadGraphReport()}
          >
            <RefreshCwIcon className={cn("size-3.5", loading && "animate-spin")} />
            刷新调用图报告
          </Button>
          <Button size="sm" variant="outline" className="h-8 text-xs" onClick={() => void copyMarkdown()}>
            {copied ? <CheckIcon className="size-3.5 text-emerald-500" /> : <CopyIcon className="size-3.5" />}
            复制 Markdown
          </Button>
          <Button size="sm" className="h-8 text-xs" onClick={downloadMarkdown}>
            <DownloadIcon className="size-3.5" />
            导出 .md
          </Button>
        </div>
      </div>

      <div className="rounded-xl border bg-card p-5">
        {loading && !graphReport ? (
          <div className="flex min-h-[260px] items-center justify-center gap-2 text-sm text-muted-foreground">
            <Loader2Icon className="size-4 animate-spin" />
            正在整合调用图与研究证据…
          </div>
        ) : mode === "source" ? (
          <pre className="max-h-[70vh] overflow-auto rounded-lg bg-muted/40 p-4 font-mono text-xs leading-relaxed whitespace-pre-wrap">
            {markdown}
          </pre>
        ) : (
          <article className="prose prose-sm dark:prose-invert max-w-none">
            <div className="mb-3 flex items-center gap-1.5 text-xs text-muted-foreground">
              <FileTextIcon className="size-3.5" />
              汇总了样本信息、研究目标、研究线证据、关联 AI 任务与调用图报告
            </div>
            <ReactMarkdown remarkPlugins={[remarkGfm]}>{markdown}</ReactMarkdown>
          </article>
        )}
      </div>
    </div>
  );
}
