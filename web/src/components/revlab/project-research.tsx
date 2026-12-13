"use client";

import * as React from "react";

import {
  ArrowDownUpIcon,
  BadgeCheckIcon,
  CheckIcon,
  DownloadIcon,
  FileSearchIcon,
  FlagIcon,
  GitBranchIcon,
  LightbulbIcon,
  ListTodoIcon,
  Loader2Icon,
  type LucideIcon,
  NotebookPenIcon,
  PencilIcon,
  PlusIcon,
  QuoteIcon,
  SaveIcon,
  SearchIcon,
  SparklesIcon,
  Trash2Icon,
  TriangleAlertIcon,
  UploadIcon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { FileIndex } from "@/components/studio/file-index";
import { decodeSnapshot, encodeSnapshot } from "@/components/studio/snapshot";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Textarea } from "@/components/ui/textarea";
import { cn } from "@/lib/utils";

import {
  createResearchEntry,
  createResearchLine,
  deleteResearchEntry,
  deleteResearchLine,
  importResearchSnapshot,
  updateResearchEntry,
  updateResearchLine,
} from "./api";
import { targetLabel } from "./device-meta";
import type { LaunchTaskRequest } from "./launch-task-dialog";
import type {
  RevlabResearchEntry,
  RevlabResearchKind,
  RevlabResearchLine,
  RevlabResearchWorkspace,
  RevlabTarget,
} from "./types";

const KIND_ORDER: readonly RevlabResearchKind[] = ["fact", "hypothesis", "conflict", "todo", "checkpoint"];

const KIND_META: Record<
  RevlabResearchKind,
  { label: string; hint: string; icon: LucideIcon; tone: string; dot: string }
> = {
  fact: {
    label: "事实",
    hint: "已核实的观察或定位，建议附证据路径",
    icon: BadgeCheckIcon,
    tone: "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
    dot: "bg-emerald-500",
  },
  hypothesis: {
    label: "假设",
    hint: "待静态或动态验证的推测",
    icon: LightbulbIcon,
    tone: "border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-300",
    dot: "bg-sky-500",
  },
  conflict: {
    label: "矛盾",
    hint: "与已有结论冲突的观测或反例",
    icon: TriangleAlertIcon,
    tone: "border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300",
    dot: "bg-rose-500",
  },
  todo: {
    label: "待办",
    hint: "下一步验证动作（可直接带入 AI 任务）",
    icon: ListTodoIcon,
    tone: "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300",
    dot: "bg-amber-500",
  },
  checkpoint: {
    label: "检查点",
    hint: "阶段性结论或已对拍验证的里程碑",
    icon: FlagIcon,
    tone: "border-violet-500/30 bg-violet-500/10 text-violet-700 dark:text-violet-300",
    dot: "bg-violet-500",
  },
};

const dayFmt = new Intl.DateTimeFormat("zh-CN", {
  year: "numeric",
  month: "long",
  day: "numeric",
  weekday: "short",
});
const timeFmt = new Intl.DateTimeFormat("zh-CN", { hour: "2-digit", minute: "2-digit", hourCycle: "h23" });

function sourceList(source: string): string[] {
  return [
    ...new Set(
      source
        .split("\n")
        .map((s) => s.trim())
        .filter(Boolean),
    ),
  ];
}

function appendSource(source: string, path: string): string {
  if (sourceList(source).includes(path)) return source;
  const trimmed = source.replace(/\s+$/, "");
  return trimmed ? `${trimmed}\n${path}` : path;
}

function removeSource(source: string, path: string): string {
  return sourceList(source)
    .filter((item) => item !== path)
    .join("\n");
}

function latestCheckpoint(line: RevlabResearchLine): RevlabResearchEntry | undefined {
  let latest: RevlabResearchEntry | undefined;
  for (const e of line.entries) {
    if (e.kind !== "checkpoint") continue;
    if (!latest || Date.parse(e.created_at) >= Date.parse(latest.created_at)) latest = e;
  }
  return latest;
}

export interface ProjectResearchProps {
  project: RevlabTarget;
  workspace: RevlabResearchWorkspace | null;
  loading: boolean;
  error: string | null;
  compact?: boolean;
  activeLineId?: string;
  onActiveLineChange?: (lineId: string) => void;
  onWorkspaceChange: (ws: RevlabResearchWorkspace) => void;
  onReload: () => void;
  onLaunchTask: (req: LaunchTaskRequest) => void;
  focusRequest?: { lineId?: string; entryId?: string; seq: number } | null;
  refreshVersion?: number;
}

export function ProjectResearch({
  project,
  workspace,
  loading,
  error,
  compact = false,
  activeLineId: controlledLineId,
  onActiveLineChange,
  onWorkspaceChange,
  onReload,
  onLaunchTask,
  focusRequest = null,
  refreshVersion = 0,
}: ProjectResearchProps) {
  const lines = workspace?.lines ?? [];
  const [internalLineId, setInternalLineId] = React.useState<string>("");
  const activeLineId = controlledLineId !== undefined ? controlledLineId : internalLineId;
  const setActiveLineId = React.useCallback(
    (nextId: string) => {
      if (controlledLineId === undefined) {
        setInternalLineId(nextId);
      }
      onActiveLineChange?.(nextId);
    },
    [controlledLineId, onActiveLineChange],
  );
  const [selectedEntryId, setSelectedEntryId] = React.useState<string>("");
  const [sideTab, setSideTab] = React.useState<"detail" | "files">("detail");
  const [compactComposerOpen, setCompactComposerOpen] = React.useState(false);
  const [compactFilesOpen, setCompactFilesOpen] = React.useState(false);
  const [kindFilter, setKindFilter] = React.useState<RevlabResearchKind | "all">("all");
  const [order, setOrder] = React.useState<"desc" | "asc">("desc");
  const [search, setSearch] = React.useState("");

  // Line create / rename state
  const [addingLine, setAddingLine] = React.useState(false);
  const [newLineTitle, setNewLineTitle] = React.useState("");
  const [renamingLineId, setRenamingLineId] = React.useState<string | null>(null);
  const [renameLineTitle, setRenameLineTitle] = React.useState("");
  const [busyLine, setBusyLine] = React.useState(false);

  // Composer state
  const [compKind, setCompKind] = React.useState<RevlabResearchKind>("fact");
  const [compTitle, setCompTitle] = React.useState("");
  const [compBody, setCompBody] = React.useState("");
  const [compSource, setCompSource] = React.useState("");
  const [creatingEntry, setCreatingEntry] = React.useState(false);

  // Selected entry editor draft
  const [editKind, setEditKind] = React.useState<RevlabResearchKind>("fact");
  const [editTitle, setEditTitle] = React.useState("");
  const [editBody, setEditBody] = React.useState("");
  const [editSource, setEditSource] = React.useState("");
  const [editLineId, setEditLineId] = React.useState("");
  const [savingEntry, setSavingEntry] = React.useState(false);
  const [focusedEntryId, setFocusedEntryId] = React.useState<string | null>(null);
  const importRef = React.useRef<HTMLInputElement>(null);
  const entriesContainerRef = React.useRef<HTMLDivElement>(null);
  const handledFocusSeqRef = React.useRef<number>(0);
  const focusTimerRef = React.useRef<ReturnType<typeof setTimeout> | null>(null);
  const prevRefreshVersionRef = React.useRef(refreshVersion);
  const onReloadRef = React.useRef(onReload);
  onReloadRef.current = onReload;

  React.useEffect(
    () => () => {
      if (focusTimerRef.current) clearTimeout(focusTimerRef.current);
    },
    [],
  );

  // Trigger workspace refresh cleanly when refreshVersion increments
  React.useEffect(() => {
    if (prevRefreshVersionRef.current === refreshVersion) return;
    prevRefreshVersionRef.current = refreshVersion;
    onReloadRef.current();
  }, [refreshVersion]);

  // P0-05: Handle cross-panel focusRequest (switch line, clear blocking filters, highlight & scroll entry)
  React.useEffect(() => {
    if (!focusRequest || focusRequest.seq === handledFocusSeqRef.current) return;
    if (!workspace && loading) return;

    const targetEntryId = focusRequest.entryId;
    let targetLineId = focusRequest.lineId;
    if (!targetLineId && targetEntryId) {
      targetLineId = lines.find((l) => l.entries.some((e) => e.id === targetEntryId))?.id;
    }

    // If workspace is still loading and target line/entry hasn't arrived yet, wait for data
    const hasTargetLine = Boolean(targetLineId && lines.some((l) => l.id === targetLineId));
    const hasTargetEntry = Boolean(targetEntryId && lines.some((l) => l.entries.some((e) => e.id === targetEntryId)));
    if (loading && ((targetLineId && !hasTargetLine) || (targetEntryId && !hasTargetEntry))) {
      return;
    }

    handledFocusSeqRef.current = focusRequest.seq;

    if (targetLineId && lines.some((l) => l.id === targetLineId)) {
      setActiveLineId(targetLineId);
    }
    setSearch("");
    setKindFilter("all");
    setCompactFilesOpen(false);

    if (targetEntryId) {
      setSelectedEntryId(targetEntryId);
      setSideTab("detail");
      setFocusedEntryId(targetEntryId);
      if (focusTimerRef.current) clearTimeout(focusTimerRef.current);
      focusTimerRef.current = setTimeout(() => {
        setFocusedEntryId(null);
      }, 3200);
      requestAnimationFrame(() => {
        requestAnimationFrame(() => {
          const container = entriesContainerRef.current;
          if (!container) return;
          const cards = container.querySelectorAll<HTMLElement>("[data-research-entry-id]");
          for (const card of cards) {
            if (card.dataset.researchEntryId === targetEntryId) {
              card.scrollIntoView({ behavior: "smooth", block: "center" });
              break;
            }
          }
        });
      });
    }
  }, [focusRequest, lines, workspace, loading, setActiveLineId]);

  // Keep active line valid.
  React.useEffect(() => {
    if (lines.length === 0) {
      setActiveLineId("");
      return;
    }
    if (!lines.some((l) => l.id === activeLineId)) {
      setActiveLineId(lines[0].id);
    }
  }, [lines, activeLineId]);

  const activeLine = lines.find((l) => l.id === activeLineId) ?? lines[0];
  const selectedEntry = activeLine?.entries.find((e) => e.id === selectedEntryId);

  React.useEffect(() => {
    if (!selectedEntry) return;
    setEditKind(selectedEntry.kind);
    setEditTitle(selectedEntry.title);
    setEditBody(selectedEntry.body);
    setEditSource(selectedEntry.source);
    setEditLineId(selectedEntry.line_id);
  }, [selectedEntry?.id, selectedEntry?.updated_at]);

  const updateWS = (nextLines: RevlabResearchLine[]) => {
    onWorkspaceChange({
      target_id: project.id,
      research_goal: workspace?.research_goal ?? project.research_goal ?? "",
      lines: nextLines,
    });
  };

  const handleCreateLine = async (titleOverride?: string) => {
    const title = (titleOverride ?? newLineTitle).trim();
    if (!title) return;
    setBusyLine(true);
    try {
      const created = await createResearchLine(project.id, { title });
      updateWS([...lines, created]);
      setActiveLineId(created.id);
      setNewLineTitle("");
      setAddingLine(false);
      toast.success(`已创建研究线「${created.title}」`);
    } catch (e) {
      toast.error(`创建研究线失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusyLine(false);
    }
  };

  const handleRenameLine = async (lineId: string) => {
    const title = renameLineTitle.trim();
    if (!title) return;
    setBusyLine(true);
    try {
      const updated = await updateResearchLine(project.id, lineId, { title });
      updateWS(lines.map((l) => (l.id === lineId ? { ...l, ...updated } : l)));
      setRenamingLineId(null);
      toast.success("已重命名研究线");
    } catch (e) {
      toast.error(`重命名失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusyLine(false);
    }
  };

  const handleDeleteLine = async (line: RevlabResearchLine) => {
    if (!window.confirm(`确定删除研究线「${line.title}」及其 ${line.entries.length} 条记录吗？此操作不可撤销。`)) {
      return;
    }
    setBusyLine(true);
    try {
      await deleteResearchLine(project.id, line.id);
      const next = lines.filter((l) => l.id !== line.id);
      updateWS(next);
      if (activeLineId === line.id) setActiveLineId(next[0]?.id ?? "");
      if (selectedEntry?.line_id === line.id) setSelectedEntryId("");
      toast.success(`已删除研究线「${line.title}」`);
    } catch (e) {
      toast.error(`删除失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setBusyLine(false);
    }
  };

  const handleCreateEntry = async () => {
    if (!activeLine) return;
    if (!compTitle.trim() && !compBody.trim()) {
      toast.error("请填写记录标题或内容");
      return;
    }
    setCreatingEntry(true);
    try {
      const created = await createResearchEntry(project.id, activeLine.id, {
        kind: compKind,
        title: compTitle.trim(),
        body: compBody.trim(),
        source: compSource.trim(),
      });
      updateWS(lines.map((l) => (l.id === activeLine.id ? { ...l, entries: [...l.entries, created] } : l)));
      setCompTitle("");
      setCompBody("");
      setCompSource("");
      setSelectedEntryId(created.id);
      setSideTab("detail");
    } catch (e) {
      toast.error(`保存记录失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setCreatingEntry(false);
    }
  };

  const entryDirty =
    !!selectedEntry &&
    (editKind !== selectedEntry.kind ||
      editTitle !== selectedEntry.title ||
      editBody !== selectedEntry.body ||
      editSource !== selectedEntry.source ||
      editLineId !== selectedEntry.line_id);

  const handleSaveEntry = async (overrideSource?: string) => {
    if (!selectedEntry) return;
    const nextSource = overrideSource ?? editSource;
    setSavingEntry(true);
    try {
      const updated = await updateResearchEntry(project.id, selectedEntry.id, {
        line_id: editLineId || selectedEntry.line_id,
        kind: editKind,
        title: editTitle.trim(),
        body: editBody.trim(),
        source: nextSource.trim(),
      });
      const moved = updated.line_id !== selectedEntry.line_id;
      const nextLines = lines.map((l) => {
        if (moved && l.id === selectedEntry.line_id) {
          return { ...l, entries: l.entries.filter((e) => e.id !== selectedEntry.id) };
        }
        if (moved && l.id === updated.line_id) {
          return { ...l, entries: [...l.entries, updated] };
        }
        if (!moved && l.id === updated.line_id) {
          return { ...l, entries: l.entries.map((e) => (e.id === updated.id ? updated : e)) };
        }
        return l;
      });
      updateWS(nextLines);
      if (moved) setActiveLineId(updated.line_id);
      toast.success("记录已保存到服务端");
    } catch (e) {
      toast.error(`更新记录失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setSavingEntry(false);
    }
  };

  const handleDeleteEntry = async (entry: RevlabResearchEntry) => {
    if (!window.confirm(`确定删除记录「${entry.title || "未命名记录"}」吗？`)) return;
    setSavingEntry(true);
    try {
      await deleteResearchEntry(project.id, entry.id);
      updateWS(
        lines.map((l) => (l.id === entry.line_id ? { ...l, entries: l.entries.filter((e) => e.id !== entry.id) } : l)),
      );
      if (selectedEntryId === entry.id) setSelectedEntryId("");
      toast.success("记录已删除");
    } catch (e) {
      toast.error(`删除记录失败：${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setSavingEntry(false);
    }
  };

  // Cite a file path from the read-only local FileIndex directly into the active entry or composer.
  const handleCiteFile = (relativePath: string) => {
    if (selectedEntry) {
      const next = appendSource(editSource, relativePath);
      setEditSource(next);
      void handleSaveEntry(next);
      toast.success(`已引用证据：${relativePath}`);
    } else {
      setCompSource((prev) => appendSource(prev, relativePath));
      toast.success(`已写入新记录证据来源：${relativePath}`);
    }
  };

  const handleExportSnapshot = () => {
    try {
      const json = encodeSnapshot({
        id: project.id,
        title: targetLabel(project),
        lines: lines.map((l) => ({
          id: l.id,
          title: l.title,
          entries: l.entries.map((e) => ({
            id: e.id,
            title: e.title,
            body: e.body,
            source: e.source,
            kind: e.kind,
            createdAt: e.created_at,
          })),
        })),
      });
      const blob = new Blob([json], { type: "application/json;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `revlab-research-${project.id}.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 10_000);
      toast.success("研究快照 JSON 已导出");
    } catch (e) {
      toast.error(`导出失败：${e instanceof Error ? e.message : String(e)}`);
    }
  };

  const handleImportSnapshotFile = async (file: File) => {
    try {
      const text = await file.text();
      // Validate Studio v1 snapshot format first when possible, otherwise pass raw JSON lines.
      let payload: unknown;
      try {
        const parsed = decodeSnapshot(text);
        payload = { version: 1, project: parsed };
      } catch {
        payload = JSON.parse(text);
      }
      const res = await importResearchSnapshot(project.id, payload);
      onWorkspaceChange(res.workspace);
      if (res.workspace.lines.length > 0) {
        setActiveLineId(res.workspace.lines[res.workspace.lines.length - 1].id);
      }
      toast.success(`已导入 ${res.imported_lines} 条研究线、${res.imported_entries} 条记录`);
    } catch (e) {
      toast.error(`导入快照失败：${e instanceof Error ? e.message : String(e)}`);
    }
  };

  // Filter & group timeline entries for the active line
  const tokens = search.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const filteredEntries = React.useMemo(() => {
    const raw = activeLine?.entries ?? [];
    return raw
      .filter((e) => kindFilter === "all" || e.kind === kindFilter)
      .filter((e) => {
        if (tokens.length === 0) return true;
        const hay = `${e.title}\n${e.body}\n${e.source}\n${KIND_META[e.kind].label}`.toLowerCase();
        return tokens.every((tk) => hay.includes(tk));
      })
      .sort((a, b) => {
        const diff = Date.parse(a.created_at) - Date.parse(b.created_at);
        return order === "desc" ? -diff : diff;
      });
  }, [activeLine, kindFilter, tokens, order]);

  const dayGroups = React.useMemo(() => {
    const groups: Array<{ key: string; label: string; entries: RevlabResearchEntry[] }> = [];
    for (const e of filteredEntries) {
      const d = new Date(Date.parse(e.created_at) || Date.now());
      const key = `${d.getFullYear()}-${d.getMonth()}-${d.getDate()}`;
      const last = groups[groups.length - 1];
      if (last && last.key === key) last.entries.push(e);
      else groups.push({ key, label: dayFmt.format(d), entries: [e] });
    }
    return groups;
  }, [filteredEntries]);

  const kindCounts = React.useMemo(() => {
    const counts: Record<RevlabResearchKind, number> = {
      fact: 0,
      hypothesis: 0,
      conflict: 0,
      todo: 0,
      checkpoint: 0,
    };
    for (const e of activeLine?.entries ?? []) counts[e.kind] += 1;
    return counts;
  }, [activeLine]);

  if (loading && !workspace) {
    return (
      <div className="flex min-h-[320px] items-center justify-center gap-2 text-sm text-muted-foreground">
        <Loader2Icon className="size-4 animate-spin" />
        加载研究线与证据笔记…
      </div>
    );
  }

  if (compact) {
    return (
      <div className="flex h-full min-h-0 min-w-0 flex-col gap-2">
        {/* Compact top bar: research-line selector + quick actions */}
        <div className="flex min-w-0 shrink-0 flex-col gap-1.5 rounded-lg border bg-muted/20 p-2">
          <div className="flex min-w-0 items-center gap-1.5">
            {lines.length > 0 ? (
              <NativeSelect
                aria-label="研究线"
                value={activeLine?.id ?? ""}
                onChange={(e) => {
                  setActiveLineId(e.target.value);
                  setSelectedEntryId("");
                }}
                className="h-7 min-w-0 flex-1 text-xs"
              >
                {lines.map((line) => (
                  <NativeSelectOption key={line.id} value={line.id}>
                    {line.title} ({line.entries.length})
                  </NativeSelectOption>
                ))}
              </NativeSelect>
            ) : (
              <Button
                size="sm"
                variant="outline"
                className="h-7 flex-1 text-xs"
                disabled={busyLine}
                onClick={() => void handleCreateLine("主线")}
              >
                <PlusIcon className="size-3" />
                创建「主线」
              </Button>
            )}
            <Button
              size="icon-xs"
              variant="outline"
              onClick={() => setAddingLine((v) => !v)}
              aria-label="新增研究线"
              title="新增研究线"
            >
              <PlusIcon />
            </Button>
            <Button
              size="icon-xs"
              variant={compactFilesOpen ? "secondary" : "outline"}
              onClick={() => setCompactFilesOpen((v) => !v)}
              aria-label="本地目录接管"
              title="本地目录接管"
            >
              <FileSearchIcon />
            </Button>
            {activeLine && (
              <Button
                size="icon-xs"
                className="bg-indigo-600 text-white hover:bg-indigo-600/90"
                title="基于当前研究线启动 AI 任务"
                aria-label="基于当前研究线启动 AI 任务"
                onClick={() =>
                  onLaunchTask({
                    target: project,
                    researchGoal: workspace?.research_goal || undefined,
                    researchLine: activeLine,
                    template: "custom",
                  })
                }
              >
                <SparklesIcon />
              </Button>
            )}
          </div>

          {addingLine && (
            <form
              className="flex min-w-0 items-center gap-1"
              onSubmit={(e) => {
                e.preventDefault();
                void handleCreateLine();
              }}
            >
              <Input
                autoFocus
                value={newLineTitle}
                onChange={(e) => setNewLineTitle(e.target.value)}
                placeholder="例如：登录签名主线"
                className="h-7 min-w-0 flex-1 text-xs"
              />
              <Button type="submit" size="icon-xs" variant="ghost" disabled={busyLine || !newLineTitle.trim()}>
                <CheckIcon />
              </Button>
              <Button type="button" size="icon-xs" variant="ghost" onClick={() => setAddingLine(false)}>
                <XIcon />
              </Button>
            </form>
          )}

          <div className="flex min-w-0 items-center gap-1.5">
            <div className="relative min-w-0 flex-1">
              <SearchIcon className="pointer-events-none absolute top-1/2 left-2 size-3 -translate-y-1/2 text-muted-foreground" />
              <Input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="搜索研究记录或证据…"
                className="h-7 min-w-0 pl-7 text-xs"
              />
            </div>
            <Button
              size="icon-xs"
              variant="ghost"
              title={order === "desc" ? "最新在前" : "最早在前"}
              onClick={() => setOrder((o) => (o === "desc" ? "asc" : "desc"))}
            >
              <ArrowDownUpIcon className="size-3" />
            </Button>
          </div>

          {activeLine && (
            <div className="flex flex-wrap items-center gap-1">
              <button
                type="button"
                onClick={() => setKindFilter("all")}
                className={cn(
                  "inline-flex h-5 items-center gap-1 rounded-full border px-1.5 text-[11px]",
                  kindFilter === "all"
                    ? "border-primary/40 bg-primary/10 text-foreground"
                    : "border-transparent text-muted-foreground hover:bg-muted",
                )}
              >
                全部 <span className="tabular-nums">{activeLine.entries.length}</span>
              </button>
              {KIND_ORDER.map((kind) => (
                <button
                  key={kind}
                  type="button"
                  onClick={() => setKindFilter(kind)}
                  className={cn(
                    "inline-flex h-5 items-center gap-1 rounded-full border px-1.5 text-[11px]",
                    kindFilter === kind
                      ? "border-primary/40 bg-primary/10 text-foreground"
                      : "border-transparent text-muted-foreground hover:bg-muted",
                  )}
                >
                  <span className={cn("size-1.5 rounded-full", KIND_META[kind].dot)} />
                  {KIND_META[kind].label}
                  <span className="tabular-nums">{kindCounts[kind]}</span>
                </button>
              ))}
            </div>
          )}
        </div>

        {error && (
          <div className="flex min-w-0 items-center justify-between gap-2 rounded-lg border border-red-500/40 bg-red-500/5 px-2.5 py-1.5 text-xs text-red-600 dark:text-red-400">
            <span className="min-w-0 truncate">{error}</span>
            <Button size="sm" variant="outline" className="h-6 shrink-0 text-[11px]" onClick={onReload}>
              重试
            </Button>
          </div>
        )}

        {/* Keep FileIndex mounted when hidden so toggling preserves the 100k-file local index */}
        <div
          className={cn(
            "min-h-0 flex-1 overflow-y-auto rounded-lg border bg-card p-2",
            !compactFilesOpen && "hidden",
          )}
        >
          <FileIndex projectId={project.id} onCite={handleCiteFile} />
        </div>

        {/* Single-column records stream */}
        <div
          ref={entriesContainerRef}
          className={cn(
            "min-h-0 flex-1 overflow-y-auto rounded-lg border bg-card p-2",
            compactFilesOpen && "hidden",
          )}
        >
          {!activeLine ? (
            <div className="flex flex-col items-center justify-center gap-2 py-8 text-center text-xs text-muted-foreground">
              <NotebookPenIcon className="size-6 opacity-40" />
              <p>点击上方按钮创建研究线开始记录。</p>
            </div>
          ) : dayGroups.length === 0 ? (
            <p className="py-8 text-center text-xs text-muted-foreground">
              {activeLine.entries.length === 0 ? "本条研究线暂无记录。" : "没有符合当前筛选条件的记录。"}
            </p>
          ) : (
            <div className="flex min-w-0 flex-col gap-3">
              {dayGroups.map((group) => (
                <section key={group.key} className="flex min-w-0 flex-col gap-1.5">
                  <h4 className="text-[10.5px] font-medium text-muted-foreground">{group.label}</h4>
                  <div className="flex min-w-0 flex-col gap-1.5">
                    {group.entries.map((entry) => {
                      const meta = KIND_META[entry.kind];
                      const Icon = meta.icon;
                      const selected = entry.id === selectedEntry?.id;
                      const focused = entry.id === focusedEntryId;
                      const sources = sourceList(entry.source);
                      return (
                        <div
                          key={entry.id}
                          data-research-entry-id={entry.id}
                          className={cn(
                            "flex min-w-0 flex-col gap-1.5 rounded-lg border p-2 text-left transition-all",
                            focused
                              ? "border-primary bg-primary/10 ring-2 ring-primary/60"
                              : selected
                                ? "border-indigo-500/60 bg-indigo-500/5"
                                : entry.kind === "checkpoint"
                                  ? "border-violet-500/30 bg-violet-500/5"
                                  : "hover:bg-muted/40",
                          )}
                        >
                          <button
                            type="button"
                            onClick={() => setSelectedEntryId(selected ? "" : entry.id)}
                            className="flex min-w-0 flex-col gap-1 text-left"
                          >
                            <div className="flex min-w-0 items-center gap-1.5">
                              <span
                                className={cn(
                                  "inline-flex h-5 shrink-0 items-center gap-1 rounded border px-1.5 text-[10.5px] font-medium",
                                  meta.tone,
                                )}
                              >
                                <Icon className="size-3" />
                                {meta.label}
                              </span>
                              <span
                                className="min-w-0 flex-1 truncate text-xs font-semibold"
                                title={entry.title || "未命名记录"}
                              >
                                {entry.title || "未命名记录"}
                              </span>
                              <span className="shrink-0 font-mono text-[10px] text-muted-foreground">
                                {timeFmt.format(new Date(Date.parse(entry.created_at) || Date.now()))}
                              </span>
                            </div>
                            {!selected && entry.body && (
                              <p className="line-clamp-2 whitespace-pre-wrap break-words text-xs leading-relaxed text-muted-foreground">
                                {entry.body}
                              </p>
                            )}
                            {!selected && sources.length > 0 && (
                              <div className="flex min-w-0 flex-wrap gap-1 pt-0.5">
                                {sources.slice(0, 2).map((src) => (
                                  <Badge
                                    key={src}
                                    variant="outline"
                                    className="max-w-full truncate font-mono text-[10px]"
                                  >
                                    {src}
                                  </Badge>
                                ))}
                                {sources.length > 2 && (
                                  <Badge variant="secondary" className="text-[10px]">
                                    +{sources.length - 2}
                                  </Badge>
                                )}
                              </div>
                            )}
                          </button>

                          {selected && selectedEntry && (
                            <div className="flex min-w-0 flex-col gap-2 border-t pt-2">
                              <Input
                                value={editTitle}
                                onChange={(e) => setEditTitle(e.target.value)}
                                className="h-7 min-w-0 text-xs"
                              />
                              <Textarea
                                value={editBody}
                                onChange={(e) => setEditBody(e.target.value)}
                                rows={3}
                                className="min-w-0 text-xs leading-relaxed"
                              />
                              <Textarea
                                value={editSource}
                                onChange={(e) => setEditSource(e.target.value)}
                                rows={2}
                                className="min-w-0 font-mono text-[11px]"
                                placeholder="证据来源（每行一条）"
                              />
                              <div className="flex items-center justify-between gap-1.5">
                                <Button
                                  size="sm"
                                  variant="ghost"
                                  className="h-6 px-2 text-[11px] text-red-600 hover:bg-red-500/10 hover:text-red-600"
                                  disabled={savingEntry}
                                  onClick={() => void handleDeleteEntry(selectedEntry)}
                                >
                                  <Trash2Icon className="size-3" />
                                  删除
                                </Button>
                                <Button
                                  size="sm"
                                  className="h-6 px-2 text-[11px]"
                                  disabled={savingEntry || !entryDirty}
                                  onClick={() => void handleSaveEntry()}
                                >
                                  {savingEntry ? (
                                    <Loader2Icon className="size-3 animate-spin" />
                                  ) : (
                                    <SaveIcon className="size-3" />
                                  )}
                                  保存修改
                                </Button>
                              </div>
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </section>
              ))}
            </div>
          )}
        </div>

        {/* Expandable bottom composer */}
        {activeLine && (
          <div className="shrink-0 rounded-lg border bg-card">
            <button
              type="button"
              onClick={() => setCompactComposerOpen((v) => !v)}
              className="flex w-full items-center justify-between gap-2 px-2.5 py-2 text-left text-xs font-medium hover:bg-muted/30"
            >
              <span className="flex items-center gap-1.5">
                <PlusIcon className="size-3.5 text-primary" />
                新增研究记录
              </span>
              <Badge variant="outline" className="text-[10px]">
                {KIND_META[compKind].label}
              </Badge>
            </button>
            {compactComposerOpen && (
              <div className="flex flex-col gap-2 border-t bg-muted/15 p-2.5">
                <div className="flex flex-wrap items-center gap-1">
                  {KIND_ORDER.map((kind) => {
                    const meta = KIND_META[kind];
                    const Icon = meta.icon;
                    const active = compKind === kind;
                    return (
                      <button
                        key={kind}
                        type="button"
                        onClick={() => setCompKind(kind)}
                        className={cn(
                          "inline-flex h-6 items-center gap-1 rounded-md border px-1.5 text-[11px] transition-colors",
                          active
                            ? meta.tone
                            : "border-transparent text-muted-foreground hover:bg-muted hover:text-foreground",
                        )}
                      >
                        <Icon className="size-3" />
                        {meta.label}
                      </button>
                    );
                  })}
                </div>
                <Input
                  value={compTitle}
                  onChange={(e) => setCompTitle(e.target.value)}
                  placeholder={`记录一条「${KIND_META[compKind].label}」标题`}
                  className="h-7 min-w-0 text-xs"
                />
                <Textarea
                  value={compBody}
                  onChange={(e) => setCompBody(e.target.value)}
                  rows={2}
                  placeholder="详细说明、反编译偏移、抓包现象或验证结果…"
                  className="min-w-0 text-xs"
                />
                <div className="flex items-center gap-1.5">
                  <Input
                    value={compSource}
                    onChange={(e) => setCompSource(e.target.value)}
                    placeholder="证据来源…"
                    className="h-7 min-w-0 flex-1 font-mono text-[11px]"
                  />
                  <Button
                    size="sm"
                    className="h-7 shrink-0 text-xs"
                    disabled={creatingEntry || (!compTitle.trim() && !compBody.trim())}
                    onClick={async () => {
                      await handleCreateEntry();
                      setCompactComposerOpen(false);
                    }}
                  >
                    {creatingEntry ? <Loader2Icon className="size-3 animate-spin" /> : <PlusIcon className="size-3" />}
                    保存
                  </Button>
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    );
  }

  return (
    <div className="flex min-w-0 flex-col gap-3">
      {/* Toolbar */}
      <div className="flex flex-wrap items-center gap-2 rounded-xl border bg-muted/20 px-3 py-2">
        <div className="relative w-full sm:w-64">
          <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
          <Input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="搜索本条研究线内容或证据路径"
            className="h-8 pl-8 text-xs"
          />
        </div>
        {activeLine && (
          <Button
            size="sm"
            className="h-8 bg-indigo-600 text-white hover:bg-indigo-600/90"
            onClick={() =>
              onLaunchTask({
                target: project,
                researchGoal: workspace?.research_goal || undefined,
                researchLine: activeLine,
                template: "custom",
              })
            }
          >
            <SparklesIcon className="size-3.5" />
            基于当前研究线启动 AI 任务
          </Button>
        )}
        <div className="ml-auto flex flex-wrap items-center gap-1.5">
          <input
            ref={importRef}
            type="file"
            accept="application/json,.json"
            className="hidden"
            onChange={(e) => {
              const file = e.target.files?.[0];
              e.target.value = "";
              if (file) void handleImportSnapshotFile(file);
            }}
          />
          <Button
            size="sm"
            variant="outline"
            className="h-8 text-xs"
            onClick={() => importRef.current?.click()}
            title="导入 Studio 导出的研究快照 JSON，追加为本项目的服务端研究线"
          >
            <UploadIcon className="size-3.5" />
            导入快照
          </Button>
          <Button
            size="sm"
            variant="outline"
            className="h-8 text-xs"
            disabled={lines.length === 0}
            onClick={handleExportSnapshot}
          >
            <DownloadIcon className="size-3.5" />
            导出 JSON
          </Button>
        </div>
      </div>

      {error && (
        <div className="flex items-center justify-between rounded-lg border border-red-500/40 bg-red-500/5 px-3 py-2 text-xs text-red-600 dark:text-red-400">
          <span>{error}</span>
          <Button size="sm" variant="outline" className="h-7 text-xs" onClick={onReload}>
            重试
          </Button>
        </div>
      )}

      {/* Three-column workspace: Lines | Timeline + Composer | Detail + FileIndex */}
      <div className="grid min-h-[580px] min-w-0 gap-3 lg:grid-cols-[240px_minmax(0,1fr)_360px]">
        {/* Left: Research Lines */}
        <nav aria-label="研究线" className="flex min-h-0 min-w-0 flex-col overflow-hidden rounded-xl border bg-card">
          <div className="flex h-10 shrink-0 items-center justify-between border-b px-3">
            <span className="text-xs font-medium text-muted-foreground">研究线 · {lines.length}</span>
            <Button
              size="icon-xs"
              variant="ghost"
              onClick={() => setAddingLine(true)}
              aria-label="新增研究线"
              title="新增研究线"
            >
              <PlusIcon />
            </Button>
          </div>
          <div className="min-h-0 flex-1 overflow-y-auto p-1.5">
            {addingLine && (
              <form
                className="mb-1.5 flex items-center gap-1 px-1"
                onSubmit={(e) => {
                  e.preventDefault();
                  void handleCreateLine();
                }}
              >
                <Input
                  autoFocus
                  value={newLineTitle}
                  onChange={(e) => setNewLineTitle(e.target.value)}
                  placeholder="例如：登录签名主线"
                  className="h-7 text-xs"
                />
                <Button type="submit" size="icon-xs" variant="ghost" disabled={busyLine || !newLineTitle.trim()}>
                  <CheckIcon />
                </Button>
                <Button type="button" size="icon-xs" variant="ghost" onClick={() => setAddingLine(false)}>
                  <XIcon />
                </Button>
              </form>
            )}

            {lines.length === 0 && !addingLine ? (
              <div className="flex flex-col items-center gap-2 px-3 py-8 text-center">
                <GitBranchIcon className="size-6 text-muted-foreground/60" />
                <p className="text-xs leading-relaxed text-muted-foreground">
                  按逆向专题拆分研究线（如“登录签名”“反调试绕过”“Native 协议”），记录会持久保存在服务端。
                </p>
                <Button
                  size="sm"
                  variant="outline"
                  className="h-7 text-xs"
                  onClick={() => void handleCreateLine("主线")}
                >
                  <PlusIcon className="size-3" />
                  创建「主线」
                </Button>
              </div>
            ) : (
              <ul className="flex flex-col gap-0.5">
                {lines.map((line) => {
                  const active = line.id === activeLine?.id;
                  const cp = latestCheckpoint(line);
                  if (renamingLineId === line.id) {
                    return (
                      <li key={line.id} className="px-1 py-0.5">
                        <form
                          className="flex items-center gap-1"
                          onSubmit={(e) => {
                            e.preventDefault();
                            void handleRenameLine(line.id);
                          }}
                        >
                          <Input
                            autoFocus
                            value={renameLineTitle}
                            onChange={(e) => setRenameLineTitle(e.target.value)}
                            className="h-7 text-xs"
                          />
                          <Button type="submit" size="icon-xs" variant="ghost" disabled={busyLine}>
                            <CheckIcon />
                          </Button>
                          <Button type="button" size="icon-xs" variant="ghost" onClick={() => setRenamingLineId(null)}>
                            <XIcon />
                          </Button>
                        </form>
                      </li>
                    );
                  }
                  return (
                    <li
                      key={line.id}
                      className={cn(
                        "group flex items-start gap-0.5 rounded-lg pr-1 transition-colors",
                        active ? "bg-primary/10" : "hover:bg-muted",
                      )}
                    >
                      <button
                        type="button"
                        title={line.title}
                        onClick={() => {
                          setActiveLineId(line.id);
                          setSelectedEntryId("");
                        }}
                        className="flex min-w-0 flex-1 flex-col gap-0.5 rounded-lg px-2 py-1.5 text-left"
                      >
                        <span className="flex min-w-0 items-start gap-1.5">
                          <GitBranchIcon
                            className={cn("mt-0.5 size-3.5 shrink-0", active ? "text-primary" : "text-muted-foreground")}
                          />
                          <span
                            className={cn(
                              "min-w-0 flex-1 break-words line-clamp-2 text-xs leading-snug",
                              active && "font-semibold",
                            )}
                          >
                            {line.title}
                          </span>
                          <span className="shrink-0 text-[11px] text-muted-foreground tabular-nums">
                            {line.entries.length}
                          </span>
                        </span>
                        {cp && (
                          <span className="flex items-center gap-1 truncate pl-5 text-[11px] text-violet-600 dark:text-violet-300">
                            <FlagIcon className="size-2.5 shrink-0" />
                            <span className="truncate">{cp.title || cp.body}</span>
                          </span>
                        )}
                      </button>
                      <div className="mt-1 flex shrink-0 opacity-0 transition-opacity group-hover:opacity-100">
                        <Button
                          size="icon-xs"
                          variant="ghost"
                          onClick={() => {
                            setRenamingLineId(line.id);
                            setRenameLineTitle(line.title);
                          }}
                          title="重命名"
                        >
                          <PencilIcon />
                        </Button>
                        <Button
                          size="icon-xs"
                          variant="ghost"
                          className="hover:text-red-600"
                          onClick={() => void handleDeleteLine(line)}
                          title="删除研究线"
                        >
                          <Trash2Icon />
                        </Button>
                      </div>
                    </li>
                  );
                })}
              </ul>
            )}
          </div>
        </nav>

        {/* Center: Composer + Timeline */}
        <div className="flex min-h-0 min-w-0 flex-col overflow-hidden rounded-xl border bg-card">
          {!activeLine ? (
            <div className="flex flex-1 flex-col items-center justify-center gap-3 p-8 text-center text-sm text-muted-foreground">
              <NotebookPenIcon className="size-8 opacity-40" />
              <p>先在左侧创建一条研究线，再记录事实、假设、矛盾、待办或检查点。</p>
              <Button size="sm" onClick={() => void handleCreateLine("主线")}>
                <PlusIcon className="size-3.5" />
                新建「主线」并开始记录
              </Button>
            </div>
          ) : (
            <>
              {/* Composer */}
              <div className="border-b bg-muted/20 p-3">
                <div className="mb-2 flex flex-wrap items-center gap-1">
                  {KIND_ORDER.map((kind) => {
                    const meta = KIND_META[kind];
                    const Icon = meta.icon;
                    const active = compKind === kind;
                    return (
                      <button
                        key={kind}
                        type="button"
                        onClick={() => setCompKind(kind)}
                        title={meta.hint}
                        className={cn(
                          "inline-flex h-6 items-center gap-1 rounded-md border px-2 text-xs transition-colors",
                          active
                            ? meta.tone
                            : "border-transparent text-muted-foreground hover:bg-muted hover:text-foreground",
                        )}
                      >
                        <Icon className="size-3" />
                        {meta.label}
                      </button>
                    );
                  })}
                </div>
                <div className="flex flex-col gap-2">
                  <Input
                    value={compTitle}
                    onChange={(e) => setCompTitle(e.target.value)}
                    placeholder={`记录一条「${KIND_META[compKind].label}」标题（Ctrl/⌘+Enter 保存）`}
                    className="h-8 text-xs"
                    onKeyDown={(e) => {
                      if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
                        e.preventDefault();
                        void handleCreateEntry();
                      }
                    }}
                  />
                  <Textarea
                    value={compBody}
                    onChange={(e) => setCompBody(e.target.value)}
                    rows={2}
                    placeholder="详细说明、反编译偏移、抓包现象或验证结果…"
                    className="text-xs"
                    onKeyDown={(e) => {
                      if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
                        e.preventDefault();
                        void handleCreateEntry();
                      }
                    }}
                  />
                  <div className="flex flex-wrap items-center gap-2">
                    <div className="relative min-w-0 flex-1">
                      <QuoteIcon className="pointer-events-none absolute top-1/2 left-2.5 size-3 -translate-y-1/2 text-muted-foreground" />
                      <Input
                        value={compSource}
                        onChange={(e) => setCompSource(e.target.value)}
                        placeholder="证据来源（文件路径、偏移或右侧本地目录点「引用」自动填入）"
                        className="h-7 pl-7 font-mono text-[11px]"
                      />
                    </div>
                    <Button
                      size="sm"
                      className="h-7 text-xs"
                      disabled={creatingEntry || (!compTitle.trim() && !compBody.trim())}
                      onClick={() => void handleCreateEntry()}
                    >
                      {creatingEntry ? (
                        <Loader2Icon className="size-3 animate-spin" />
                      ) : (
                        <PlusIcon className="size-3" />
                      )}
                      保存记录
                    </Button>
                  </div>
                </div>
              </div>

              {/* Filter bar */}
              <div className="flex flex-wrap items-center gap-1 border-b px-3 py-2">
                <button
                  type="button"
                  onClick={() => setKindFilter("all")}
                  className={cn(
                    "inline-flex h-6 items-center gap-1 rounded-full border px-2 text-xs",
                    kindFilter === "all"
                      ? "border-primary/40 bg-primary/10 text-foreground"
                      : "border-transparent text-muted-foreground hover:bg-muted",
                  )}
                >
                  全部 <span className="tabular-nums">{activeLine.entries.length}</span>
                </button>
                {KIND_ORDER.map((kind) => (
                  <button
                    key={kind}
                    type="button"
                    onClick={() => setKindFilter(kind)}
                    className={cn(
                      "inline-flex h-6 items-center gap-1 rounded-full border px-2 text-xs",
                      kindFilter === kind
                        ? "border-primary/40 bg-primary/10 text-foreground"
                        : "border-transparent text-muted-foreground hover:bg-muted",
                    )}
                  >
                    <span className={cn("size-1.5 rounded-full", KIND_META[kind].dot)} />
                    {KIND_META[kind].label}
                    <span className="tabular-nums">{kindCounts[kind]}</span>
                  </button>
                ))}
                <Button
                  size="sm"
                  variant="ghost"
                  className="ml-auto h-6 px-2 text-xs"
                  onClick={() => setOrder((o) => (o === "desc" ? "asc" : "desc"))}
                >
                  <ArrowDownUpIcon className="size-3" />
                  {order === "desc" ? "最新在前" : "最早在前"}
                </Button>
              </div>

              {/* Timeline */}
              <div ref={entriesContainerRef} className="min-h-0 flex-1 overflow-y-auto p-3">
                {dayGroups.length === 0 ? (
                  <p className="py-10 text-center text-xs text-muted-foreground">
                    {activeLine.entries.length === 0
                      ? "本条研究线暂无记录，在上方输入内容或从右侧「本地目录」引用证据开始。"
                      : "没有符合当前筛选条件的记录。"}
                  </p>
                ) : (
                  <div className="flex flex-col gap-4">
                    {dayGroups.map((group) => (
                      <section key={group.key} className="flex flex-col gap-2">
                        <h4 className="text-[11px] font-medium text-muted-foreground">{group.label}</h4>
                        <div className="flex flex-col gap-2">
                          {group.entries.map((entry) => {
                            const meta = KIND_META[entry.kind];
                            const Icon = meta.icon;
                            const selected = entry.id === selectedEntry?.id;
                            const focused = entry.id === focusedEntryId;
                            const sources = sourceList(entry.source);
                            return (
                              <button
                                key={entry.id}
                                data-research-entry-id={entry.id}
                                type="button"
                                onClick={() => {
                                  setSelectedEntryId(entry.id);
                                  setSideTab("detail");
                                }}
                                className={cn(
                                  "flex flex-col gap-1.5 rounded-lg border p-2.5 text-left transition-all",
                                  focused
                                    ? "border-primary bg-primary/10 ring-2 ring-primary/60"
                                    : selected
                                      ? "border-indigo-500/60 bg-indigo-500/5 ring-2 ring-indigo-500/15"
                                      : entry.kind === "checkpoint"
                                        ? "border-violet-500/30 bg-violet-500/5 hover:border-violet-500/50"
                                        : "hover:bg-muted/40",
                                )}
                              >
                                <div className="flex items-center gap-2">
                                  <span
                                    className={cn(
                                      "inline-flex h-5 items-center gap-1 rounded border px-1.5 text-[11px] font-medium",
                                      meta.tone,
                                    )}
                                  >
                                    <Icon className="size-3" />
                                    {meta.label}
                                  </span>
                                  <span className="min-w-0 flex-1 truncate text-xs font-semibold">
                                    {entry.title || "未命名记录"}
                                  </span>
                                  <span className="shrink-0 font-mono text-[10px] text-muted-foreground">
                                    {timeFmt.format(new Date(Date.parse(entry.created_at) || Date.now()))}
                                  </span>
                                </div>
                                {entry.body && (
                                  <p className="line-clamp-3 whitespace-pre-wrap text-xs leading-relaxed text-muted-foreground">
                                    {entry.body}
                                  </p>
                                )}
                                {sources.length > 0 && (
                                  <div className="flex flex-wrap gap-1 pt-0.5">
                                    {sources.slice(0, 3).map((src) => (
                                      <Badge
                                        key={src}
                                        variant="outline"
                                        className="max-w-full truncate font-mono text-[10px]"
                                      >
                                        {src}
                                      </Badge>
                                    ))}
                                    {sources.length > 3 && (
                                      <Badge variant="secondary" className="text-[10px]">
                                        +{sources.length - 3}
                                      </Badge>
                                    )}
                                  </div>
                                )}
                              </button>
                            );
                          })}
                        </div>
                      </section>
                    ))}
                  </div>
                )}
              </div>
            </>
          )}
        </div>

        {/* Right: Detail Editor | Read-Only Local FileIndex */}
        <aside className="flex min-h-0 min-w-0 flex-col overflow-hidden rounded-xl border bg-card">
          <div className="flex h-10 shrink-0 items-center gap-1 border-b px-2">
            <button
              type="button"
              onClick={() => setSideTab("detail")}
              className={cn(
                "inline-flex h-7 flex-1 items-center justify-center gap-1.5 rounded-md text-xs font-medium",
                sideTab === "detail" ? "bg-muted text-foreground" : "text-muted-foreground hover:text-foreground",
              )}
            >
              <NotebookPenIcon className="size-3.5" />
              记录详情
            </button>
            <button
              type="button"
              onClick={() => setSideTab("files")}
              className={cn(
                "inline-flex h-7 flex-1 items-center justify-center gap-1.5 rounded-md text-xs font-medium",
                sideTab === "files" ? "bg-muted text-foreground" : "text-muted-foreground hover:text-foreground",
              )}
            >
              <FileSearchIcon className="size-3.5" />
              本地目录接管
            </button>
          </div>

          <div className={cn("min-h-0 flex-1 overflow-y-auto p-3", sideTab !== "detail" && "hidden")}>
            {!selectedEntry ? (
              <div className="flex h-full flex-col items-center justify-center gap-2 text-center text-xs text-muted-foreground">
                <NotebookPenIcon className="size-7 opacity-40" />
                <p>
                  在中间时间线选择一条记录查看或编辑详情，或切到「本地目录接管」只读浏览旧项目/反编译目录并一键引用证据。
                </p>
              </div>
            ) : (
              <div className="flex flex-col gap-3">
                <div className="flex flex-wrap gap-1">
                  {KIND_ORDER.map((kind) => {
                    const meta = KIND_META[kind];
                    const Icon = meta.icon;
                    return (
                      <button
                        key={kind}
                        type="button"
                        onClick={() => setEditKind(kind)}
                        className={cn(
                          "inline-flex h-6 items-center gap-1 rounded-md border px-1.5 text-xs",
                          editKind === kind ? meta.tone : "border-transparent text-muted-foreground hover:bg-muted",
                        )}
                      >
                        <Icon className="size-3" />
                        {meta.label}
                      </button>
                    );
                  })}
                </div>

                <label className="flex flex-col gap-1 text-xs font-medium">
                  标题
                  <Input value={editTitle} onChange={(e) => setEditTitle(e.target.value)} className="h-8 text-xs" />
                </label>

                <label className="flex flex-col gap-1 text-xs font-medium">
                  详细记录
                  <Textarea
                    value={editBody}
                    onChange={(e) => setEditBody(e.target.value)}
                    rows={7}
                    className="text-xs leading-relaxed"
                  />
                </label>

                <label className="flex flex-col gap-1 text-xs font-medium">
                  证据来源（每行一条）
                  <Textarea
                    value={editSource}
                    onChange={(e) => setEditSource(e.target.value)}
                    rows={3}
                    className="font-mono text-[11px]"
                    placeholder="点击「本地目录接管」中的引用按钮自动追加"
                  />
                </label>

                {sourceList(editSource).length > 0 && (
                  <div className="flex flex-wrap gap-1">
                    {sourceList(editSource).map((item) => (
                      <Badge key={item} variant="secondary" className="max-w-full gap-1 font-mono text-[10px]">
                        <span className="truncate">{item}</span>
                        <button
                          type="button"
                          onClick={() => setEditSource((prev) => removeSource(prev, item))}
                          aria-label={`移除证据 ${item}`}
                        >
                          <XIcon className="size-2.5" />
                        </button>
                      </Badge>
                    ))}
                  </div>
                )}

                {lines.length > 1 && (
                  <label className="flex flex-col gap-1 text-xs font-medium">
                    所属研究线
                    <NativeSelect
                      value={editLineId}
                      onChange={(e) => setEditLineId(e.target.value)}
                      className="h-8 text-xs"
                    >
                      {lines.map((l) => (
                        <NativeSelectOption key={l.id} value={l.id}>
                          {l.title}
                        </NativeSelectOption>
                      ))}
                    </NativeSelect>
                  </label>
                )}

                <div className="flex items-center justify-between gap-2 border-t pt-2">
                  <Button
                    size="sm"
                    variant="ghost"
                    className="h-7 text-xs text-red-600 hover:bg-red-500/10 hover:text-red-600"
                    disabled={savingEntry}
                    onClick={() => void handleDeleteEntry(selectedEntry)}
                  >
                    <Trash2Icon className="size-3.5" />
                    删除
                  </Button>
                  <Button
                    size="sm"
                    className="h-7 text-xs"
                    disabled={savingEntry || !entryDirty}
                    onClick={() => void handleSaveEntry()}
                  >
                    {savingEntry ? <Loader2Icon className="size-3 animate-spin" /> : <SaveIcon className="size-3" />}
                    保存修改
                  </Button>
                </div>
              </div>
            )}
          </div>

          {/* Keep FileIndex mounted when hidden so switching tabs preserves the 100k-file index! */}
          <div className={cn("min-h-0 flex-1 overflow-y-auto p-2", sideTab !== "files" && "hidden")}>
            <FileIndex projectId={project.id} onCite={handleCiteFile} />
          </div>
        </aside>
      </div>
    </div>
  );
}
