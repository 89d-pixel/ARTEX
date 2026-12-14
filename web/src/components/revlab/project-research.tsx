"use client";

import * as React from "react";

import {
  ArrowDownUpIcon,
  BadgeCheckIcon,
  CheckCircle2Icon,
  CheckIcon,
  ClockIcon,
  DownloadIcon,
  FileSearchIcon,
  FlagIcon,
  GitBranchIcon,
  HistoryIcon,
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
  ShieldAlertIcon,
  ShieldCheckIcon,
  SparklesIcon,
  Trash2Icon,
  TriangleAlertIcon,
  UploadIcon,
  WaypointsIcon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { FileIndex } from "@/components/studio/file-index";
import { decodeSnapshot, encodeSnapshot } from "@/components/studio/snapshot";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Textarea } from "@/components/ui/textarea";
import { intlLocale, t } from "@/i18n";
import { ApiError } from "@/lib/api-fetch";
import { cn } from "@/lib/utils";

import { ResearchStatus } from "./analysis-outcome-panel";
import {
  createResearchEntry,
  createResearchLine,
  deleteResearchEntry,
  deleteResearchLine,
  getRevlabResearchEntryReplay,
  importResearchSnapshot,
  updateResearchEntry,
  updateResearchLine,
  updateRevlabResearchEntryLedger,
} from "./api";
import { extractEntryInheritance, normalizeDetectedTechniques, normalizeReplayLinkedNode } from "./contract-utils";
import { targetLabel } from "./device-meta";
import type { LaunchTaskRequest } from "./launch-task-dialog";
import type {
  RevlabResearchEntry,
  RevlabResearchEntryReplay,
  RevlabResearchKind,
  RevlabResearchLedgerStatus,
  RevlabResearchLine,
  RevlabResearchWorkspace,
  RevlabTarget,
} from "./types";

const KIND_ORDER: readonly RevlabResearchKind[] = ["fact", "hypothesis", "conflict", "todo", "checkpoint"];
const LEDGER_STATUS_ORDER: readonly RevlabResearchLedgerStatus[] = [
  "draft",
  "evidenced",
  "reviewed",
  "conflicted",
  "stale",
];

function resolveLedgerStatus(entry: RevlabResearchEntry): RevlabResearchLedgerStatus {
  const raw = String([entry.ledger_status, entry.status, entry.review_status].find(Boolean) ?? "")
    .trim()
    .toLowerCase();
  if (raw === "draft" || raw === "evidenced" || raw === "reviewed" || raw === "conflicted" || raw === "stale") {
    return raw;
  }
  if (entry.kind === "conflict") return "conflicted";
  if (entry.reviewed_at || entry.reviewed_by) return "reviewed";
  if (
    sourceList(entry.source).length > 0 ||
    (entry.supporting_refs?.length ?? 0) > 0 ||
    (entry.evidence_refs?.length ?? 0) > 0 ||
    entry.node_id ||
    (entry.node_ids?.length ?? 0) > 0 ||
    (entry.cited_node_ids?.length ?? 0) > 0
  ) {
    return "evidenced";
  }
  return "draft";
}

function ledgerStatusMeta(status: RevlabResearchLedgerStatus): {
  label: string;
  tone: string;
  dot: string;
} {
  switch (status) {
    case "reviewed":
      return {
        label: t("Reviewed"),
        tone: "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
        dot: "bg-emerald-500",
      };
    case "evidenced":
      return {
        label: t("Evidenced"),
        tone: "border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300",
        dot: "bg-sky-500",
      };
    case "conflicted":
      return {
        label: t("Conflicted"),
        tone: "border-rose-500/40 bg-rose-500/10 text-rose-700 dark:text-rose-300",
        dot: "bg-rose-500",
      };
    case "stale":
      return {
        label: t("Stale"),
        tone: "border-amber-500/40 bg-amber-500/10 text-amber-800 dark:text-amber-300",
        dot: "bg-amber-500",
      };
    default:
      return {
        label: t("Draft"),
        tone: "border-border bg-muted/60 text-muted-foreground",
        dot: "bg-slate-400",
      };
  }
}

function formatDateTimeShort(raw: string | undefined): string {
  if (!raw) return "";
  const ms = Date.parse(raw);
  if (Number.isNaN(ms)) return raw;
  return new Date(ms).toLocaleString(intlLocale, {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
  });
}

const KIND_STYLE: Record<RevlabResearchKind, { icon: LucideIcon; tone: string; dot: string }> = {
  fact: {
    icon: BadgeCheckIcon,
    tone: "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
    dot: "bg-emerald-500",
  },
  hypothesis: {
    icon: LightbulbIcon,
    tone: "border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-300",
    dot: "bg-sky-500",
  },
  conflict: {
    icon: TriangleAlertIcon,
    tone: "border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300",
    dot: "bg-rose-500",
  },
  todo: {
    icon: ListTodoIcon,
    tone: "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300",
    dot: "bg-amber-500",
  },
  checkpoint: {
    icon: FlagIcon,
    tone: "border-violet-500/30 bg-violet-500/10 text-violet-700 dark:text-violet-300",
    dot: "bg-violet-500",
  },
};

function humanizeResearchKind(raw: string): string {
  const cleaned = raw.trim().replace(/[_-]+/g, " ");
  if (!cleaned) return t("Note");
  return cleaned
    .split(/\s+/)
    .map((p) => p[0].toUpperCase() + p.slice(1))
    .join(" ");
}

function kindMeta(kind: RevlabResearchKind | string): {
  label: string;
  hint: string;
  icon: LucideIcon;
  tone: string;
  dot: string;
} {
  const base = KIND_STYLE[kind as RevlabResearchKind];
  switch (kind) {
    case "fact":
      return {
        ...base,
        label: t("Fact"),
        hint: t("Verified observation or finding; attach evidence paths when possible"),
      };
    case "hypothesis":
      return { ...base, label: t("Hypothesis"), hint: t("Inference awaiting static or dynamic verification") };
    case "conflict":
      return {
        ...base,
        label: t("Conflict"),
        hint: t("Observation or counterexample contradicting an existing conclusion"),
      };
    case "todo":
      return { ...base, label: t("To-do"), hint: t("Next verification step (can be passed directly to an AI task)") };
    case "checkpoint":
      return { ...base, label: t("Checkpoint"), hint: t("Milestone conclusion or cross-validated result") };
    default:
      return {
        icon: NotebookPenIcon,
        tone: "border-border bg-muted/60 text-foreground",
        dot: "bg-slate-500",
        label: humanizeResearchKind(String(kind ?? "")),
        hint: t("Custom research record"),
      };
  }
}

const dayFmt = new Intl.DateTimeFormat(intlLocale, {
  year: "numeric",
  month: "long",
  day: "numeric",
  weekday: "short",
});
const timeFmt = new Intl.DateTimeFormat(intlLocale, { hour: "2-digit", minute: "2-digit", hourCycle: "h23" });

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
  businessProjectId?: string;
  workspace: RevlabResearchWorkspace | null;
  loading: boolean;
  error: string | null;
  compact?: boolean;
  activeLineId?: string;
  onActiveLineChange?: (lineId: string) => void;
  onWorkspaceChange: (ws: RevlabResearchWorkspace) => void;
  onReload: () => void;
  onLaunchTask: (req: LaunchTaskRequest) => void;
  onJumpNode?: (nodeId: string) => void;
  focusRequest?: { lineId?: string; entryId?: string; seq: number } | null;
  refreshVersion?: number;
}

export function ProjectResearch({
  project,
  businessProjectId,
  workspace,
  loading,
  error,
  compact = false,
  activeLineId: controlledLineId,
  onActiveLineChange,
  onWorkspaceChange,
  onReload,
  onLaunchTask,
  onJumpNode,
  focusRequest = null,
  refreshVersion,
}: ProjectResearchProps) {
  const lines = React.useMemo(() => workspace?.lines ?? [], [workspace]);
  const [internalLineId, setInternalLineId] = React.useState<string>("");
  const activeLineId = controlledLineId ?? internalLineId;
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
  const [kindFilter, setKindFilter] = React.useState<string>("all");
  const [ledgerFilter, setLedgerFilter] = React.useState<"all" | RevlabResearchLedgerStatus>("all");
  const [order, setOrder] = React.useState<"desc" | "asc">("desc");
  const [search, setSearch] = React.useState("");
  const [reviewingEntryId, setReviewingEntryId] = React.useState<string | null>(null);

  // V2.2 Provenance Replay Drawer state
  const [replayOpen, setReplayOpen] = React.useState(false);
  const [replayTargetEntry, setReplayTargetEntry] = React.useState<RevlabResearchEntry | null>(null);
  const [replayData, setReplayData] = React.useState<RevlabResearchEntryReplay | null>(null);
  const [replayLoading, setReplayLoading] = React.useState(false);
  const [replayError, setReplayError] = React.useState<string | null>(null);
  const replaySeqRef = React.useRef(0);

  // Line create / rename state
  const [addingLine, setAddingLine] = React.useState(false);
  const [newLineTitle, setNewLineTitle] = React.useState("");
  const [renamingLineId, setRenamingLineId] = React.useState<string | null>(null);
  const [renameLineTitle, setRenameLineTitle] = React.useState("");
  const [busyLine, setBusyLine] = React.useState(false);

  // Composer state
  const [compKind, setCompKind] = React.useState<RevlabResearchKind>("fact");
  const composerTitleRef = React.useRef<HTMLInputElement>(null);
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

  React.useEffect(
    () => () => {
      if (focusTimerRef.current) clearTimeout(focusTimerRef.current);
    },
    [],
  );

  // P0-05 & P1-02: Handle cross-panel focusRequest only after scoped workspace settles;
  // confirm target existence before consuming and surface an explicit toast if missing/out-of-scope.
  React.useEffect(() => {
    if (!focusRequest || focusRequest.seq === handledFocusSeqRef.current) return;
    if (loading || (!workspace && !error) || (workspace && workspace.target_id !== project.id)) return;

    const targetEntryId = focusRequest.entryId?.trim() || undefined;
    let targetLineId = focusRequest.lineId?.trim() || undefined;
    let matchedLine = targetLineId ? lines.find((l) => l.id === targetLineId) : undefined;
    let matchedEntry: RevlabResearchEntry | undefined;

    if (targetEntryId) {
      if (matchedLine) {
        matchedEntry = matchedLine.entries.find((e) => e.id === targetEntryId);
      }
      if (!matchedEntry) {
        for (const l of lines) {
          const found = l.entries.find((e) => e.id === targetEntryId);
          if (found) {
            matchedLine = l;
            matchedEntry = found;
            targetLineId = l.id;
            break;
          }
        }
      }
    }

    const foundTarget = targetEntryId ? Boolean(matchedEntry) : targetLineId ? Boolean(matchedLine) : true;
    if (!foundTarget) {
      handledFocusSeqRef.current = focusRequest.seq;
      toast.warning(t("Research entry not found in the current project scope"));
      return;
    }

    if (matchedLine) {
      setActiveLineId(matchedLine.id);
    }
    setSearch("");
    setKindFilter("all");
    setLedgerFilter("all");
    setCompactFilesOpen(false);

    if (matchedEntry) {
      const entryIdToFocus = matchedEntry.id;
      setSelectedEntryId(entryIdToFocus);
      setSideTab("detail");
      setFocusedEntryId(entryIdToFocus);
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
            if (card.dataset.researchEntryId === entryIdToFocus) {
              card.scrollIntoView({ behavior: "smooth", block: "center" });
              break;
            }
          }
        });
      });
    }

    handledFocusSeqRef.current = focusRequest.seq;
  }, [focusRequest, lines, workspace, loading, error, project.id, setActiveLineId]);

  // Keep active line valid.
  React.useEffect(() => {
    if (lines.length === 0) {
      setActiveLineId("");
      return;
    }
    if (!lines.some((l) => l.id === activeLineId)) {
      setActiveLineId(lines[0].id);
    }
  }, [lines, activeLineId, setActiveLineId]);

  const activeLine = lines.find((l) => l.id === activeLineId) ?? lines[0];
  const selectedEntry = activeLine?.entries.find((e) => e.id === selectedEntryId);

  React.useEffect(() => {
    if (!selectedEntry) return;
    setEditKind(selectedEntry.kind);
    setEditTitle(selectedEntry.title);
    setEditBody(selectedEntry.body);
    setEditSource(selectedEntry.source);
    setEditLineId(selectedEntry.line_id);
  }, [selectedEntry]);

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
      const created = await createResearchLine(
        project.id,
        { title, ...(businessProjectId ? { project_id: businessProjectId } : {}) },
        businessProjectId,
      );
      updateWS([...lines, created]);
      setActiveLineId(created.id);
      setNewLineTitle("");
      setAddingLine(false);
      toast.success(t("Created research line “{title}”", { title: created.title }));
    } catch (e) {
      toast.error(t("Failed to create research line: {error}", { error: e instanceof Error ? e.message : String(e) }));
    } finally {
      setBusyLine(false);
    }
  };

  const handleRenameLine = async (lineId: string) => {
    const title = renameLineTitle.trim();
    if (!title) return;
    setBusyLine(true);
    try {
      const updated = await updateResearchLine(project.id, lineId, { title }, businessProjectId);
      updateWS(lines.map((l) => (l.id === lineId ? { ...l, ...updated } : l)));
      setRenamingLineId(null);
      toast.success(t("Research line renamed"));
    } catch (e) {
      toast.error(t("Failed to rename research line: {error}", { error: e instanceof Error ? e.message : String(e) }));
    } finally {
      setBusyLine(false);
    }
  };

  const handleDeleteLine = async (line: RevlabResearchLine) => {
    if (
      !window.confirm(
        t("Delete research line “{title}” and its {count} entries? This cannot be undone.", {
          title: line.title,
          count: line.entries.length,
        }),
      )
    ) {
      return;
    }
    setBusyLine(true);
    try {
      await deleteResearchLine(project.id, line.id, businessProjectId);
      const next = lines.filter((l) => l.id !== line.id);
      updateWS(next);
      if (activeLineId === line.id) setActiveLineId(next[0]?.id ?? "");
      if (selectedEntry?.line_id === line.id) setSelectedEntryId("");
      toast.success(t("Deleted research line “{title}”", { title: line.title }));
    } catch (e) {
      toast.error(t("Failed to delete research line: {error}", { error: e instanceof Error ? e.message : String(e) }));
    } finally {
      setBusyLine(false);
    }
  };

  const handleCreateEntry = async () => {
    if (!activeLine) return;
    if (!compTitle.trim() && !compBody.trim()) {
      toast.error(t("Enter a title or details for the entry"));
      return;
    }
    setCreatingEntry(true);
    try {
      const created = await createResearchEntry(
        project.id,
        activeLine.id,
        {
          kind: compKind,
          title: compTitle.trim(),
          body: compBody.trim(),
          source: compSource.trim(),
        },
        businessProjectId,
      );
      updateWS(lines.map((l) => (l.id === activeLine.id ? { ...l, entries: [...l.entries, created] } : l)));
      setCompTitle("");
      setCompBody("");
      setCompSource("");
      setSelectedEntryId(created.id);
      setSideTab("detail");
    } catch (e) {
      toast.error(t("Failed to save entry: {error}", { error: e instanceof Error ? e.message : String(e) }));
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
      const updated = await updateResearchEntry(
        project.id,
        selectedEntry.id,
        {
          line_id: editLineId || selectedEntry.line_id,
          kind: editKind,
          title: editTitle.trim(),
          body: editBody.trim(),
          source: nextSource.trim(),
        },
        businessProjectId,
      );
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
      toast.success(t("Entry saved to server"));
    } catch (e) {
      toast.error(t("Failed to update entry: {error}", { error: e instanceof Error ? e.message : String(e) }));
    } finally {
      setSavingEntry(false);
    }
  };

  const handleDeleteEntry = async (entry: RevlabResearchEntry) => {
    if (!window.confirm(t("Delete entry “{title}”?", { title: entry.title || t("Untitled entry") }))) return;
    setSavingEntry(true);
    try {
      await deleteResearchEntry(project.id, entry.id, businessProjectId);
      updateWS(
        lines.map((l) => (l.id === entry.line_id ? { ...l, entries: l.entries.filter((e) => e.id !== entry.id) } : l)),
      );
      if (selectedEntryId === entry.id) setSelectedEntryId("");
      toast.success(t("Entry deleted"));
    } catch (e) {
      toast.error(t("Failed to delete entry: {error}", { error: e instanceof Error ? e.message : String(e) }));
    } finally {
      setSavingEntry(false);
    }
  };

  const handleSetEntryLedgerStatus = async (entry: RevlabResearchEntry, nextStatus: RevlabResearchLedgerStatus) => {
    setReviewingEntryId(entry.id);
    try {
      const updated = await updateRevlabResearchEntryLedger(
        project.id,
        entry.id,
        {
          status: nextStatus,
          ledger_status: nextStatus,
          ...(typeof entry.version === "number" ? { expected_version: entry.version } : {}),
        },
        businessProjectId,
      );
      const merged: RevlabResearchEntry = {
        ...entry,
        ...updated,
        status: updated.status || nextStatus,
        ledger_status: updated.ledger_status || nextStatus,
      };
      updateWS(
        lines.map((l) =>
          l.id === entry.line_id ? { ...l, entries: l.entries.map((e) => (e.id === entry.id ? merged : e)) } : l,
        ),
      );
      if (replayTargetEntry?.id === entry.id) {
        setReplayTargetEntry(merged);
        setReplayData((prev) =>
          prev
            ? {
                ...prev,
                entry: merged,
                ledger_status: merged.ledger_status ?? nextStatus,
                reviewed_by: merged.reviewed_by ?? prev.reviewed_by,
                reviewed_at: merged.reviewed_at ?? prev.reviewed_at,
              }
            : prev,
        );
      }
      toast.success(t("Evidence status updated to {status}", { status: ledgerStatusMeta(nextStatus).label }));
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) {
        toast.error(t("This record was updated by someone else; please refresh and review again."));
        onReload();
        if (replayOpen && replayTargetEntry?.id === entry.id) {
          void handleOpenReplay(entry);
        }
      } else {
        toast.error(
          t("Failed to update ledger status: {error}", { error: e instanceof Error ? e.message : String(e) }),
        );
      }
    } finally {
      setReviewingEntryId(null);
    }
  };

  const handleOpenReplay = async (entry: RevlabResearchEntry) => {
    const seq = ++replaySeqRef.current;
    setReplayTargetEntry(entry);
    setReplayData(null);
    setReplayError(null);
    setReplayLoading(true);
    setReplayOpen(true);
    try {
      const res = await getRevlabResearchEntryReplay(project.id, entry.id, businessProjectId);
      if (replaySeqRef.current !== seq) return;
      setReplayData(res);
    } catch (e) {
      if (replaySeqRef.current !== seq) return;
      setReplayError(e instanceof Error ? e.message : String(e));
    } finally {
      if (replaySeqRef.current === seq) {
        setReplayLoading(false);
      }
    }
  };

  // Cite a file path from the read-only local FileIndex directly into the active entry or composer.
  const handleCiteFile = (relativePath: string) => {
    if (selectedEntry) {
      const next = appendSource(editSource, relativePath);
      setEditSource(next);
      void handleSaveEntry(next);
      toast.success(t("Cited evidence: {path}", { path: relativePath }));
    } else {
      setCompSource((prev) => appendSource(prev, relativePath));
      toast.success(t("Added evidence source to new entry: {path}", { path: relativePath }));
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
      toast.success(t("Research snapshot JSON exported"));
    } catch (e) {
      toast.error(t("Export failed: {error}", { error: e instanceof Error ? e.message : String(e) }));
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
      const res = await importResearchSnapshot(project.id, payload, businessProjectId);
      onReload();
      toast.success(
        businessProjectId
          ? t("Imported {lines} research lines and {entries} entries (current business project scope)", {
              lines: res.imported_lines,
              entries: res.imported_entries,
            })
          : t("Imported {lines} research lines and {entries} entries", {
              lines: res.imported_lines,
              entries: res.imported_entries,
            }),
      );
    } catch (e) {
      toast.error(t("Failed to import snapshot: {error}", { error: e instanceof Error ? e.message : String(e) }));
    }
  };

  // Filter & group timeline entries for the active line
  const tokens = search.trim().toLowerCase().split(/\s+/).filter(Boolean);
  const filteredEntries = React.useMemo(() => {
    const raw = activeLine?.entries ?? [];
    return raw
      .filter((e) => kindFilter === "all" || e.kind === kindFilter)
      .filter((e) => ledgerFilter === "all" || resolveLedgerStatus(e) === ledgerFilter)
      .filter((e) => {
        if (tokens.length === 0) return true;
        const hay =
          `${e.title}\n${e.body}\n${e.source}\n${kindMeta(e.kind).label}\n${ledgerStatusMeta(resolveLedgerStatus(e)).label}`.toLowerCase();
        return tokens.every((tk) => hay.includes(tk));
      })
      .sort((a, b) => {
        const diff = Date.parse(a.created_at) - Date.parse(b.created_at);
        return order === "desc" ? -diff : diff;
      });
  }, [activeLine, kindFilter, ledgerFilter, tokens, order]);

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

  const { kindCounts, presentFilterKinds } = React.useMemo(() => {
    const counts: Record<string, number> = {};
    for (const e of activeLine?.entries ?? []) {
      const k = String(e.kind ?? "").trim() || "fact";
      counts[k] = (counts[k] ?? 0) + 1;
    }
    const ordered: string[] = [];
    const seen = new Set<string>();
    for (const k of KIND_ORDER) {
      if ((counts[k] ?? 0) > 0) {
        ordered.push(k);
        seen.add(k);
      }
    }
    const extra = Object.keys(counts)
      .filter((k) => !seen.has(k) && (counts[k] ?? 0) > 0)
      .sort((a, b) => a.localeCompare(b));
    return { kindCounts: counts, presentFilterKinds: [...ordered, ...extra] };
  }, [activeLine]);

  const { ledgerCounts, presentLedgerStatuses } = React.useMemo(() => {
    const counts: Record<RevlabResearchLedgerStatus, number> = {
      draft: 0,
      evidenced: 0,
      reviewed: 0,
      conflicted: 0,
      stale: 0,
    };
    for (const e of activeLine?.entries ?? []) {
      const st = resolveLedgerStatus(e);
      counts[st] += 1;
    }
    const presentStatuses = LEDGER_STATUS_ORDER.filter((st) => counts[st] > 0);
    return { ledgerCounts: counts, presentLedgerStatuses: presentStatuses };
  }, [activeLine]);

  React.useEffect(() => {
    if (kindFilter !== "all" && !(kindCounts[kindFilter] > 0)) {
      setKindFilter("all");
    }
  }, [kindFilter, kindCounts]);

  React.useEffect(() => {
    if (ledgerFilter !== "all" && !(ledgerCounts[ledgerFilter] > 0)) {
      setLedgerFilter("all");
    }
  }, [ledgerFilter, ledgerCounts]);

  const renderProvenanceReplaySheet = () => {
    const entry = replayData?.entry ?? replayTargetEntry;
    const identity = replayData?.target_identity ?? replayData?.target;
    const displayTargetName = identity?.label || identity?.name || targetLabel(project);
    const displaySha = identity?.sha256 || project.sha256 || "";
    const displayFormat = identity?.format || identity?.kind || project.kind;
    const displayPlatform = identity?.platform || project.platform;
    const displayArch = identity?.arch || project.arch || "";
    const displayTechniques = normalizeDetectedTechniques(
      identity?.detected_techniques?.length
        ? identity.detected_techniques
        : project.protection_summary?.detected_techniques,
    );
    const hasConfirmedTechniques = displayTechniques.some((tech) => tech.status === "detected");
    const displayStatus = entry
      ? resolveLedgerStatus({ ...entry, ledger_status: replayData?.ledger_status ?? entry.ledger_status })
      : "draft";
    const statusInfo = ledgerStatusMeta(displayStatus);
    const reviewer = replayData?.reviewed_by || entry?.reviewed_by;
    const reviewedAt = replayData?.reviewed_at || entry?.reviewed_at;
    const reviewNote = replayData?.review_note || entry?.review_note;
    const inheritance = extractEntryInheritance(entry, replayData?.inheritance);
    const rawLinkedNodes = replayData?.linked_nodes ?? replayData?.cited_nodes ?? replayData?.nodes ?? [];
    const fallbackNodeIds = [
      ...(entry?.node_id ? [entry.node_id] : []),
      ...(entry?.cited_node_ids ?? []),
      ...(entry?.node_ids ?? []),
    ].filter((id, idx, arr) => id && arr.indexOf(id) === idx && !rawLinkedNodes.some((n) => n.id === id));
    const linkedNodes = [
      ...rawLinkedNodes.map(normalizeReplayLinkedNode),
      ...fallbackNodeIds.map((id) => normalizeReplayLinkedNode({ id, label: id })),
    ];
    const timelineEvents = replayData?.timeline_events ?? replayData?.events ?? [];
    const revisions = replayData?.revisions ?? replayData?.history ?? [];

    return (
      <Sheet open={replayOpen} onOpenChange={setReplayOpen}>
        <SheetContent data-testid="provenance-replay-drawer" className="w-full overflow-y-auto sm:max-w-[520px]">
          <SheetHeader>
            <SheetTitle className="flex items-center gap-2 text-sm">
              <HistoryIcon className="size-4 text-primary" />
              {t("Evidence Provenance Replay")}
            </SheetTitle>
            <SheetDescription className="text-xs">
              {t(
                "Read-only audit trail of target identity, review stamp, cited CallGraph nodes, and chronological events.",
              )}
            </SheetDescription>
          </SheetHeader>

          <div className="flex min-w-0 flex-col gap-3.5 px-4 pb-6 text-xs">
            {replayLoading && (
              <div className="flex items-center gap-2 rounded-lg border bg-muted/20 px-3 py-2 text-muted-foreground">
                <Loader2Icon className="size-3.5 animate-spin" />
                {t("Loading provenance replay…")}
              </div>
            )}

            {replayError && (
              <div className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-[11px] break-words text-amber-800 dark:text-amber-200">
                {t("Server replay details unavailable ({error}); showing local evidence snapshot.", {
                  error: replayError,
                })}
              </div>
            )}

            {/* 1. Target Identity at observation time */}
            <section className="min-w-0 space-y-1.5 rounded-lg border bg-muted/20 p-3">
              <div className="text-[11px] font-semibold tracking-wide text-muted-foreground uppercase">
                1. {t("Target Identity at Observation")}
              </div>
              <div className="min-w-0 font-semibold text-foreground break-words">{displayTargetName}</div>
              <div className="flex flex-wrap gap-1.5 font-mono text-[10.5px] text-muted-foreground">
                <Badge variant="outline" className="h-5 font-mono text-[10px]">
                  {displayFormat}
                </Badge>
                <Badge variant="outline" className="h-5 font-mono text-[10px]">
                  {displayPlatform}
                </Badge>
                {displayArch && (
                  <Badge variant="outline" className="h-5 font-mono text-[10px]">
                    {displayArch}
                  </Badge>
                )}
                {displaySha && (
                  <span className="max-w-full truncate rounded border bg-background px-1.5 py-0.5" title={displaySha}>
                    SHA-256: {displaySha.slice(0, 16)}…
                  </span>
                )}
              </div>
              {displayTechniques.length > 0 && (
                <div className="space-y-1 pt-1">
                  <div className="text-[10px] font-medium text-muted-foreground">
                    {hasConfirmedTechniques ? t("Protection signals") : t("Suspected protections")}
                  </div>
                  <div className="flex flex-wrap gap-1">
                    {displayTechniques.map((tech) => {
                      const isDetected = tech.status === "detected";
                      return (
                        <Badge
                          key={tech.id}
                          variant="outline"
                          data-protection-status={tech.status}
                          title={tech.matched_signals?.join(", ") || tech.label}
                          className={cn(
                            "h-5 gap-1 px-1.5 text-[10px]",
                            isDetected
                              ? "border-rose-500/45 bg-rose-500/12 text-rose-700 dark:text-rose-300"
                              : "border-dashed border-amber-500/60 bg-amber-500/10 text-amber-800 dark:text-amber-300",
                          )}
                        >
                          <span className="font-semibold">{isDetected ? t("Detected") : t("Suspected")}</span>
                          <span>·</span>
                          <span>{tech.label}</span>
                          {tech.evidence_node_count > 0 && (
                            <span className="font-mono text-[9.5px] opacity-85">({tech.evidence_node_count})</span>
                          )}
                        </Badge>
                      );
                    })}
                  </div>
                </div>
              )}
            </section>

            {/* 2. Entry Statement, Ledger Status, Reviewer Stamp & Inheritance Provenance */}
            {entry && (
              <section className="min-w-0 space-y-2 rounded-lg border bg-card p-3">
                <div className="flex flex-wrap items-center justify-between gap-1.5">
                  <span className="text-[11px] font-semibold tracking-wide text-muted-foreground uppercase">
                    2. {t("Conclusion & Review Stamp")}
                  </span>
                  <span
                    className={cn(
                      "inline-flex h-5 items-center gap-1 rounded border px-1.5 text-[10.5px] font-medium",
                      statusInfo.tone,
                    )}
                  >
                    <span className={cn("size-1.5 rounded-full", statusInfo.dot)} />
                    {statusInfo.label}
                  </span>
                </div>
                <div className="font-semibold text-foreground break-words">{entry.title || t("Untitled entry")}</div>
                {entry.body && (
                  <p className="whitespace-pre-wrap break-words leading-relaxed text-muted-foreground">{entry.body}</p>
                )}
                {(reviewer || reviewedAt || reviewNote) && (
                  <div className="flex flex-wrap items-center gap-1.5 rounded border border-emerald-500/30 bg-emerald-500/5 px-2.5 py-1.5 text-[11px]">
                    <ShieldCheckIcon className="size-3.5 shrink-0 text-emerald-600 dark:text-emerald-400" />
                    <span className="font-medium text-foreground">{reviewer || t("Reviewer")}</span>
                    {reviewedAt && (
                      <span className="font-mono text-[10px] text-muted-foreground">
                        · {formatDateTimeShort(reviewedAt)}
                      </span>
                    )}
                    {reviewNote && <span className="w-full break-words text-muted-foreground">{reviewNote}</span>}
                  </div>
                )}
                {inheritance && (
                  <div
                    data-testid="replay-inheritance-provenance"
                    className="space-y-1 rounded border border-indigo-500/30 bg-indigo-500/5 px-2.5 py-2 text-[11px]"
                  >
                    <div className="flex flex-wrap items-center gap-1.5 font-medium text-indigo-700 dark:text-indigo-300">
                      <GitBranchIcon className="size-3 shrink-0" />
                      <span>
                        {t("Inherited from {source}", {
                          source: [inheritance.from_target_label, inheritance.from_target_id, "—"].find(Boolean) ?? "—",
                        })}
                      </span>
                      {typeof inheritance.match_score === "number" && (
                        <Badge variant="secondary" className="h-4 px-1 font-mono text-[10px]">
                          {Math.round(
                            inheritance.match_score <= 1 ? inheritance.match_score * 100 : inheritance.match_score,
                          )}
                          %
                        </Badge>
                      )}
                      {inheritance.bucket && (
                        <Badge variant="outline" className="h-4 px-1 text-[9.5px]">
                          {inheritance.bucket}
                        </Badge>
                      )}
                    </div>
                    {[inheritance.from_entry_id, inheritance.from_node_id].some(Boolean) && (
                      <div className="flex flex-wrap gap-2 font-mono text-[10px] text-muted-foreground">
                        {inheritance.from_entry_id && <span>entry: {inheritance.from_entry_id}</span>}
                        {inheritance.from_node_id && <span>node: {inheritance.from_node_id}</span>}
                      </div>
                    )}
                    {(inheritance.match_reasons?.length ?? 0) > 0 && (
                      <div className="flex flex-wrap gap-1">
                        {inheritance.match_reasons?.map((r, i) => (
                          <Badge key={i} variant="outline" className="h-4 px-1.5 text-[10px]">
                            {r}
                          </Badge>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </section>
            )}

            {/* 3. Linked CallGraph Nodes */}
            <section className="min-w-0 space-y-2 rounded-lg border bg-card p-3">
              <div className="text-[11px] font-semibold tracking-wide text-muted-foreground uppercase">
                3. {t("Cited CallGraph Nodes")} ({linkedNodes.length})
              </div>
              {linkedNodes.length === 0 ? (
                <p className="text-[11px] text-muted-foreground">{t("No CallGraph nodes linked to this entry yet.")}</p>
              ) : (
                <div className="flex flex-col gap-1.5">
                  {linkedNodes.map((node) => (
                    <button
                      key={node.id}
                      type="button"
                      data-linked-node-id={node.id}
                      disabled={!onJumpNode}
                      onClick={() => {
                        if (!onJumpNode) return;
                        setReplayOpen(false);
                        onJumpNode(node.id);
                      }}
                      className="flex min-w-0 items-center justify-between gap-2 rounded-md border border-border/60 bg-muted/20 px-2.5 py-1.5 text-left transition-colors hover:border-primary/50 hover:bg-muted/50 disabled:cursor-default"
                    >
                      <span className="flex min-w-0 flex-1 flex-col gap-0.5">
                        <span className="flex min-w-0 items-center gap-1.5">
                          <WaypointsIcon className="size-3.5 shrink-0 text-indigo-500" />
                          <span className="min-w-0 truncate font-mono text-[11px] font-medium text-foreground">
                            {node.displayName}
                          </span>
                        </span>
                        {node.semantic_name && node.name && node.semantic_name !== node.name && (
                          <span className="truncate pl-5 font-mono text-[10px] text-muted-foreground">{node.name}</span>
                        )}
                      </span>
                      <span className="flex shrink-0 flex-wrap items-center justify-end gap-1 font-mono text-[10px] text-muted-foreground">
                        {node.lang && (
                          <Badge variant="outline" className="h-4 px-1 text-[9.5px]">
                            {node.lang}
                          </Badge>
                        )}
                        {node.layer && (
                          <Badge variant="secondary" className="h-4 px-1 text-[9.5px]">
                            {node.layer}
                          </Badge>
                        )}
                        {node.dynamic_hits > 0 && (
                          <Badge className="h-4 bg-emerald-500/15 px-1 text-[9.5px] text-emerald-700 dark:text-emerald-300">
                            D:{node.dynamic_hits}
                          </Badge>
                        )}
                        <span>{node.addr || t("Jump")}</span>
                      </span>
                    </button>
                  ))}
                </div>
              )}
            </section>

            {/* 4. Chronological Timeline Events & Revision History */}
            <section className="min-w-0 space-y-2 rounded-lg border bg-card p-3">
              <div className="text-[11px] font-semibold tracking-wide text-muted-foreground uppercase">
                4. {t("Timeline Events & Revision History")}
              </div>
              {timelineEvents.length === 0 && revisions.length === 0 ? (
                <p className="text-[11px] text-muted-foreground">
                  {t("No recorded timeline events or revisions yet.")}
                </p>
              ) : (
                <div className="space-y-2">
                  {timelineEvents.length > 0 && (
                    <div className="space-y-1">
                      <div className="text-[10.5px] font-medium text-muted-foreground">
                        {t("Chronological events")} ({timelineEvents.length})
                      </div>
                      {timelineEvents.map((ev, idx) => {
                        const rawScope = typeof ev.scope === "string" ? ev.scope.trim().toLowerCase() : "";
                        const isProjectScope = rawScope === "project";
                        const isTargetShared = rawScope === "target_shared";
                        return (
                          <div
                            key={ev.id || `${ev.seq}-${idx}`}
                            data-event-scope={rawScope || undefined}
                            className="flex min-w-0 items-start gap-2 rounded border border-border/50 bg-muted/20 px-2 py-1.5 text-[11px]"
                          >
                            <ClockIcon className="mt-0.5 size-3 shrink-0 text-muted-foreground" />
                            <div className="min-w-0 flex-1">
                              <div className="flex flex-wrap items-center gap-1.5">
                                <span className="font-mono text-[10px] text-muted-foreground">#{ev.seq}</span>
                                <Badge variant="outline" className="h-4 px-1 text-[9.5px]">
                                  {ev.kind}
                                </Badge>
                                {(isProjectScope || isTargetShared) && (
                                  <Badge
                                    variant="outline"
                                    className={cn(
                                      "h-4 px-1 text-[9.5px]",
                                      isProjectScope
                                        ? "border-indigo-500/40 bg-indigo-500/10 text-indigo-700 dark:text-indigo-300"
                                        : "border-slate-500/40 bg-slate-500/10 text-slate-700 dark:text-slate-300",
                                    )}
                                  >
                                    {isProjectScope ? t("Project scope") : t("Target shared")}
                                  </Badge>
                                )}
                                <span className="min-w-0 truncate font-medium text-foreground">
                                  {ev.title || ev.summary || ev.kind}
                                </span>
                              </div>
                              {ev.created_at && (
                                <div className="font-mono text-[10px] text-muted-foreground">
                                  {formatDateTimeShort(ev.created_at)}
                                </div>
                              )}
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  )}
                  {revisions.length > 0 && (
                    <div className="space-y-1">
                      <div className="text-[10.5px] font-medium text-muted-foreground">
                        {t("Revision history")} ({revisions.length})
                      </div>
                      {revisions.map((rev, idx) => (
                        <div
                          key={rev.id || idx}
                          className="flex min-w-0 flex-col gap-0.5 rounded border border-border/50 bg-muted/20 px-2 py-1.5 text-[11px]"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-1">
                            <span className="font-medium text-foreground">
                              {rev.action || rev.status || t("Updated")}
                              {rev.from_state && rev.to_state ? ` (${rev.from_state} → ${rev.to_state})` : ""}
                              {rev.actor || rev.reviewed_by ? ` · ${rev.actor || rev.reviewed_by}` : ""}
                            </span>
                            <span className="font-mono text-[10px] text-muted-foreground">
                              {formatDateTimeShort(rev.timestamp || rev.created_at)}
                            </span>
                          </div>
                          {(rev.note || rev.summary) && (
                            <div className="break-words text-muted-foreground">{rev.note || rev.summary}</div>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </section>
          </div>
        </SheetContent>
      </Sheet>
    );
  };

  if (loading && !workspace) {
    return (
      <div className="flex min-h-[320px] items-center justify-center gap-2 text-sm text-muted-foreground">
        <Loader2Icon className="size-4 animate-spin" />
        {t("Loading research lines and evidence notes…")}
      </div>
    );
  }

  const researchStatus = (
    <ResearchStatus
      target={project}
      projectId={businessProjectId}
      line={error ? undefined : activeLine}
      revision={refreshVersion}
      onReload={() => {
        if (!entryDirty && !savingEntry && !creatingEntry && !busyLine) onReload();
      }}
      onAdd={
        entryDirty || creatingEntry || loading || compTitle || compBody || compSource
          ? undefined
          : () => {
              setCompKind("todo");
              if (compact) setCompactComposerOpen(true);
              requestAnimationFrame(() => composerTitleRef.current?.focus());
            }
      }
      onSelect={
        entryDirty || savingEntry
          ? undefined
          : (id) => {
              setSearch("");
              setKindFilter("all");
              setLedgerFilter("all");
              setSelectedEntryId(id);
              setSideTab("detail");
              setCompactFilesOpen(false);
              requestAnimationFrame(() => {
                const cards = entriesContainerRef.current?.querySelectorAll<HTMLElement>("[data-research-entry-id]");
                Array.from(cards ?? [])
                  .find((card) => card.dataset.researchEntryId === id)
                  ?.scrollIntoView({ block: "nearest" });
              });
            }
      }
    />
  );

  if (compact) {
    return (
      <div className="flex h-full min-h-0 min-w-0 flex-col gap-2">
        {researchStatus}
        {/* Compact top bar: research-line selector + quick actions */}
        <div className="flex min-w-0 shrink-0 flex-col gap-1.5 rounded-lg border bg-muted/20 p-2">
          <div className="flex min-w-0 items-center gap-1.5">
            {lines.length > 0 ? (
              <NativeSelect
                aria-label={t("Research line")}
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
                onClick={() => void handleCreateLine(t("Main line"))}
              >
                <PlusIcon className="size-3" />
                {t("Create main line")}
              </Button>
            )}
            <Button
              size="icon-xs"
              variant="outline"
              onClick={() => setAddingLine((v) => !v)}
              aria-label={t("New research line")}
              title={t("New research line")}
            >
              <PlusIcon />
            </Button>
            <Button
              size="icon-xs"
              variant={compactFilesOpen ? "secondary" : "outline"}
              onClick={() => setCompactFilesOpen((v) => !v)}
              aria-label={t("Local directory takeover")}
              title={t("Local directory takeover")}
            >
              <FileSearchIcon />
            </Button>
            {activeLine && (
              <Button
                size="icon-xs"
                className="bg-indigo-600 text-white hover:bg-indigo-600/90"
                title={t("Launch AI task from current research line")}
                aria-label={t("Launch AI task from current research line")}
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
                placeholder={t("e.g. Login signature thread")}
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
                placeholder={t("Search research entries or evidence…")}
                className="h-7 min-w-0 pl-7 text-xs"
              />
            </div>
            <Button
              size="icon-xs"
              variant="ghost"
              title={order === "desc" ? t("Newest first") : t("Oldest first")}
              onClick={() => setOrder((o) => (o === "desc" ? "asc" : "desc"))}
            >
              <ArrowDownUpIcon className="size-3" />
            </Button>
          </div>

          {activeLine && (
            <div className="flex flex-col gap-1">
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
                  {t("All")} <span className="tabular-nums">{activeLine.entries.length}</span>
                </button>
                {presentFilterKinds.map((kind) => {
                  const km = kindMeta(kind);
                  return (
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
                      <span className={cn("size-1.5 rounded-full", km.dot)} />
                      {km.label}
                      <span className="tabular-nums">{kindCounts[kind] ?? 0}</span>
                    </button>
                  );
                })}
              </div>
              {presentLedgerStatuses.length > 0 && (
                <div className="flex flex-wrap items-center gap-1">
                  <button
                    type="button"
                    onClick={() => setLedgerFilter("all")}
                    className={cn(
                      "inline-flex h-5 items-center gap-1 rounded-full border px-1.5 text-[10.5px]",
                      ledgerFilter === "all"
                        ? "border-primary/40 bg-primary/10 text-foreground"
                        : "border-transparent text-muted-foreground hover:bg-muted",
                    )}
                  >
                    {t("All statuses")}
                  </button>
                  {presentLedgerStatuses.map((st) => {
                    const sm = ledgerStatusMeta(st);
                    return (
                      <button
                        key={st}
                        type="button"
                        onClick={() => setLedgerFilter(st)}
                        className={cn(
                          "inline-flex h-5 items-center gap-1 rounded-full border px-1.5 text-[10.5px]",
                          ledgerFilter === st
                            ? "border-primary/40 bg-primary/10 text-foreground"
                            : "border-transparent text-muted-foreground hover:bg-muted",
                        )}
                      >
                        <span className={cn("size-1.5 rounded-full", sm.dot)} />
                        {sm.label}
                        <span className="tabular-nums">{ledgerCounts[st]}</span>
                      </button>
                    );
                  })}
                </div>
              )}
            </div>
          )}
        </div>

        {error && (
          <div className="flex min-w-0 items-center justify-between gap-2 rounded-lg border border-red-500/40 bg-red-500/5 px-2.5 py-1.5 text-xs text-red-600 dark:text-red-400">
            <span className="min-w-0 truncate">{error}</span>
            <Button size="sm" variant="outline" className="h-6 shrink-0 text-[11px]" onClick={onReload}>
              {t("Retry")}
            </Button>
          </div>
        )}

        {/* Keep FileIndex mounted when hidden so toggling preserves the 100k-file local index */}
        <div
          className={cn("min-h-0 flex-1 overflow-y-auto rounded-lg border bg-card p-2", !compactFilesOpen && "hidden")}
        >
          <FileIndex projectId={project.id} onCite={handleCiteFile} />
        </div>

        {/* Single-column records stream */}
        <div
          ref={entriesContainerRef}
          className={cn("min-h-0 flex-1 overflow-y-auto rounded-lg border bg-card p-2", compactFilesOpen && "hidden")}
        >
          {!activeLine ? (
            <div className="flex flex-col items-center justify-center gap-2 py-8 text-center text-xs text-muted-foreground">
              <NotebookPenIcon className="size-6 opacity-40" />
              <p>{t("Click the button above to create a research line and start recording.")}</p>
            </div>
          ) : dayGroups.length === 0 ? (
            <p className="py-8 text-center text-xs text-muted-foreground">
              {activeLine.entries.length === 0
                ? t("No entries in this research line yet.")
                : t("No entries match the current filters.")}
            </p>
          ) : (
            <div className="flex min-w-0 flex-col gap-3">
              {dayGroups.map((group) => (
                <section key={group.key} className="flex min-w-0 flex-col gap-1.5">
                  <h4 className="text-[10.5px] font-medium text-muted-foreground">{group.label}</h4>
                  <div className="flex min-w-0 flex-col gap-1.5">
                    {group.entries.map((entry) => {
                      const meta = kindMeta(entry.kind);
                      const Icon = meta.icon;
                      const ledgerStatus = resolveLedgerStatus(entry);
                      const statusMeta = ledgerStatusMeta(ledgerStatus);
                      const isReviewing = reviewingEntryId === entry.id;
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
                                className={cn(
                                  "inline-flex h-5 shrink-0 items-center gap-1 rounded border px-1.5 text-[10px] font-medium",
                                  statusMeta.tone,
                                )}
                              >
                                <span className={cn("size-1.5 rounded-full", statusMeta.dot)} />
                                {statusMeta.label}
                              </span>
                              <span
                                className="min-w-0 flex-1 truncate text-xs font-semibold"
                                title={entry.title || t("Untitled entry")}
                              >
                                {entry.title || t("Untitled entry")}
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

                          {/* Compact Ledger Review & Replay Controls */}
                          <div className="flex min-w-0 flex-wrap items-center gap-1 border-t border-border/40 pt-1">
                            <Button
                              size="sm"
                              variant={ledgerStatus === "reviewed" ? "secondary" : "ghost"}
                              className="h-5 gap-1 px-1.5 text-[10px]"
                              disabled={isReviewing}
                              onClick={() => void handleSetEntryLedgerStatus(entry, "reviewed")}
                            >
                              <CheckCircle2Icon className="size-2.5 text-emerald-600 dark:text-emerald-400" />
                              {t("Reviewed")}
                            </Button>
                            <Button
                              size="sm"
                              variant={ledgerStatus === "conflicted" ? "secondary" : "ghost"}
                              className="h-5 gap-1 px-1.5 text-[10px]"
                              disabled={isReviewing}
                              onClick={() => void handleSetEntryLedgerStatus(entry, "conflicted")}
                            >
                              <ShieldAlertIcon className="size-2.5 text-rose-600 dark:text-rose-400" />
                              {t("Conflicted")}
                            </Button>
                            <Button
                              size="sm"
                              variant={ledgerStatus === "stale" ? "secondary" : "ghost"}
                              className="h-5 gap-1 px-1.5 text-[10px]"
                              disabled={isReviewing}
                              onClick={() => void handleSetEntryLedgerStatus(entry, "stale")}
                            >
                              <ClockIcon className="size-2.5 text-amber-600 dark:text-amber-400" />
                              {t("Stale")}
                            </Button>
                            <Button
                              size="sm"
                              variant="outline"
                              className="ml-auto h-5 gap-1 px-1.5 text-[10px]"
                              onClick={() => void handleOpenReplay(entry)}
                            >
                              <HistoryIcon className="size-2.5" />
                              {t("Replay")}
                            </Button>
                          </div>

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
                                placeholder={t("Evidence sources (one per line)")}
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
                                  {t("Delete")}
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
                                  {t("Save changes")}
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
                {t("Add research entry")}
              </span>
              <Badge variant="outline" className="text-[10px]">
                {kindMeta(compKind).label}
              </Badge>
            </button>
            {compactComposerOpen && (
              <div className="flex flex-col gap-2 border-t bg-muted/15 p-2.5">
                <div className="flex flex-wrap items-center gap-1">
                  {KIND_ORDER.map((kind) => {
                    const meta = kindMeta(kind);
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
                  ref={composerTitleRef}
                  value={compTitle}
                  onChange={(e) => setCompTitle(e.target.value)}
                  placeholder={t("Record a “{kind}” title", { kind: kindMeta(compKind).label })}
                  className="h-7 min-w-0 text-xs"
                />
                <Textarea
                  value={compBody}
                  onChange={(e) => setCompBody(e.target.value)}
                  rows={2}
                  placeholder={t("Details, decompiled offsets, captured traffic, or verification findings…")}
                  className="min-w-0 text-xs"
                />
                <div className="flex items-center gap-1.5">
                  <Input
                    value={compSource}
                    onChange={(e) => setCompSource(e.target.value)}
                    placeholder={t("Evidence sources…")}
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
                    {t("Save")}
                  </Button>
                </div>
              </div>
            )}
          </div>
        )}
        {renderProvenanceReplaySheet()}
      </div>
    );
  }

  return (
    <div className="flex min-w-0 flex-col gap-3">
      {researchStatus}
      {/* Toolbar */}
      <div className="flex flex-wrap items-center gap-2 rounded-xl border bg-muted/20 px-3 py-2">
        <div className="relative w-full sm:w-64">
          <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
          <Input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder={t("Search entries or evidence paths in this line")}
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
            {t("Launch AI task from current research line")}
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
            title={
              businessProjectId
                ? t("Import Studio research snapshot JSON into server-persisted research lines for project {id}", {
                    id: businessProjectId,
                  })
                : t("Import Studio research snapshot JSON into server-persisted research lines for this sample")
            }
          >
            <UploadIcon className="size-3.5" />
            {businessProjectId ? t("Import snapshot (project)") : t("Import snapshot")}
          </Button>
          <Button
            size="sm"
            variant="outline"
            className="h-8 text-xs"
            disabled={lines.length === 0}
            onClick={handleExportSnapshot}
          >
            <DownloadIcon className="size-3.5" />
            {t("Export JSON")}
          </Button>
        </div>
      </div>

      {error && (
        <div className="flex items-center justify-between rounded-lg border border-red-500/40 bg-red-500/5 px-3 py-2 text-xs text-red-600 dark:text-red-400">
          <span>{error}</span>
          <Button size="sm" variant="outline" className="h-7 text-xs" onClick={onReload}>
            {t("Retry")}
          </Button>
        </div>
      )}

      {/* Three-column workspace: Lines | Timeline + Composer | Detail + FileIndex */}
      <div className="grid min-h-[580px] min-w-0 gap-3 lg:grid-cols-[240px_minmax(0,1fr)_360px]">
        {/* Left: Research Lines */}
        <nav
          aria-label={t("Research lines")}
          className="flex min-h-0 min-w-0 flex-col overflow-hidden rounded-xl border bg-card"
        >
          <div className="flex h-10 shrink-0 items-center justify-between border-b px-3">
            <span className="text-xs font-medium text-muted-foreground">
              {t("Research lines")} · {lines.length}
            </span>
            <Button
              size="icon-xs"
              variant="ghost"
              onClick={() => setAddingLine(true)}
              aria-label={t("New research line")}
              title={t("New research line")}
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
                  placeholder={t("e.g. Login signature thread")}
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
                  {t(
                    "Split reverse-engineering topics into research lines (e.g. Login Signature, Anti-Debug Bypass, Native Protocol). Notes persist on the server.",
                  )}
                </p>
                <Button
                  size="sm"
                  variant="outline"
                  className="h-7 text-xs"
                  onClick={() => void handleCreateLine(t("Main line"))}
                >
                  <PlusIcon className="size-3" />
                  {t("Create main line")}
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
                            className={cn(
                              "mt-0.5 size-3.5 shrink-0",
                              active ? "text-primary" : "text-muted-foreground",
                            )}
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
                          title={t("Rename")}
                        >
                          <PencilIcon />
                        </Button>
                        <Button
                          size="icon-xs"
                          variant="ghost"
                          className="hover:text-red-600"
                          onClick={() => void handleDeleteLine(line)}
                          title={t("Delete research line")}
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
              <p>
                {t(
                  "Create a research line on the left to record facts, hypotheses, conflicts, to-dos, or checkpoints.",
                )}
              </p>
              <Button size="sm" onClick={() => void handleCreateLine(t("Main line"))}>
                <PlusIcon className="size-3.5" />
                {t("Create main line and start recording")}
              </Button>
            </div>
          ) : (
            <>
              {/* Composer */}
              <div className="border-b bg-muted/20 p-3">
                <div className="mb-2 flex flex-wrap items-center gap-1">
                  {KIND_ORDER.map((kind) => {
                    const meta = kindMeta(kind);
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
                    ref={composerTitleRef}
                    value={compTitle}
                    onChange={(e) => setCompTitle(e.target.value)}
                    placeholder={t("Record a “{kind}” title (Ctrl/⌘+Enter to save)", {
                      kind: kindMeta(compKind).label,
                    })}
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
                    placeholder={t("Details, decompiled offsets, captured traffic, or verification findings…")}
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
                        placeholder={t(
                          "Evidence source (file path, offset, or cite from Local Directory on the right)",
                        )}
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
                      {t("Save entry")}
                    </Button>
                  </div>
                </div>
              </div>

              {/* Filter bar: Entry Kinds + Dynamic Evidence Ledger Statuses */}
              <div className="flex flex-col gap-1.5 border-b px-3 py-2">
                <div className="flex flex-wrap items-center gap-1">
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
                    {t("All")} <span className="tabular-nums">{activeLine.entries.length}</span>
                  </button>
                  {presentFilterKinds.map((kind) => {
                    const km = kindMeta(kind);
                    return (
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
                        <span className={cn("size-1.5 rounded-full", km.dot)} />
                        {km.label}
                        <span className="tabular-nums">{kindCounts[kind] ?? 0}</span>
                      </button>
                    );
                  })}
                  <Button
                    size="sm"
                    variant="ghost"
                    className="ml-auto h-6 px-2 text-xs"
                    onClick={() => setOrder((o) => (o === "desc" ? "asc" : "desc"))}
                  >
                    <ArrowDownUpIcon className="size-3" />
                    {order === "desc" ? t("Newest first") : t("Oldest first")}
                  </Button>
                </div>
                {presentLedgerStatuses.length > 0 && (
                  <div className="flex flex-wrap items-center gap-1">
                    <span className="mr-0.5 text-[10.5px] font-medium text-muted-foreground">
                      {t("Evidence ledger")}:
                    </span>
                    <button
                      type="button"
                      onClick={() => setLedgerFilter("all")}
                      className={cn(
                        "inline-flex h-5 items-center gap-1 rounded-full border px-2 text-[11px]",
                        ledgerFilter === "all"
                          ? "border-primary/40 bg-primary/10 text-foreground"
                          : "border-transparent text-muted-foreground hover:bg-muted",
                      )}
                    >
                      {t("All statuses")}
                    </button>
                    {presentLedgerStatuses.map((st) => {
                      const sm = ledgerStatusMeta(st);
                      return (
                        <button
                          key={st}
                          type="button"
                          onClick={() => setLedgerFilter(st)}
                          className={cn(
                            "inline-flex h-5 items-center gap-1 rounded-full border px-2 text-[11px]",
                            ledgerFilter === st
                              ? "border-primary/40 bg-primary/10 text-foreground"
                              : "border-transparent text-muted-foreground hover:bg-muted",
                          )}
                        >
                          <span className={cn("size-1.5 rounded-full", sm.dot)} />
                          {sm.label}
                          <span className="tabular-nums">{ledgerCounts[st]}</span>
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>

              {/* Timeline */}
              <div ref={entriesContainerRef} className="min-h-0 flex-1 overflow-y-auto p-3">
                {dayGroups.length === 0 ? (
                  <p className="py-10 text-center text-xs text-muted-foreground">
                    {activeLine.entries.length === 0
                      ? t(
                          "No entries in this research line yet. Enter details above or cite evidence from Local Directory on the right.",
                        )
                      : t("No entries match the current filters.")}
                  </p>
                ) : (
                  <div className="flex flex-col gap-4">
                    {dayGroups.map((group) => (
                      <section key={group.key} className="flex flex-col gap-2">
                        <h4 className="text-[11px] font-medium text-muted-foreground">{group.label}</h4>
                        <div className="flex flex-col gap-2">
                          {group.entries.map((entry) => {
                            const meta = kindMeta(entry.kind);
                            const Icon = meta.icon;
                            const ledgerStatus = resolveLedgerStatus(entry);
                            const statusMeta = ledgerStatusMeta(ledgerStatus);
                            const isReviewing = reviewingEntryId === entry.id;
                            const selected = entry.id === selectedEntry?.id;
                            const focused = entry.id === focusedEntryId;
                            const sources = sourceList(entry.source);
                            return (
                              <div
                                key={entry.id}
                                data-research-entry-id={entry.id}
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
                                <button
                                  type="button"
                                  onClick={() => {
                                    setSelectedEntryId(entry.id);
                                    setSideTab("detail");
                                  }}
                                  className="flex min-w-0 flex-col gap-1.5 text-left"
                                >
                                  <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                                    <span
                                      className={cn(
                                        "inline-flex h-5 shrink-0 items-center gap-1 rounded border px-1.5 text-[11px] font-medium",
                                        meta.tone,
                                      )}
                                    >
                                      <Icon className="size-3" />
                                      {meta.label}
                                    </span>
                                    <span
                                      className={cn(
                                        "inline-flex h-5 shrink-0 items-center gap-1 rounded border px-1.5 text-[10.5px] font-medium",
                                        statusMeta.tone,
                                      )}
                                    >
                                      <span className={cn("size-1.5 rounded-full", statusMeta.dot)} />
                                      {statusMeta.label}
                                    </span>
                                    <span className="min-w-0 flex-1 truncate text-xs font-semibold">
                                      {entry.title || t("Untitled entry")}
                                    </span>
                                    <span className="shrink-0 font-mono text-[10px] text-muted-foreground">
                                      {timeFmt.format(new Date(Date.parse(entry.created_at) || Date.now()))}
                                    </span>
                                  </div>
                                  {entry.body && (
                                    <p className="line-clamp-3 whitespace-pre-wrap break-words text-xs leading-relaxed text-muted-foreground">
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

                                {/* Evidence Ledger Review & Provenance Replay Bar */}
                                <div className="flex min-w-0 flex-wrap items-center gap-1.5 border-t border-border/40 pt-1.5">
                                  {(entry.reviewed_by || entry.reviewed_at) && (
                                    <Badge
                                      variant="outline"
                                      className="h-5 gap-1 border-emerald-500/35 bg-emerald-500/5 px-1.5 text-[10px] text-emerald-700 dark:text-emerald-300"
                                    >
                                      <ShieldCheckIcon className="size-2.5" />
                                      {entry.reviewed_by || t("Reviewed")}
                                      {entry.reviewed_at ? ` · ${formatDateTimeShort(entry.reviewed_at)}` : ""}
                                    </Badge>
                                  )}
                                  <div className="ml-auto flex flex-wrap items-center gap-1">
                                    <Button
                                      size="sm"
                                      variant={ledgerStatus === "reviewed" ? "secondary" : "ghost"}
                                      className="h-6 gap-1 px-1.5 text-[10.5px]"
                                      disabled={isReviewing}
                                      onClick={() => void handleSetEntryLedgerStatus(entry, "reviewed")}
                                    >
                                      {isReviewing ? (
                                        <Loader2Icon className="size-3 animate-spin" />
                                      ) : (
                                        <CheckCircle2Icon className="size-3 text-emerald-600 dark:text-emerald-400" />
                                      )}
                                      {t("Mark reviewed")}
                                    </Button>
                                    <Button
                                      size="sm"
                                      variant={ledgerStatus === "conflicted" ? "secondary" : "ghost"}
                                      className="h-6 gap-1 px-1.5 text-[10.5px]"
                                      disabled={isReviewing}
                                      onClick={() => void handleSetEntryLedgerStatus(entry, "conflicted")}
                                    >
                                      <ShieldAlertIcon className="size-3 text-rose-600 dark:text-rose-400" />
                                      {t("Mark conflicted")}
                                    </Button>
                                    <Button
                                      size="sm"
                                      variant={ledgerStatus === "stale" ? "secondary" : "ghost"}
                                      className="h-6 gap-1 px-1.5 text-[10.5px]"
                                      disabled={isReviewing}
                                      onClick={() => void handleSetEntryLedgerStatus(entry, "stale")}
                                    >
                                      <ClockIcon className="size-3 text-amber-600 dark:text-amber-400" />
                                      {t("Mark stale")}
                                    </Button>
                                    <Button
                                      size="sm"
                                      variant="outline"
                                      className="h-6 gap-1 px-2 text-[10.5px]"
                                      onClick={() => void handleOpenReplay(entry)}
                                    >
                                      <HistoryIcon className="size-3" />
                                      {t("View provenance replay")}
                                    </Button>
                                  </div>
                                </div>
                              </div>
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
              {t("Entry details")}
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
              {t("Local directory takeover")}
            </button>
          </div>

          <div className={cn("min-h-0 flex-1 overflow-y-auto p-3", sideTab !== "detail" && "hidden")}>
            {!selectedEntry ? (
              <div className="flex h-full flex-col items-center justify-center gap-2 text-center text-xs text-muted-foreground">
                <NotebookPenIcon className="size-7 opacity-40" />
                <p>
                  {t(
                    "Select an entry in the timeline to view or edit details, or switch to Local Directory to browse decompiled folders read-only and cite evidence.",
                  )}
                </p>
              </div>
            ) : (
              <div className="flex flex-col gap-3">
                <div className="flex flex-wrap gap-1">
                  {KIND_ORDER.map((kind) => {
                    const meta = kindMeta(kind);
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

                <label className="flex flex-col gap-1 text-xs font-medium" htmlFor="research-entry-title">
                  {t("Title")}
                  <Input
                    id="research-entry-title"
                    value={editTitle}
                    onChange={(e) => setEditTitle(e.target.value)}
                    className="h-8 text-xs"
                  />
                </label>

                <label className="flex flex-col gap-1 text-xs font-medium" htmlFor="research-entry-details">
                  {t("Details")}
                  <Textarea
                    id="research-entry-details"
                    value={editBody}
                    onChange={(e) => setEditBody(e.target.value)}
                    rows={7}
                    className="text-xs leading-relaxed"
                  />
                </label>

                <label className="flex flex-col gap-1 text-xs font-medium" htmlFor="research-entry-sources">
                  {t("Evidence sources (one per line)")}
                  <Textarea
                    id="research-entry-sources"
                    value={editSource}
                    onChange={(e) => setEditSource(e.target.value)}
                    rows={3}
                    className="font-mono text-[11px]"
                    placeholder={t("Click Cite in Local Directory to append automatically")}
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
                          aria-label={t("Remove evidence {item}", { item })}
                        >
                          <XIcon className="size-2.5" />
                        </button>
                      </Badge>
                    ))}
                  </div>
                )}

                {lines.length > 1 && (
                  <label className="flex flex-col gap-1 text-xs font-medium" htmlFor="research-entry-line">
                    {t("Research line")}
                    <NativeSelect
                      id="research-entry-line"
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
                    {t("Delete")}
                  </Button>
                  <Button
                    size="sm"
                    className="h-7 text-xs"
                    disabled={savingEntry || !entryDirty}
                    onClick={() => void handleSaveEntry()}
                  >
                    {savingEntry ? <Loader2Icon className="size-3 animate-spin" /> : <SaveIcon className="size-3" />}
                    {t("Save changes")}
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
      {renderProvenanceReplaySheet()}
    </div>
  );
}
