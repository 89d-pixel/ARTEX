"use client";

import * as React from "react";

import {
  ArrowDownUpIcon,
  BadgeCheckIcon,
  CheckIcon,
  FileSearchIcon,
  FlagIcon,
  FolderPlusIcon,
  FolderTreeIcon,
  GitBranchIcon,
  LightbulbIcon,
  LinkIcon,
  ListTodoIcon,
  Loader2Icon,
  type LucideIcon,
  NotebookPenIcon,
  PencilIcon,
  PlusIcon,
  QuoteIcon,
  SaveIcon,
  SearchIcon,
  Trash2Icon,
  TriangleAlertIcon,
  UnlinkIcon,
  XIcon,
} from "lucide-react";
import { flushSync } from "react-dom";
import { toast } from "sonner";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Textarea } from "@/components/ui/textarea";
import { cn } from "@/lib/utils";

import { FileIndex } from "./file-index";
import { type Entry, type Line, type Notebook, type Project, useNotebook } from "./model";
import { Transfer } from "./transfer";

type Kind = Entry["kind"];
type Fields = Pick<Entry, "title" | "body" | "source" | "kind">;
type Loc = { projectId: string; lineId: string; entryId: string };
/** Unsaved edits of one entry. `base` is the stored version the edits started from. */
type Edits = Loc & { base: Fields; fields: Fields };
type KindFilter = Kind | "all";
type Order = "desc" | "asc";
type Pane = "lines" | "timeline" | "side";
type SideTab = "detail" | "files";
type ProjectDraft = { title: string; line: string; link: boolean };
type Confirm = {
  title: string;
  description: string;
  action: string;
  /** Applied to the notebook as it is when the user confirms, never to the one shown when asking. */
  change: (book: Notebook) => Notebook;
};
type Hit = { project: Project; line: Line; entry: Entry };
type DayGroup = { key: string; label: string; entries: Entry[] };
type Latest = { book: Notebook; edits: Edits | null; update: (next: Notebook) => void };

const AUTOSAVE_MS = 800;
const SEARCH_LIMIT = 200;
const DEFAULT_LINE = "主线";
const EMPTY_COMPOSER: Fields = { kind: "fact", title: "", body: "", source: "" };
const KIND_ORDER: readonly Kind[] = ["fact", "hypothesis", "conflict", "todo", "checkpoint"];
const KIND_META: Record<Kind, { label: string; hint: string; icon: LucideIcon; tone: string; dot: string }> = {
  fact: {
    label: "事实",
    hint: "已核实的观察，建议附证据来源",
    icon: BadgeCheckIcon,
    tone: "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
    dot: "bg-emerald-500",
  },
  hypothesis: {
    label: "假设",
    hint: "待验证的推测",
    icon: LightbulbIcon,
    tone: "border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-300",
    dot: "bg-sky-500",
  },
  conflict: {
    label: "矛盾",
    hint: "与现有结论冲突的发现",
    icon: TriangleAlertIcon,
    tone: "border-rose-500/30 bg-rose-500/10 text-rose-700 dark:text-rose-300",
    dot: "bg-rose-500",
  },
  todo: {
    label: "待办",
    hint: "下一步要做的验证",
    icon: ListTodoIcon,
    tone: "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300",
    dot: "bg-amber-500",
  },
  checkpoint: {
    label: "检查点",
    hint: "阶段结论或里程碑",
    icon: FlagIcon,
    tone: "border-violet-500/30 bg-violet-500/10 text-violet-700 dark:text-violet-300",
    dot: "bg-violet-500",
  },
};
const MOBILE_TABS: readonly { id: string; label: string; pane: Pane; side?: SideTab }[] = [
  { id: "lines", label: "研究线", pane: "lines" },
  { id: "timeline", label: "时间线", pane: "timeline" },
  { id: "detail", label: "详情", pane: "side", side: "detail" },
  { id: "files", label: "目录", pane: "side", side: "files" },
];
const COLUMN = "flex min-h-0 min-w-0 flex-col overflow-hidden rounded-lg border bg-card";

const clockFormat = new Intl.DateTimeFormat("zh-CN", { hour: "2-digit", minute: "2-digit", hourCycle: "h23" });
const dayFormat = new Intl.DateTimeFormat("zh-CN", {
  year: "numeric",
  month: "long",
  day: "numeric",
  weekday: "short",
});
const shortStampFormat = new Intl.DateTimeFormat("zh-CN", {
  month: "2-digit",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
  hourCycle: "h23",
});
const stampFormat = new Intl.DateTimeFormat("zh-CN", {
  year: "numeric",
  month: "2-digit",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hourCycle: "h23",
});

// ---------------------------------------------------------------------------
// Pure notebook helpers. Every write builds a new Notebook from the latest one.
// ---------------------------------------------------------------------------

function newId(prefix: string) {
  // getRandomValues also works on plain-HTTP LAN deployments, where crypto.randomUUID is missing.
  const random = Array.from(crypto.getRandomValues(new Uint8Array(6)), (byte) => byte.toString(16).padStart(2, "0"));
  return `${prefix}-${Date.now().toString(36)}-${random.join("")}`;
}

function isDesktop() {
  // Tailwind's lg breakpoint: all three columns are visible, so no pane switch is needed.
  return window.matchMedia("(min-width: 64rem)").matches;
}

function pickFields(entry: Entry): Fields {
  return { title: entry.title, body: entry.body, source: entry.source, kind: entry.kind };
}

function sameFields(a: Fields, b: Fields) {
  return a.title === b.title && a.body === b.body && a.source === b.source && a.kind === b.kind;
}

function sameLoc(a: Loc, b: Loc) {
  return a.projectId === b.projectId && a.lineId === b.lineId && a.entryId === b.entryId;
}

function locKey(loc: Loc) {
  return JSON.stringify([loc.projectId, loc.lineId, loc.entryId]);
}

/** Edits still need writing: the user changed something and the stored entry does not have it yet. */
function isPending(edits: Edits, stored: Fields) {
  return !sameFields(edits.fields, edits.base) && !sameFields(edits.fields, stored);
}

function rebase(edits: Edits | null): Edits | null {
  return edits && { ...edits, base: edits.fields };
}

function sourceItems(source: string) {
  return [
    ...new Set(
      source
        .split("\n")
        .map((item) => item.trim())
        .filter(Boolean),
    ),
  ];
}

function withSource(source: string, path: string) {
  if (sourceItems(source).includes(path)) return source;
  const head = source.replace(/\s+$/, "");
  return head ? `${head}\n${path}` : path;
}

function withoutSource(source: string, item: string) {
  return sourceItems(source)
    .filter((value) => value !== item)
    .join("\n");
}

function patchProject(book: Notebook, projectId: string, change: (project: Project) => Project): Notebook {
  return { ...book, projects: book.projects.map((project) => (project.id === projectId ? change(project) : project)) };
}

function patchLine(book: Notebook, projectId: string, lineId: string, change: (line: Line) => Line): Notebook {
  return patchProject(book, projectId, (project) => ({
    ...project,
    lines: project.lines.map((line) => (line.id === lineId ? change(line) : line)),
  }));
}

function findEntry(book: Notebook, loc: Loc) {
  return book.projects
    .find((project) => project.id === loc.projectId)
    ?.lines.find((line) => line.id === loc.lineId)
    ?.entries.find((entry) => entry.id === loc.entryId);
}

function applyEdits(book: Notebook, edits: Edits | null): Notebook {
  if (!edits || sameFields(edits.fields, edits.base)) return book;
  const stored = findEntry(book, edits);
  if (!stored) return book;
  const current = pickFields(stored);
  // Already stored, or changed by another tab since editing began: writing now would clobber someone.
  if (sameFields(current, edits.fields) || !sameFields(current, edits.base)) return book;
  return patchLine(book, edits.projectId, edits.lineId, (line) => ({
    ...line,
    entries: line.entries.map((entry) => (entry.id === edits.entryId ? { ...entry, ...edits.fields } : entry)),
  }));
}

function removeEntry(book: Notebook, loc: Loc): Notebook {
  return patchLine(book, loc.projectId, loc.lineId, (line) => ({
    ...line,
    entries: line.entries.filter((entry) => entry.id !== loc.entryId),
  }));
}

function moveEntry(book: Notebook, from: Loc, toLineId: string): Notebook {
  const owner = book.projects.find((project) => project.id === from.projectId);
  const entry = findEntry(book, from);
  const target = owner?.lines.find((line) => line.id === toLineId);
  if (!owner || !entry || !target || toLineId === from.lineId) return book;
  // IDs only need to be unique inside one line; re-key on the rare collision instead of failing validation.
  const moved = target.entries.some((item) => item.id === entry.id) ? { ...entry, id: newId("e") } : entry;
  return patchProject(book, owner.id, (project) => ({
    ...project,
    lines: project.lines.map((line) => {
      if (line.id === from.lineId) return { ...line, entries: line.entries.filter((item) => item.id !== entry.id) };
      if (line.id === toLineId) return { ...line, entries: [...line.entries, moved] };
      return line;
    }),
  }));
}

function removeLine(book: Notebook, projectId: string, lineId: string): Notebook {
  const owner = book.projects.find((project) => project.id === projectId);
  const index = owner ? owner.lines.findIndex((line) => line.id === lineId) : -1;
  if (!owner || index < 0) return book;
  const lines = owner.lines.filter((line) => line.id !== lineId);
  const next = patchProject(book, projectId, (project) => ({ ...project, lines }));
  if (book.lineId !== lineId) return next;
  const neighbour = index < lines.length ? lines[index] : lines[index - 1];
  return { ...next, lineId: neighbour ? neighbour.id : "" };
}

function removeProject(book: Notebook, projectId: string): Notebook {
  const index = book.projects.findIndex((project) => project.id === projectId);
  if (index < 0) return book;
  const projects = book.projects.filter((project) => project.id !== projectId);
  if (book.projectId !== projectId) return { ...book, projects };
  const neighbour = index < projects.length ? projects[index] : projects[index - 1];
  return { projects, projectId: neighbour ? neighbour.id : "", lineId: neighbour?.lines[0]?.id ?? "" };
}

function countKinds(entries: readonly Entry[]) {
  const counts: Record<Kind, number> = { fact: 0, hypothesis: 0, conflict: 0, todo: 0, checkpoint: 0 };
  for (const entry of entries) counts[entry.kind] += 1;
  return counts;
}

function entryTotal(project: Project) {
  return project.lines.reduce((sum, line) => sum + line.entries.length, 0);
}

function latestCheckpoint(line: Line) {
  let latest: Entry | undefined;
  for (const entry of line.entries) {
    if (entry.kind !== "checkpoint") continue;
    if (!latest || Date.parse(entry.createdAt) >= Date.parse(latest.createdAt)) latest = entry;
  }
  return latest;
}

function groupByDay(entries: readonly Entry[], filter: KindFilter, order: Order): DayGroup[] {
  const sorted = entries
    .map((entry, index) => ({ entry, index, time: Date.parse(entry.createdAt) }))
    .filter(({ entry }) => filter === "all" || entry.kind === filter)
    .sort((a, b) => (order === "desc" ? b.time - a.time || b.index - a.index : a.time - b.time || a.index - b.index));
  const groups: DayGroup[] = [];
  for (const { entry, time } of sorted) {
    const day = new Date(time);
    const key = `${day.getFullYear()}-${day.getMonth()}-${day.getDate()}`;
    const last = groups[groups.length - 1];
    if (last && last.key === key) last.entries.push(entry);
    else groups.push({ key, label: dayFormat.format(day), entries: [entry] });
  }
  return groups;
}

function searchTokens(query: string) {
  return query.toLowerCase().split(/\s+/).filter(Boolean);
}

function searchNotebook(book: Notebook, tokens: readonly string[]): Hit[] {
  const hits: Hit[] = [];
  if (tokens.length === 0) return hits;
  for (const project of book.projects) {
    for (const line of project.lines) {
      for (const entry of line.entries) {
        const haystack = `${entry.title}\n${entry.body}\n${entry.source}\n${KIND_META[entry.kind].label}`.toLowerCase();
        if (tokens.every((token) => haystack.includes(token))) hits.push({ project, line, entry });
      }
    }
  }
  // Current project first, newest first inside each group.
  return hits.sort(
    (a, b) =>
      Number(b.project.id === book.projectId) - Number(a.project.id === book.projectId) ||
      Date.parse(b.entry.createdAt) - Date.parse(a.entry.createdAt),
  );
}

function escapeRegExp(value: string) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function snippet(text: string, tokens: readonly string[], width = 120) {
  if (text.length <= width) return text;
  const lower = text.toLowerCase();
  const positions = tokens.map((token) => lower.indexOf(token)).filter((position) => position >= 0);
  const start = positions.length ? Math.max(0, Math.min(...positions) - 24) : 0;
  const end = Math.min(text.length, start + width);
  return `${start > 0 ? "…" : ""}${text.slice(start, end)}${end < text.length ? "…" : ""}`;
}

function shortId(id: string) {
  return id.length > 12 ? `${id.slice(0, 8)}…` : id;
}

// ---------------------------------------------------------------------------
// Small presentational pieces
// ---------------------------------------------------------------------------

function KindBadge({ kind, className }: { kind: Kind; className?: string }) {
  const meta = KIND_META[kind];
  const Icon = meta.icon;
  return (
    <span
      className={cn(
        "inline-flex h-5 shrink-0 items-center gap-1 rounded-md border px-1.5 font-medium text-[11px]",
        meta.tone,
        className,
      )}
    >
      <Icon className="size-3" aria-hidden="true" />
      {meta.label}
    </span>
  );
}

function KindPicker({ value, label, onChange }: { value: Kind; label: string; onChange: (kind: Kind) => void }) {
  return (
    <fieldset className="m-0 flex min-w-0 flex-wrap items-center gap-1 border-0 p-0">
      <legend className="sr-only">{label}</legend>
      {KIND_ORDER.map((kind) => {
        const meta = KIND_META[kind];
        const Icon = meta.icon;
        const active = value === kind;
        return (
          <button
            key={kind}
            type="button"
            aria-pressed={active}
            title={meta.hint}
            onClick={() => onChange(kind)}
            className={cn(
              "inline-flex h-6 items-center gap-1 rounded-md border px-1.5 text-xs outline-none transition-colors focus-visible:ring-2 focus-visible:ring-ring/50",
              active ? meta.tone : "border-transparent text-muted-foreground hover:bg-muted hover:text-foreground",
            )}
          >
            <Icon className="size-3" aria-hidden="true" />
            {meta.label}
          </button>
        );
      })}
    </fieldset>
  );
}

function FilterChip({
  active,
  label,
  count,
  dot,
  onClick,
}: {
  active: boolean;
  label: string;
  count: number;
  dot?: string;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      aria-pressed={active}
      onClick={onClick}
      className={cn(
        "inline-flex h-6 shrink-0 items-center gap-1.5 rounded-full border px-2 text-xs outline-none transition-colors focus-visible:ring-2 focus-visible:ring-ring/50",
        active
          ? "border-primary/40 bg-primary/10 text-foreground"
          : "border-transparent text-muted-foreground hover:bg-muted hover:text-foreground",
      )}
    >
      {dot && <span className={cn("size-1.5 rounded-full", dot)} aria-hidden="true" />}
      {label}
      <span className="text-muted-foreground tabular-nums">{count}</span>
    </button>
  );
}

function TabButton({
  active,
  icon: Icon,
  label,
  onClick,
}: {
  active: boolean;
  icon?: LucideIcon;
  label: string;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      role="tab"
      aria-selected={active}
      onClick={onClick}
      className={cn(
        "inline-flex h-7 flex-1 items-center justify-center gap-1.5 rounded-md px-2 font-medium text-xs outline-none transition-colors focus-visible:ring-2 focus-visible:ring-ring/50 lg:flex-none",
        active
          ? "bg-background text-foreground shadow-xs dark:bg-input/40"
          : "text-muted-foreground hover:text-foreground",
      )}
    >
      {Icon && <Icon className="size-3.5" aria-hidden="true" />}
      {label}
    </button>
  );
}

function InlineInput({
  initial = "",
  label,
  placeholder,
  onSubmit,
  onCancel,
}: {
  initial?: string;
  label: string;
  placeholder?: string;
  onSubmit: (value: string) => void;
  onCancel: () => void;
}) {
  const [value, setValue] = React.useState(initial);
  const inputRef = React.useRef<HTMLInputElement>(null);
  React.useEffect(() => {
    inputRef.current?.focus();
    inputRef.current?.select();
  }, []);
  const trimmed = value.trim();
  return (
    <form
      className="flex min-w-0 flex-1 items-center gap-1"
      onSubmit={(event) => {
        event.preventDefault();
        if (trimmed) onSubmit(trimmed);
      }}
    >
      <Input
        ref={inputRef}
        value={value}
        maxLength={120}
        aria-label={label}
        placeholder={placeholder}
        className="h-7 min-w-0 flex-1 px-2"
        onChange={(event) => setValue(event.target.value)}
        onKeyDown={(event) => {
          if (event.key !== "Escape") return;
          event.preventDefault();
          event.stopPropagation();
          onCancel();
        }}
      />
      <Button type="submit" size="icon-xs" variant="ghost" disabled={!trimmed} aria-label={`保存${label}`}>
        <CheckIcon />
      </Button>
      <Button type="button" size="icon-xs" variant="ghost" onClick={onCancel} aria-label="取消">
        <XIcon />
      </Button>
    </form>
  );
}

function Highlight({ text, tokens }: { text: string; tokens: readonly string[] }) {
  if (tokens.length === 0 || !text) return <>{text}</>;
  const pattern = new RegExp(tokens.map(escapeRegExp).join("|"), "gi");
  const parts: React.ReactNode[] = [];
  let cursor = 0;
  for (const match of text.matchAll(pattern)) {
    const start = match.index ?? 0;
    if (start > cursor) parts.push(text.slice(cursor, start));
    parts.push(
      <mark key={start} className="rounded-sm bg-amber-300/50 px-px text-inherit dark:bg-amber-400/30">
        {match[0]}
      </mark>,
    );
    cursor = start + match[0].length;
  }
  if (cursor < text.length) parts.push(text.slice(cursor));
  return <>{parts}</>;
}

function ProjectForm({
  targetId,
  targetName,
  onSubmit,
  onCancel,
}: {
  targetId?: string;
  targetName?: string;
  onSubmit: (draft: ProjectDraft) => void;
  onCancel?: () => void;
}) {
  const [title, setTitle] = React.useState("");
  const [line, setLine] = React.useState(DEFAULT_LINE);
  const [link, setLink] = React.useState(false);
  const titleId = React.useId();
  const lineId = React.useId();
  const linkId = React.useId();
  const ready = title.trim() !== "";
  return (
    <form
      className="flex flex-col gap-3"
      onSubmit={(event) => {
        event.preventDefault();
        if (!ready) return;
        onSubmit({ title: title.trim(), line: line.trim() || DEFAULT_LINE, link: link && Boolean(targetId) });
      }}
    >
      <div className="flex flex-col gap-1.5">
        <label htmlFor={titleId} className="font-medium text-xs">
          项目名称
        </label>
        <Input
          id={titleId}
          value={title}
          maxLength={120}
          placeholder="例如：登录协议分析"
          onChange={(event) => setTitle(event.target.value)}
        />
      </div>
      <div className="flex flex-col gap-1.5">
        <label htmlFor={lineId} className="font-medium text-xs">
          第一条研究线
        </label>
        <Input id={lineId} value={line} maxLength={120} onChange={(event) => setLine(event.target.value)} />
      </div>
      {targetId && (
        <label
          htmlFor={linkId}
          className="flex cursor-pointer items-start gap-2 rounded-lg border bg-muted/30 px-3 py-2 text-xs"
        >
          <input
            id={linkId}
            type="checkbox"
            checked={link}
            onChange={(event) => setLink(event.target.checked)}
            className="mt-0.5 size-3.5 accent-primary"
          />
          <span className="min-w-0">
            <span className="block truncate font-medium">关联当前样本「{targetName ?? targetId}」</span>
            <span className="block text-muted-foreground">
              可选。只在笔记里记下样本 ID，不读取样本内容，可随时解除。
            </span>
          </span>
        </label>
      )}
      <div className="flex justify-end gap-2">
        {onCancel && (
          <Button type="button" variant="ghost" size="sm" onClick={onCancel}>
            取消
          </Button>
        )}
        <Button type="submit" size="sm" disabled={!ready}>
          <PlusIcon />
          创建项目
        </Button>
      </div>
    </form>
  );
}

function TargetLink({
  project,
  targetId,
  targetName,
  onLink,
  onUnlink,
}: {
  project: Project;
  targetId?: string;
  targetName?: string;
  onLink: () => void;
  onUnlink: () => void;
}) {
  const linked = project.targetId;
  if (linked) {
    const current = linked === targetId;
    const label = current ? (targetName ?? linked) : `样本 ${shortId(linked)}`;
    return (
      <div className="flex min-w-0 items-center gap-1">
        <Badge
          variant="outline"
          className="max-w-48 gap-1 font-normal"
          title={current ? `已关联当前样本：${label}` : `已关联其他样本，ID：${linked}`}
        >
          <LinkIcon aria-hidden="true" />
          <span className="truncate">{label}</span>
        </Badge>
        {targetId && !current && (
          <Button type="button" size="xs" variant="outline" onClick={onLink}>
            改为当前样本
          </Button>
        )}
        <Button
          type="button"
          size="icon-xs"
          variant="ghost"
          onClick={onUnlink}
          aria-label="解除样本关联"
          title="解除样本关联"
        >
          <UnlinkIcon />
        </Button>
      </div>
    );
  }
  if (!targetId) return null;
  return (
    <Button
      type="button"
      size="sm"
      variant="outline"
      onClick={onLink}
      className="max-w-56"
      title="只在笔记中记下样本 ID，可随时解除"
    >
      <LinkIcon />
      <span className="truncate">关联 {targetName ?? targetId}</span>
    </Button>
  );
}

// ---------------------------------------------------------------------------
// Panels
// ---------------------------------------------------------------------------

function LinesPanel({
  project,
  activeLineId,
  adding,
  renamingId,
  className,
  onSelect,
  onAddStart,
  onAdd,
  onAddCancel,
  onRenameStart,
  onRename,
  onDelete,
}: {
  project: Project;
  activeLineId: string;
  adding: boolean;
  renamingId: string | null;
  className?: string;
  onSelect: (lineId: string) => void;
  onAddStart: () => void;
  onAdd: (title: string) => void;
  onAddCancel: () => void;
  onRenameStart: (lineId: string | null) => void;
  onRename: (lineId: string, title: string) => void;
  onDelete: (line: Line) => void;
}) {
  return (
    <nav aria-label="研究线" className={cn(COLUMN, className)}>
      <div className="flex h-10 shrink-0 items-center justify-between gap-2 border-b px-3">
        <span className="font-medium text-muted-foreground text-xs">研究线 · {project.lines.length}</span>
        <Button
          type="button"
          size="icon-xs"
          variant="ghost"
          onClick={onAddStart}
          aria-label="新增研究线"
          title="新增研究线"
        >
          <PlusIcon />
        </Button>
      </div>
      <div className="min-h-0 flex-1 overflow-y-auto p-1.5">
        {adding && (
          <div className="px-1 pb-1.5">
            <InlineInput
              label="研究线名称"
              placeholder="新研究线名称，回车保存"
              onSubmit={onAdd}
              onCancel={onAddCancel}
            />
          </div>
        )}
        {project.lines.length === 0 && !adding ? (
          <div className="flex flex-col items-center gap-2 px-3 py-8 text-center">
            <GitBranchIcon className="size-6 text-muted-foreground/60" aria-hidden="true" />
            <p className="text-muted-foreground text-xs leading-relaxed">
              按问题拆分研究线，例如“签名算法”“网络协议”。
            </p>
            <Button type="button" size="xs" variant="outline" onClick={onAddStart}>
              <PlusIcon />
              新建研究线
            </Button>
          </div>
        ) : (
          <ul className="flex flex-col gap-0.5">
            {project.lines.map((line) => {
              const active = line.id === activeLineId;
              const checkpoint = latestCheckpoint(line);
              const title = line.title || "未命名研究线";
              if (renamingId === line.id) {
                return (
                  <li key={line.id} className="px-1 py-0.5">
                    <InlineInput
                      initial={line.title}
                      label="研究线名称"
                      onSubmit={(value) => onRename(line.id, value)}
                      onCancel={() => onRenameStart(null)}
                    />
                  </li>
                );
              }
              return (
                <li
                  key={line.id}
                  className={cn(
                    "group/line flex items-start gap-0.5 rounded-lg pr-1 transition-colors",
                    active ? "bg-primary/10" : "hover:bg-muted",
                  )}
                >
                  <button
                    type="button"
                    aria-current={active || undefined}
                    onClick={() => onSelect(line.id)}
                    className="flex min-w-0 flex-1 flex-col gap-0.5 rounded-lg px-2 py-1.5 text-left outline-none focus-visible:ring-2 focus-visible:ring-ring/50"
                  >
                    <span className="flex items-center gap-2">
                      <GitBranchIcon
                        className={cn("size-3.5 shrink-0", active ? "text-primary" : "text-muted-foreground")}
                        aria-hidden="true"
                      />
                      <span
                        className={cn("min-w-0 flex-1 truncate text-sm", active ? "font-medium" : "text-foreground/90")}
                      >
                        {title}
                      </span>
                      <span className="shrink-0 text-[11px] text-muted-foreground tabular-nums">
                        {line.entries.length}
                      </span>
                    </span>
                    {checkpoint && (
                      <span
                        className="flex items-center gap-1 pl-5.5 text-[11px] text-violet-700 dark:text-violet-300"
                        title="最近的检查点"
                      >
                        <FlagIcon className="size-3 shrink-0" aria-hidden="true" />
                        <span className="truncate">{checkpoint.title || "无标题检查点"}</span>
                      </span>
                    )}
                  </button>
                  <span className="flex shrink-0 items-center pt-1 lg:opacity-0 lg:group-hover/line:opacity-100 lg:group-focus-within/line:opacity-100">
                    <Button
                      type="button"
                      size="icon-xs"
                      variant="ghost"
                      onClick={() => onRenameStart(line.id)}
                      aria-label={`重命名研究线 ${title}`}
                      title="重命名"
                    >
                      <PencilIcon />
                    </Button>
                    <Button
                      type="button"
                      size="icon-xs"
                      variant="ghost"
                      onClick={() => onDelete(line)}
                      aria-label={`删除研究线 ${title}`}
                      title="删除"
                      className="hover:text-destructive"
                    >
                      <Trash2Icon />
                    </Button>
                  </span>
                </li>
              );
            })}
          </ul>
        )}
      </div>
      <div className="shrink-0 border-t px-3 py-2 text-[11px] text-muted-foreground">
        共 {entryTotal(project)} 条记录 · 仅存于本机浏览器
      </div>
    </nav>
  );
}

function Composer({
  value,
  lineTitle,
  onChange,
  onSubmit,
  onOpenFiles,
}: {
  value: Fields;
  lineTitle: string;
  onChange: (patch: Partial<Fields>) => void;
  onSubmit: () => void;
  onOpenFiles: () => void;
}) {
  const ready = value.title.trim() !== "" || value.body.trim() !== "";
  function submit() {
    if (ready) onSubmit();
  }
  function submitOnShortcut(event: React.KeyboardEvent) {
    if (event.key !== "Enter" || !(event.metaKey || event.ctrlKey)) return;
    event.preventDefault();
    submit();
  }
  return (
    <form
      aria-label={`在「${lineTitle}」中新建记录`}
      className="flex shrink-0 flex-col gap-2 border-b bg-muted/20 p-3"
      onSubmit={(event) => {
        event.preventDefault();
        submit();
      }}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <KindPicker value={value.kind} label="新记录类型" onChange={(kind) => onChange({ kind })} />
        <Button type="submit" size="xs" disabled={!ready} title="保存记录">
          <PlusIcon />
          记录
        </Button>
      </div>
      <Input
        value={value.title}
        maxLength={200}
        placeholder="标题（可选）"
        aria-label="新记录标题"
        onChange={(event) => onChange({ title: event.target.value })}
        onKeyDown={submitOnShortcut}
      />
      <Textarea
        value={value.body}
        placeholder="观察、依据或待办事项"
        aria-label="新记录内容"
        className="max-h-64 min-h-14"
        onChange={(event) => onChange({ body: event.target.value })}
        onKeyDown={submitOnShortcut}
      />
      <div className="flex items-start gap-1.5">
        <Textarea
          value={value.source}
          spellCheck={false}
          placeholder="证据来源（可选，每行一条）"
          aria-label="新记录证据来源"
          className="max-h-32 min-h-8 py-1.5 font-mono md:text-xs"
          onChange={(event) => onChange({ source: event.target.value })}
          onKeyDown={submitOnShortcut}
        />
        <Button type="button" size="sm" variant="outline" onClick={onOpenFiles} title="从本地目录索引引用文件路径">
          <FolderTreeIcon />
          目录
        </Button>
      </div>
    </form>
  );
}

function TimelineItem({
  entry,
  selected,
  onSelect,
}: {
  entry: Entry;
  selected: boolean;
  onSelect: (entry: Entry) => void;
}) {
  const checkpoint = entry.kind === "checkpoint";
  const sources = sourceItems(entry.source);
  return (
    <li data-entry-id={entry.id} className="relative pl-7">
      {checkpoint ? (
        <span
          aria-hidden="true"
          className="absolute top-2 left-0.5 flex size-5 items-center justify-center rounded-full bg-violet-500 text-white ring-4 ring-card"
        >
          <FlagIcon className="size-3" />
        </span>
      ) : (
        <span
          aria-hidden="true"
          className={cn("absolute top-3.5 left-1.5 size-2.5 rounded-full ring-4 ring-card", KIND_META[entry.kind].dot)}
        />
      )}
      <button
        type="button"
        aria-current={selected || undefined}
        onClick={() => onSelect(entry)}
        className={cn(
          "block w-full rounded-lg border px-3 py-2 text-left outline-none transition-colors focus-visible:ring-2 focus-visible:ring-ring/50",
          checkpoint
            ? "border-violet-500/30 bg-violet-500/5 hover:bg-violet-500/10"
            : "border-transparent hover:border-border hover:bg-muted/40",
          selected && "border-primary/50 bg-primary/5 hover:border-primary/50 hover:bg-primary/5",
        )}
      >
        <span className="flex min-w-0 items-center gap-2">
          <span className="shrink-0 font-mono text-[11px] text-muted-foreground tabular-nums">
            {clockFormat.format(new Date(entry.createdAt))}
          </span>
          <KindBadge kind={entry.kind} />
          <span
            className={cn(
              "min-w-0 flex-1 truncate text-sm",
              entry.title ? "font-medium text-foreground" : "text-muted-foreground italic",
            )}
          >
            {entry.title || "无标题"}
          </span>
        </span>
        {entry.body && (
          <span className="mt-1 line-clamp-3 block whitespace-pre-wrap break-words text-muted-foreground text-xs leading-relaxed">
            {entry.body}
          </span>
        )}
        {sources.length > 0 && (
          <span className="mt-1.5 flex min-w-0 flex-wrap items-center gap-1">
            {sources.slice(0, 2).map((item) => (
              <span
                key={item}
                className="inline-flex min-w-0 max-w-full items-center gap-1 rounded border bg-background px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground"
              >
                <QuoteIcon className="size-2.5 shrink-0" aria-hidden="true" />
                <span className="truncate">{item}</span>
              </span>
            ))}
            {sources.length > 2 && <span className="text-[10px] text-muted-foreground">+{sources.length - 2}</span>}
          </span>
        )}
      </button>
    </li>
  );
}

function TimelineList({
  groups,
  selectedId,
  onSelect,
}: {
  groups: readonly DayGroup[];
  selectedId: string | null;
  onSelect: (entry: Entry) => void;
}) {
  return (
    <ol className="flex flex-col gap-3 px-3 pb-4">
      {groups.map((group) => (
        <li key={group.key} className="flex flex-col gap-1">
          <div className="sticky top-0 z-10 -mx-3 flex items-center gap-2 bg-card/95 px-3 py-1.5 font-medium text-[11px] text-muted-foreground backdrop-blur-sm">
            <span>{group.label}</span>
            <span className="h-px flex-1 bg-border" aria-hidden="true" />
            <span className="tabular-nums">{group.entries.length} 条</span>
          </div>
          <ol className="relative flex flex-col gap-1 before:absolute before:top-3 before:bottom-3 before:left-[11.5px] before:w-px before:bg-border">
            {group.entries.map((entry) => (
              <TimelineItem key={entry.id} entry={entry} selected={entry.id === selectedId} onSelect={onSelect} />
            ))}
          </ol>
        </li>
      ))}
    </ol>
  );
}

function SearchResults({
  hits,
  tokens,
  currentProjectId,
  selectedKey,
  onOpen,
  onClear,
}: {
  hits: readonly Hit[];
  tokens: readonly string[];
  currentProjectId: string;
  selectedKey: string;
  onOpen: (loc: Loc) => void;
  onClear: () => void;
}) {
  const visible = hits.slice(0, SEARCH_LIMIT);
  return (
    <>
      <div className="flex h-10 shrink-0 items-center gap-2 border-b px-3 text-xs">
        <SearchIcon className="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
        <span role="status" className="min-w-0 flex-1 truncate text-muted-foreground">
          {hits.length === 0
            ? "没有匹配的记录"
            : `在全部项目中找到 ${hits.length} 条${hits.length > SEARCH_LIMIT ? `，显示前 ${SEARCH_LIMIT} 条` : ""}`}
        </span>
        <Button type="button" size="xs" variant="ghost" onClick={onClear}>
          <XIcon />
          清除
        </Button>
      </div>
      {visible.length === 0 ? (
        <p className="px-6 py-10 text-center text-muted-foreground text-xs leading-relaxed">未找到匹配的记录。</p>
      ) : (
        <ul className="min-h-0 flex-1 divide-y overflow-y-auto">
          {visible.map(({ project, line, entry }) => {
            const loc = { projectId: project.id, lineId: line.id, entryId: entry.id };
            const key = locKey(loc);
            const evidence = sourceItems(entry.source).find((item) =>
              tokens.some((token) => item.toLowerCase().includes(token)),
            );
            return (
              <li key={key}>
                <button
                  type="button"
                  aria-current={key === selectedKey || undefined}
                  onClick={() => onOpen(loc)}
                  className={cn(
                    "flex w-full flex-col gap-1 px-3 py-2.5 text-left outline-none transition-colors hover:bg-muted/50 focus-visible:bg-muted/50",
                    key === selectedKey && "bg-primary/5",
                  )}
                >
                  <span className="flex min-w-0 items-center gap-1.5 text-[11px] text-muted-foreground">
                    <GitBranchIcon className="size-3 shrink-0" aria-hidden="true" />
                    <span className="min-w-0 flex-1 truncate">
                      {project.id === currentProjectId ? "" : `${project.title || "未命名项目"} › `}
                      {line.title || "未命名研究线"}
                    </span>
                    <span className="shrink-0 font-mono tabular-nums">
                      {shortStampFormat.format(new Date(entry.createdAt))}
                    </span>
                  </span>
                  <span className="flex min-w-0 items-center gap-2">
                    <KindBadge kind={entry.kind} />
                    <span className="min-w-0 flex-1 truncate font-medium text-sm">
                      <Highlight text={entry.title || "无标题"} tokens={tokens} />
                    </span>
                  </span>
                  {entry.body && (
                    <span className="line-clamp-2 whitespace-pre-wrap break-words text-muted-foreground text-xs leading-relaxed">
                      <Highlight text={snippet(entry.body, tokens)} tokens={tokens} />
                    </span>
                  )}
                  {evidence && (
                    <span className="flex min-w-0 items-center gap-1 font-mono text-[11px] text-muted-foreground">
                      <QuoteIcon className="size-3 shrink-0" aria-hidden="true" />
                      <span className="truncate">
                        <Highlight text={evidence} tokens={tokens} />
                      </span>
                    </span>
                  )}
                </button>
              </li>
            );
          })}
        </ul>
      )}
    </>
  );
}

function DetailEmpty({ counts }: { counts: Record<Kind, number> | null }) {
  return (
    <div className="flex flex-col gap-4 p-4">
      <div className="flex flex-col items-center gap-1.5 py-4 text-center">
        <FileSearchIcon className="size-7 text-muted-foreground/60" aria-hidden="true" />
        <p className="font-medium text-sm">未选择记录</p>
        <p className="max-w-64 text-muted-foreground text-xs leading-relaxed">当前研究线 · 记录分布</p>
      </div>
      <ul className="flex flex-col gap-1.5 rounded-lg border bg-muted/20 p-2.5">
        {KIND_ORDER.map((kind) => (
          <li key={kind} className="flex items-center gap-2 text-xs">
            <KindBadge kind={kind} />
            <span className="min-w-0 flex-1 truncate text-muted-foreground">{KIND_META[kind].hint}</span>
            {counts && <span className="text-muted-foreground tabular-nums">{counts[kind]}</span>}
          </li>
        ))}
      </ul>
    </div>
  );
}

function EntryDetail({
  entry,
  fields,
  lines,
  lineId,
  dirty,
  conflict,
  storageIssue,
  onChange,
  onSave,
  onKeepMine,
  onDiscard,
  onMove,
  onDelete,
  onOpenFiles,
  onClose,
}: {
  entry: Entry;
  fields: Fields;
  lines: readonly Line[];
  lineId: string;
  dirty: boolean;
  conflict: boolean;
  storageIssue: boolean;
  onChange: (patch: Partial<Fields>) => void;
  onSave: () => void;
  onKeepMine: () => void;
  onDiscard: () => void;
  onMove: (lineId: string) => void;
  onDelete: () => void;
  onOpenFiles: () => void;
  onClose: () => void;
}) {
  const titleId = React.useId();
  const bodyId = React.useId();
  const sourceId = React.useId();
  const moveId = React.useId();
  const sources = sourceItems(fields.source);
  function saveOnShortcut(event: React.KeyboardEvent) {
    if (!(event.metaKey || event.ctrlKey) || event.key.toLowerCase() !== "s") return;
    event.preventDefault();
    onSave();
  }
  let status = "已保存到本机";
  let statusDot = "bg-emerald-500";
  if (conflict) {
    status = "与其他标签页的修改冲突，已暂停自动保存";
    statusDot = "bg-amber-500";
  } else if (dirty) {
    status = "编辑中 · 停止输入后自动保存";
    statusDot = "bg-sky-500";
  } else if (storageIssue) {
    status = "本地存储已暂停，见上方提示";
    statusDot = "bg-amber-500";
  }
  return (
    <div className="flex flex-col gap-3 p-3">
      <div className="flex items-start justify-between gap-2">
        <KindPicker value={fields.kind} label="记录类型" onChange={(kind) => onChange({ kind })} />
        <Button type="button" size="icon-xs" variant="ghost" onClick={onClose} aria-label="关闭详情" title="关闭详情">
          <XIcon />
        </Button>
      </div>
      {conflict && (
        <div
          role="alert"
          className="flex flex-col gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 p-2.5 text-amber-800 text-xs dark:text-amber-200"
        >
          <p className="flex items-start gap-1.5">
            <TriangleAlertIcon className="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
            你编辑期间，这条记录在其他标签页被修改了。选择保留哪一版：
          </p>
          <div className="flex flex-wrap gap-1.5">
            <Button type="button" size="xs" variant="outline" onClick={onKeepMine}>
              保留我的修改
            </Button>
            <Button type="button" size="xs" variant="ghost" onClick={onDiscard}>
              放弃，查看最新版本
            </Button>
          </div>
        </div>
      )}
      <div>
        <label htmlFor={titleId} className="sr-only">
          标题
        </label>
        <Input
          id={titleId}
          value={fields.title}
          maxLength={200}
          placeholder="无标题"
          className="h-9 border-transparent px-2 font-semibold text-base shadow-none hover:border-input md:text-base dark:bg-transparent"
          onChange={(event) => onChange({ title: event.target.value })}
          onBlur={onSave}
          onKeyDown={saveOnShortcut}
        />
      </div>
      <div className="flex flex-col gap-1">
        <label htmlFor={bodyId} className="px-0.5 font-medium text-[11px] text-muted-foreground">
          内容
        </label>
        <Textarea
          id={bodyId}
          value={fields.body}
          placeholder="观察、推理过程、复现步骤…"
          className="max-h-none min-h-40 leading-relaxed"
          onChange={(event) => onChange({ body: event.target.value })}
          onBlur={onSave}
          onKeyDown={saveOnShortcut}
        />
      </div>
      <div className="flex flex-col gap-1.5">
        <div className="flex items-center justify-between gap-2">
          <label htmlFor={sourceId} className="px-0.5 font-medium text-[11px] text-muted-foreground">
            证据来源 · {sources.length}
          </label>
          <Button type="button" size="xs" variant="ghost" onClick={onOpenFiles}>
            <FolderTreeIcon />
            从目录引用
          </Button>
        </div>
        <Textarea
          id={sourceId}
          value={fields.source}
          spellCheck={false}
          placeholder="每行一条：文件相对路径、偏移、哈希、提交号…"
          className="min-h-16 font-mono md:text-xs"
          onChange={(event) => onChange({ source: event.target.value })}
          onBlur={onSave}
          onKeyDown={saveOnShortcut}
        />
        {sources.length > 0 && (
          <ul className="flex flex-wrap gap-1">
            {sources.map((item) => (
              <li
                key={item}
                className="inline-flex min-w-0 max-w-full items-center gap-1 rounded-md border bg-muted/40 py-0.5 pr-0.5 pl-1.5 font-mono text-[11px]"
              >
                <QuoteIcon className="size-3 shrink-0 text-muted-foreground" aria-hidden="true" />
                <span className="truncate" title={item}>
                  {item}
                </span>
                <button
                  type="button"
                  onClick={() => onChange({ source: withoutSource(fields.source, item) })}
                  aria-label={`移除证据 ${item}`}
                  className="rounded p-0.5 text-muted-foreground outline-none hover:bg-muted hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50"
                >
                  <XIcon className="size-3" />
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>
      <dl className="grid grid-cols-[auto_minmax(0,1fr)] items-center gap-x-3 gap-y-2 rounded-lg border bg-muted/20 p-2.5 text-xs">
        <dt className="text-muted-foreground">
          <label htmlFor={moveId}>研究线</label>
        </dt>
        <dd className="min-w-0">
          <NativeSelect
            id={moveId}
            size="sm"
            value={lineId}
            className="w-full"
            onChange={(event) => onMove(event.target.value)}
          >
            {lines.map((line) => (
              <NativeSelectOption key={line.id} value={line.id}>
                {line.id === lineId
                  ? `${line.title || "未命名研究线"}（当前）`
                  : `移到：${line.title || "未命名研究线"}`}
              </NativeSelectOption>
            ))}
          </NativeSelect>
        </dd>
        <dt className="text-muted-foreground">创建时间</dt>
        <dd className="font-mono tabular-nums">{stampFormat.format(new Date(entry.createdAt))}</dd>
      </dl>
      <div className="flex flex-wrap items-center justify-between gap-2 border-t pt-3">
        <span
          role="status"
          className={cn(
            "flex min-w-0 items-center gap-1.5 text-[11px]",
            conflict ? "text-amber-700 dark:text-amber-300" : "text-muted-foreground",
          )}
        >
          <span className={cn("size-1.5 shrink-0 rounded-full", statusDot)} aria-hidden="true" />
          <span className="truncate">{status}</span>
        </span>
        <span className="flex shrink-0 items-center gap-1">
          <Button type="button" size="xs" variant="outline" onClick={onSave} disabled={!dirty || conflict}>
            <SaveIcon />
            保存
          </Button>
          <Button type="button" size="xs" variant="destructive" onClick={onDelete}>
            <Trash2Icon />
            删除
          </Button>
        </span>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Studio
// ---------------------------------------------------------------------------

export function Studio({ targetId, targetName }: { targetId?: string; targetName?: string }) {
  const latest = React.useRef<Latest | null>(null);
  // Keep this above useNotebook: effect cleanups run in declaration order, so leaving the page
  // mid-edit still writes through a live subscription instead of one that was already closed.
  React.useEffect(
    () => () => {
      const current = latest.current;
      if (!current) return;
      const next = applyEdits(current.book, current.edits);
      if (next !== current.book) current.update(next);
    },
    [],
  );
  const { book, ready, error, update } = useNotebook(process.env.NEXT_PUBLIC_MOCK === "1" ? "preview" : undefined);

  const [selection, setSelection] = React.useState<Loc | null>(null);
  const [edits, setEdits] = React.useState<Edits | null>(null);
  const [composer, setComposer] = React.useState<Fields>(EMPTY_COMPOSER);
  const [filter, setFilter] = React.useState<KindFilter>("all");
  const [order, setOrder] = React.useState<Order>("desc");
  const [query, setQuery] = React.useState("");
  const [pane, setPane] = React.useState<Pane>("timeline");
  const [sideTab, setSideTab] = React.useState<SideTab>("detail");
  const [creating, setCreating] = React.useState(false);
  const [renamingProject, setRenamingProject] = React.useState(false);
  const [renamingLineId, setRenamingLineId] = React.useState<string | null>(null);
  const [addingLine, setAddingLine] = React.useState(false);
  const [confirm, setConfirm] = React.useState<Confirm | null>(null);
  const [confirmOpen, setConfirmOpen] = React.useState(false);
  const deferredQuery = React.useDeferredValue(query);

  const project = book.projects.find((item) => item.id === book.projectId);
  const line = project?.lines.find((item) => item.id === book.lineId);
  const selectedEntry =
    selection && project && line && selection.projectId === project.id && selection.lineId === line.id
      ? line.entries.find((entry) => entry.id === selection.entryId)
      : undefined;
  const stored = selectedEntry ? pickFields(selectedEntry) : null;
  // Non-null only while there is something to write for the selected entry.
  const activeEdits =
    edits && selection && stored && sameLoc(edits, selection) && isPending(edits, stored) ? edits : null;
  const dirty = activeEdits !== null;
  const conflict = activeEdits !== null && stored !== null && !sameFields(activeEdits.base, stored);
  const shown = activeEdits ? activeEdits.fields : stored;

  const tokens = React.useMemo(() => searchTokens(deferredQuery), [deferredQuery]);
  const hits = React.useMemo(() => searchNotebook(book, tokens), [book, tokens]);
  const groups = React.useMemo(() => (line ? groupByDay(line.entries, filter, order) : []), [line, filter, order]);
  const counts = React.useMemo(() => (line ? countKinds(line.entries) : null), [line]);
  const searching = tokens.length > 0;

  React.useLayoutEffect(() => {
    latest.current = { book, edits, update };
  });

  // Debounced autosave. Reads the committed state through `latest`, and flushSync renders the saved
  // book before the next keystroke can arrive, so that keystroke never builds on a stale base.
  React.useEffect(() => {
    if (!edits) return;
    const timer = window.setTimeout(() => {
      const current = latest.current;
      if (!current) return;
      const next = applyEdits(current.book, current.edits);
      if (next === current.book) return;
      flushSync(() => {
        current.update(next);
        setEdits(rebase);
      });
    }, AUTOSAVE_MS);
    return () => window.clearTimeout(timer);
  }, [edits]);

  React.useEffect(() => {
    if (!dirty) return;
    const warn = (event: BeforeUnloadEvent) => event.preventDefault();
    window.addEventListener("beforeunload", warn);
    return () => window.removeEventListener("beforeunload", warn);
  }, [dirty]);

  React.useEffect(() => {
    if (!selection) return;
    document.querySelector(`[data-entry-id="${CSS.escape(selection.entryId)}"]`)?.scrollIntoView({ block: "nearest" });
  }, [selection]);

  /** Every structural change goes through here so pending edits land in the same write. */
  function act(change: (current: Notebook) => Notebook) {
    const next = change(applyEdits(book, edits));
    if (next !== book) update(next);
    // Conflicting edits stay until the user picks a version in the detail panel.
    if (!conflict) setEdits(null);
    return next;
  }

  function ask(next: Confirm) {
    setConfirm(next);
    setConfirmOpen(true);
  }

  function showSide(tab: SideTab) {
    setSideTab(tab);
    if (!isDesktop()) setPane("side");
  }

  // --- entries -------------------------------------------------------------

  function openEntry(entry: Entry) {
    if (!project || !line) return;
    const loc = { projectId: project.id, lineId: line.id, entryId: entry.id };
    if (!selection || !sameLoc(selection, loc)) {
      act((current) => current);
      setSelection(loc);
    }
    showSide("detail");
  }

  function openHit(loc: Loc) {
    act((current) =>
      current.projectId === loc.projectId && current.lineId === loc.lineId
        ? current
        : { ...current, projectId: loc.projectId, lineId: loc.lineId },
    );
    setSelection(loc);
    setRenamingLineId(null);
    setAddingLine(false);
    showSide("detail");
  }

  function editEntry(patch: Partial<Fields>) {
    if (!selection || !stored) return;
    const loc = selection;
    const fresh = stored;
    setEdits((prev) => {
      if (prev && sameLoc(prev, loc) && isPending(prev, fresh))
        return { ...prev, fields: { ...prev.fields, ...patch } };
      return { ...loc, base: fresh, fields: { ...fresh, ...patch } };
    });
  }

  function saveEntry() {
    const next = applyEdits(book, edits);
    if (next === book) return;
    update(next);
    setEdits(rebase);
  }

  function keepMine() {
    if (!activeEdits || !stored) return;
    const forced = { ...activeEdits, base: stored };
    const next = applyEdits(book, forced);
    if (next !== book) update(next);
    setEdits(rebase(forced));
  }

  function addEntry() {
    if (!project || !line) return;
    const title = composer.title.trim();
    const body = composer.body.trim();
    if (!title && !body) return;
    const entry: Entry = {
      id: newId("e"),
      title,
      body,
      source: sourceItems(composer.source).join("\n"),
      kind: composer.kind,
      createdAt: new Date().toISOString(),
    };
    const projectId = project.id;
    const lineId = line.id;
    act((current) => patchLine(current, projectId, lineId, (item) => ({ ...item, entries: [...item.entries, entry] })));
    setComposer({ ...EMPTY_COMPOSER, kind: composer.kind });
    setSelection({ projectId, lineId, entryId: entry.id });
    if (filter !== "all" && filter !== entry.kind) setFilter("all");
  }

  function askDeleteEntry() {
    if (!selection || !selectedEntry) return;
    const loc = selection;
    ask({
      title: `删除记录「${selectedEntry.title || "无标题"}」？`,
      description: "记录及其证据来源会从本机删除，无法撤销。",
      action: "删除记录",
      change: (current) => removeEntry(current, loc),
    });
  }

  function moveSelected(toLineId: string) {
    if (!selection || !project || toLineId === selection.lineId) return;
    const from = selection;
    const target = project.lines.find((item) => item.id === toLineId);
    const next = act((current) => moveEntry(current, from, toLineId));
    if (findEntry(next, from)) return;
    setSelection(null);
    toast.success(`已移到「${target?.title || "未命名研究线"}」`);
  }

  function cite(path: string) {
    if (selection && shown) {
      editEntry({ source: withSource(shown.source, path) });
      toast.success(`已引用到「${shown.title || "无标题"}」`, { description: path });
      return;
    }
    if (!line) {
      toast.error("请先新建或选择一条研究线");
      return;
    }
    setComposer((current) => ({ ...current, source: withSource(current.source, path) }));
    toast.success("已加入新记录的证据来源", { description: path });
  }

  // --- lines ---------------------------------------------------------------

  function selectLine(lineId: string) {
    act((current) => (current.lineId === lineId ? current : { ...current, lineId }));
    if (lineId !== book.lineId) setSelection(null);
    setRenamingLineId(null);
    if (!isDesktop()) setPane("timeline");
  }

  function addLine(title: string) {
    if (!project) return;
    const projectId = project.id;
    const created: Line = { id: newId("l"), title, entries: [] };
    act((current) => ({
      ...patchProject(current, projectId, (item) => ({ ...item, lines: [...item.lines, created] })),
      lineId: created.id,
    }));
    setAddingLine(false);
    setSelection(null);
    if (!isDesktop()) setPane("timeline");
  }

  function renameLine(lineId: string, title: string) {
    if (!project) return;
    const projectId = project.id;
    act((current) => patchLine(current, projectId, lineId, (item) => ({ ...item, title })));
    setRenamingLineId(null);
  }

  function askDeleteLine(target: Line) {
    if (!project) return;
    const projectId = project.id;
    const count = target.entries.length;
    ask({
      title: `删除研究线「${target.title || "未命名研究线"}」？`,
      description: count
        ? `其中 ${count} 条记录会一并从本机删除，无法撤销。需要保留请先导出快照。`
        : "这条研究线还没有记录，删除后无法撤销。",
      action: "删除研究线",
      change: (current) => removeLine(current, projectId, target.id),
    });
  }

  // --- projects ------------------------------------------------------------

  function selectProject(projectId: string) {
    const target = book.projects.find((item) => item.id === projectId);
    if (!target) return;
    act((current) =>
      current.projectId === projectId ? current : { ...current, projectId, lineId: target.lines[0]?.id ?? "" },
    );
    setSelection(null);
    setRenamingLineId(null);
    setAddingLine(false);
  }

  function createProject(draft: ProjectDraft) {
    const firstLine: Line = { id: newId("l"), title: draft.line, entries: [] };
    // Linking is opt-in: a project only remembers the target when the user ticked the box.
    const created: Project = {
      id: newId("p"),
      title: draft.title,
      ...(draft.link && targetId ? { targetId } : {}),
      lines: [firstLine],
    };
    act((current) => ({ projects: [...current.projects, created], projectId: created.id, lineId: firstLine.id }));
    setCreating(false);
    setRenamingProject(false);
    setAddingLine(false);
    setSelection(null);
    setQuery("");
    setPane("timeline");
  }

  function renameProject(title: string) {
    if (!project) return;
    const projectId = project.id;
    act((current) => patchProject(current, projectId, (item) => ({ ...item, title })));
    setRenamingProject(false);
  }

  function askDeleteProject() {
    if (!project) return;
    const projectId = project.id;
    ask({
      title: `删除项目「${project.title || "未命名项目"}」？`,
      description: `${project.lines.length} 条研究线、${entryTotal(project)} 条记录会从本机删除，无法撤销。需要保留请先导出快照。`,
      action: "删除项目",
      change: (current) => removeProject(current, projectId),
    });
  }

  function linkTarget() {
    if (!project || !targetId) return;
    const projectId = project.id;
    const id = targetId;
    act((current) => patchProject(current, projectId, (item) => ({ ...item, targetId: id })));
    toast.success(`已关联样本「${targetName ?? targetId}」`);
  }

  function unlinkTarget() {
    if (!project?.targetId) return;
    const projectId = project.id;
    const change = (current: Notebook) => patchProject(current, projectId, ({ targetId: _dropped, ...rest }) => rest);
    if (project.targetId === targetId) {
      act(change);
      return;
    }
    // The linked target is not the one open on this page, so the link cannot be restored from here.
    ask({
      title: "解除样本关联？",
      description: `项目当前关联的样本 ID 为 ${project.targetId}，不是本页打开的样本。解除后无法在此页面恢复。`,
      action: "解除关联",
      change,
    });
  }

  // --- layout --------------------------------------------------------------

  let content: React.ReactNode;
  if (!ready) {
    content = (
      <div className="flex min-h-64 flex-1 items-center justify-center gap-2 text-muted-foreground text-sm">
        <Loader2Icon className="size-4 animate-spin" aria-hidden="true" />
        正在读取本地笔记…
      </div>
    );
  } else if (!project) {
    content = (
      <div className="flex flex-1 items-start justify-center py-10">
        <div className="flex w-full max-w-md flex-col gap-5">
          <div className="flex flex-col items-center gap-2 text-center">
            <span className="flex size-11 items-center justify-center rounded-2xl bg-primary/10 text-primary">
              <NotebookPenIcon className="size-5" aria-hidden="true" />
            </span>
            <h2 className="font-semibold text-base">新建第一个研究项目</h2>
            <p className="text-muted-foreground text-xs leading-relaxed">存储位置：本机浏览器</p>
          </div>
          <div className="border-t pt-5">
            <ProjectForm targetId={targetId} targetName={targetName} onSubmit={createProject} />
          </div>
        </div>
      </div>
    );
  } else {
    const selectedKey = selection ? locKey(selection) : "";
    let citeTarget = "请先选择研究线";
    if (shown) citeTarget = `「${shown.title || "无标题"}」的证据来源`;
    else if (line) citeTarget = "新记录草稿的证据来源";

    let entriesView: React.ReactNode;
    if (groups.length > 0) {
      entriesView = <TimelineList groups={groups} selectedId={selectedEntry?.id ?? null} onSelect={openEntry} />;
    } else if (!line || line.entries.length === 0 || filter === "all") {
      entriesView = <p className="px-6 py-12 text-center text-muted-foreground text-xs leading-relaxed">暂无记录</p>;
    } else {
      entriesView = (
        <div className="flex flex-col items-center gap-2 px-6 py-12 text-center text-muted-foreground text-xs">
          没有「{KIND_META[filter].label}」类型的记录。
          <Button type="button" size="xs" variant="outline" onClick={() => setFilter("all")}>
            查看全部
          </Button>
        </div>
      );
    }

    let timeline: React.ReactNode;
    if (searching) {
      timeline = (
        <SearchResults
          hits={hits}
          tokens={tokens}
          currentProjectId={project.id}
          selectedKey={selectedKey}
          onOpen={openHit}
          onClear={() => setQuery("")}
        />
      );
    } else if (line) {
      timeline = (
        <>
          <div className="flex h-10 shrink-0 items-center gap-2 border-b px-3">
            <GitBranchIcon className="size-4 shrink-0 text-primary" aria-hidden="true" />
            <h2 className="min-w-0 flex-1 truncate font-medium text-sm">{line.title || "未命名研究线"}</h2>
            <Button
              type="button"
              size="xs"
              variant="ghost"
              onClick={() => setOrder((value) => (value === "desc" ? "asc" : "desc"))}
              title="切换时间顺序"
            >
              <ArrowDownUpIcon />
              {order === "desc" ? "最新在前" : "最早在前"}
            </Button>
          </div>
          <Composer
            value={composer}
            lineTitle={line.title || "未命名研究线"}
            onChange={(patch) => setComposer((current) => ({ ...current, ...patch }))}
            onSubmit={addEntry}
            onOpenFiles={() => showSide("files")}
          />
          <fieldset className="m-0 flex min-w-0 shrink-0 items-center gap-1 overflow-x-auto border-0 border-b px-3 py-1.5">
            <legend className="sr-only">按类型筛选时间线</legend>
            <FilterChip
              active={filter === "all"}
              label="全部"
              count={line.entries.length}
              onClick={() => setFilter("all")}
            />
            {KIND_ORDER.map((kind) => (
              <FilterChip
                key={kind}
                active={filter === kind}
                label={KIND_META[kind].label}
                count={counts?.[kind] ?? 0}
                dot={KIND_META[kind].dot}
                onClick={() => setFilter((value) => (value === kind ? "all" : kind))}
              />
            ))}
          </fieldset>
          <div className="min-h-0 flex-1 overflow-y-auto">{entriesView}</div>
        </>
      );
    } else {
      timeline = (
        <div className="flex flex-1 flex-col items-center justify-center gap-2 px-6 py-12 text-center">
          <GitBranchIcon className="size-7 text-muted-foreground/60" aria-hidden="true" />
          <p className="font-medium text-sm">这个项目还没有研究线</p>
          <Button
            type="button"
            size="sm"
            onClick={() => {
              setAddingLine(true);
              setPane("lines");
            }}
          >
            <PlusIcon />
            新建研究线
          </Button>
        </div>
      );
    }

    content = (
      <>
        <div
          role="tablist"
          aria-label="笔记视图"
          className="grid grid-cols-4 gap-1 rounded-lg border bg-muted/40 p-1 lg:hidden"
        >
          {MOBILE_TABS.map((tab) => (
            <TabButton
              key={tab.id}
              label={tab.label}
              active={tab.pane === pane && (!tab.side || tab.side === sideTab)}
              onClick={() => {
                setPane(tab.pane);
                if (tab.side) setSideTab(tab.side);
              }}
            />
          ))}
        </div>
        <div className="grid min-h-0 flex-1 grid-cols-1 gap-3 lg:grid-cols-[13.5rem_minmax(0,1fr)_minmax(19rem,23rem)] lg:grid-rows-[minmax(0,1fr)] xl:grid-cols-[15rem_minmax(0,1fr)_minmax(22rem,27rem)]">
          <LinesPanel
            project={project}
            activeLineId={line?.id ?? ""}
            adding={addingLine}
            renamingId={renamingLineId}
            className={cn(pane !== "lines" && "max-lg:hidden")}
            onSelect={selectLine}
            onAddStart={() => {
              setAddingLine(true);
              setPane("lines");
            }}
            onAdd={addLine}
            onAddCancel={() => setAddingLine(false)}
            onRenameStart={setRenamingLineId}
            onRename={renameLine}
            onDelete={askDeleteLine}
          />

          <section aria-label="时间线" className={cn(COLUMN, pane !== "timeline" && "max-lg:hidden")}>
            {timeline}
          </section>

          <aside aria-label="详情与目录" className={cn(COLUMN, pane !== "side" && "max-lg:hidden")}>
            <div
              role="tablist"
              aria-label="侧栏"
              className="hidden h-10 shrink-0 items-center gap-1 border-b px-2 lg:flex"
            >
              <TabButton
                active={sideTab === "detail"}
                icon={FileSearchIcon}
                label="详情"
                onClick={() => setSideTab("detail")}
              />
              <TabButton
                active={sideTab === "files"}
                icon={FolderTreeIcon}
                label="目录"
                onClick={() => setSideTab("files")}
              />
            </div>
            <div
              role="tabpanel"
              aria-label="记录详情"
              className={cn("min-h-0 flex-1 overflow-y-auto", sideTab !== "detail" && "hidden")}
            >
              {selectedEntry && shown && line ? (
                <EntryDetail
                  entry={selectedEntry}
                  fields={shown}
                  lines={project.lines}
                  lineId={line.id}
                  dirty={dirty}
                  conflict={conflict}
                  storageIssue={error !== ""}
                  onChange={editEntry}
                  onSave={saveEntry}
                  onKeepMine={keepMine}
                  onDiscard={() => setEdits(null)}
                  onMove={moveSelected}
                  onDelete={askDeleteEntry}
                  onOpenFiles={() => showSide("files")}
                  onClose={() => {
                    act((current) => current);
                    setSelection(null);
                  }}
                />
              ) : (
                <DetailEmpty counts={counts} />
              )}
            </div>
            {/* Kept mounted while hidden: the directory index lives in FileIndex state and is costly to rebuild. */}
            <div
              role="tabpanel"
              aria-label="本地目录"
              className={cn(
                "min-h-0 flex-1 flex-col gap-2 overflow-y-auto p-3",
                sideTab === "files" ? "flex" : "hidden",
              )}
            >
              <p className="flex min-w-0 items-center gap-1.5 rounded-lg bg-muted/50 px-2.5 py-1.5 text-[11px] text-muted-foreground">
                <QuoteIcon className="size-3 shrink-0" aria-hidden="true" />
                <span className="truncate">引用写入：{citeTarget}</span>
              </p>
              <div className="[&>[data-slot=file-index]]:border-0 [&>[data-slot=file-index]]:bg-transparent [&>[data-slot=file-index]]:p-0">
                <FileIndex projectId={project.id} onCite={cite} />
              </div>
            </div>
          </aside>
        </div>
      </>
    );
  }

  return (
    <div data-slot="studio" className="flex min-w-0 flex-col gap-3 lg:h-[calc(100svh-7.5rem)] lg:min-h-[36rem]">
      <header className="flex shrink-0 flex-wrap items-center gap-x-3 gap-y-2 border-b pb-3">
        <div className="flex min-w-0 items-center gap-2">
          <span className="flex size-7 shrink-0 items-center justify-center rounded-lg bg-primary/10 text-primary">
            <NotebookPenIcon className="size-4" aria-hidden="true" />
          </span>
          <div className="min-w-0 leading-tight">
            <h1 className="truncate font-semibold text-base">研究工作台</h1>
            <p className="hidden text-[11px] text-muted-foreground sm:block">本地保存 · 不上传</p>
          </div>
        </div>

        {project && (
          <div className="flex min-w-0 flex-1 basis-full items-center gap-1 sm:basis-auto">
            {renamingProject ? (
              <InlineInput
                initial={project.title}
                label="项目名称"
                onSubmit={renameProject}
                onCancel={() => setRenamingProject(false)}
              />
            ) : (
              <>
                <NativeSelect
                  size="sm"
                  value={project.id}
                  aria-label="切换研究项目"
                  className="min-w-0 flex-1 sm:max-w-64"
                  onChange={(event) => selectProject(event.target.value)}
                >
                  {book.projects.map((item) => (
                    <NativeSelectOption key={item.id} value={item.id}>
                      {`${item.title || "未命名项目"}${targetId && item.targetId === targetId ? " · 当前样本" : ""}`}
                    </NativeSelectOption>
                  ))}
                </NativeSelect>
                <Button
                  type="button"
                  size="icon-sm"
                  variant="ghost"
                  onClick={() => setRenamingProject(true)}
                  aria-label="重命名项目"
                  title="重命名项目"
                >
                  <PencilIcon />
                </Button>
                <Button
                  type="button"
                  size="icon-sm"
                  variant="ghost"
                  onClick={askDeleteProject}
                  aria-label="删除项目"
                  title="删除项目"
                  className="hover:text-destructive"
                >
                  <Trash2Icon />
                </Button>
              </>
            )}
            <Button type="button" size="sm" variant="outline" onClick={() => setCreating(true)} title="新建项目">
              <FolderPlusIcon />
              <span className="hidden sm:inline">新建项目</span>
            </Button>
          </div>
        )}

        {project && (
          <TargetLink
            project={project}
            targetId={targetId}
            targetName={targetName}
            onLink={linkTarget}
            onUnlink={unlinkTarget}
          />
        )}

        <div className="ml-auto flex w-full min-w-0 items-center gap-2 sm:w-auto">
          {project && (
            <div className="relative min-w-0 flex-1 sm:w-60 sm:flex-none">
              <SearchIcon
                className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground"
                aria-hidden="true"
              />
              <Input
                type="search"
                value={query}
                placeholder="搜索全部笔记…"
                aria-label="搜索全部项目的记录"
                className="h-8 pl-8"
                onChange={(event) => {
                  setQuery(event.target.value);
                  if (event.target.value.trim() && !isDesktop()) setPane("timeline");
                }}
                onKeyDown={(event) => {
                  if (event.key === "Escape") setQuery("");
                }}
              />
            </div>
          )}
          {ready && <Transfer book={book} update={update} />}
        </div>
      </header>

      {error && (
        <div
          role="alert"
          className="flex shrink-0 items-start gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-amber-800 text-xs dark:text-amber-200"
        >
          <TriangleAlertIcon className="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      {content}

      <Dialog open={creating} onOpenChange={setCreating}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>新建研究项目</DialogTitle>
            <DialogDescription>存储位置：本机浏览器</DialogDescription>
          </DialogHeader>
          <ProjectForm
            targetId={targetId}
            targetName={targetName}
            onSubmit={createProject}
            onCancel={() => setCreating(false)}
          />
        </DialogContent>
      </Dialog>

      <AlertDialog open={confirmOpen} onOpenChange={setConfirmOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{confirm?.title}</AlertDialogTitle>
            <AlertDialogDescription>{confirm?.description}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>取消</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={() => {
                if (!confirm) return;
                const next = act(confirm.change);
                setSelection((current) => (current && findEntry(next, current) ? current : null));
              }}
            >
              {confirm?.action}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
