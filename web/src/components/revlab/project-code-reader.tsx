"use client";

import * as React from "react";

import {
  ArchiveIcon,
  ArrowDownRightIcon,
  ArrowUpRightIcon,
  BinaryIcon,
  CheckCircle2Icon,
  CheckIcon,
  ChevronDownIcon,
  ChevronRightIcon,
  ChevronUpIcon,
  Code2Icon,
  CopyIcon,
  CpuIcon,
  CrosshairIcon,
  FileCode2Icon,
  FileIcon,
  FileTextIcon,
  FolderArchiveIcon,
  GitMergeIcon,
  LayersIcon,
  Loader2Icon,
  type LucideIcon,
  PackageIcon,
  QuoteIcon,
  RefreshCwIcon,
  SaveIcon,
  SearchIcon,
  Settings2Icon,
  SparklesIcon,
  WrapTextIcon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { ReviewWorkbench } from "@/components/text-review/review-workbench";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { cn, copyText } from "@/lib/utils";

import { getCodeFile, getCodeTree, inheritSymbols, upsertSymbol } from "./api";
import { CodeRecoveryPanel } from "./code-recovery-panel";
import { present, targetLabel } from "./device-meta";
import type { LaunchTaskRequest } from "./launch-task-dialog";
import type {
  CallGraphBehavior,
  CallGraphLang,
  CallGraphLayer,
  CallGraphNode,
  RevlabCodeFileContent,
  RevlabCodeFileItem,
  RevlabCodeSymbolItem,
  RevlabCodeTree,
  RevlabCodeXref,
  RevlabTarget,
} from "./types";

export interface ProjectCodeReaderProps {
  project: RevlabTarget;
  businessProjectId?: string;
  siblingTargets?: RevlabTarget[];
  compact?: boolean;
  onJumpToCallGraph: (nodeId?: string) => void;
  onCiteToResearch?: (citation: string, summary?: string) => void;
  onLaunchTask: (req: LaunchTaskRequest) => void;
  onSymbolUpdated?: () => void;
}

type LeftViewMode = "symbols" | "files";
type SymbolFilter = "all" | "pseudocode" | "reviewed" | "unreviewed";
type FileCategory = RevlabCodeFileItem["category"];

interface ReaderTab {
  key: string;
  instanceId: number;
  requestVersion?: number;
  kind: "symbol" | "archive" | "workspace";
  nodeId?: string;
  path?: string;
  title: string;
  loading: boolean;
  error?: string;
  content?: RevlabCodeFileContent;
}

interface LineEntry {
  lineNo: number;
  text: string;
}

interface SearchMatch {
  lineNo: number;
  start: number;
  end: number;
  globalIndex: number;
}

const MAX_SEARCH_MATCHES = 5_000;

const FILE_CATEGORY_ORDER: readonly FileCategory[] = [
  "manifest",
  "dex",
  "native_lib",
  "source",
  "config",
  "resource",
  "binary",
];

const FILE_CATEGORY_META: Record<string, { label: string; icon: LucideIcon; tone: string }> = {
  manifest: {
    label: t("Manifests and descriptors"),
    icon: FileTextIcon,
    tone: "text-amber-600 dark:text-amber-400",
  },
  dex: {
    label: t("DEX / Bytecode"),
    icon: PackageIcon,
    tone: "text-orange-600 dark:text-orange-400",
  },
  native_lib: {
    label: t("Native shared libraries"),
    icon: CpuIcon,
    tone: "text-rose-600 dark:text-rose-400",
  },
  source: {
    label: t("Decompiled"),
    icon: Code2Icon,
    tone: "text-indigo-600 dark:text-indigo-400",
  },
  config: {
    label: t("Config file"),
    icon: Settings2Icon,
    tone: "text-sky-600 dark:text-sky-400",
  },
  resource: {
    label: t("Resource files"),
    icon: FolderArchiveIcon,
    tone: "text-emerald-600 dark:text-emerald-400",
  },
  binary: {
    label: t("Binary files"),
    icon: BinaryIcon,
    tone: "text-zinc-600 dark:text-zinc-400",
  },
};

function humanizeCategory(cat: string): string {
  const cleaned = cat.trim().replace(/[_-]+/g, " ");
  if (!cleaned) return t("Other files");
  return cleaned
    .split(/\s+/)
    .map((part) => (part.length <= 3 ? part.toUpperCase() : part[0].toUpperCase() + part.slice(1)))
    .join(" ");
}

function fileCategoryMeta(category: string): { label: string; icon: LucideIcon; tone: string } {
  return (
    FILE_CATEGORY_META[category] ?? {
      label: humanizeCategory(category),
      icon: FileIcon,
      tone: "text-muted-foreground",
    }
  );
}

const LAYER_META: Record<CallGraphLayer, { label: string; chip: string }> = {
  entry: {
    label: t("Entry points"),
    chip: "border-emerald-500/30 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300",
  },
  app: {
    label: t("Application layer"),
    chip: "border-sky-500/30 bg-sky-500/15 text-sky-700 dark:text-sky-300",
  },
  bridge: {
    label: t("Bridge layer"),
    chip: "border-violet-500/30 bg-violet-500/15 text-violet-700 dark:text-violet-300",
  },
  native: {
    label: t("Native"),
    chip: "border-rose-500/30 bg-rose-500/15 text-rose-700 dark:text-rose-300",
  },
  sink: {
    label: t("Sensitive sink"),
    chip: "border-amber-500/30 bg-amber-500/15 text-amber-700 dark:text-amber-300",
  },
};

const BEHAVIOR_META: Record<string, { label: string; chip: string }> = {
  memory: { label: t("Memory"), chip: "border-cyan-500/30 bg-cyan-500/15 text-cyan-700 dark:text-cyan-300" },
  process: { label: t("Process"), chip: "border-red-500/30 bg-red-500/15 text-red-700 dark:text-red-300" },
  hook: { label: "Hook", chip: "border-fuchsia-500/30 bg-fuchsia-500/15 text-fuchsia-700 dark:text-fuchsia-300" },
  network: { label: t("Network"), chip: "border-blue-500/30 bg-blue-500/15 text-blue-700 dark:text-blue-300" },
  crypto: { label: t("Crypto"), chip: "border-amber-500/30 bg-amber-500/15 text-amber-700 dark:text-amber-300" },
  storage: {
    label: t("Storage"),
    chip: "border-emerald-500/30 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300",
  },
  ipc: { label: "IPC", chip: "border-indigo-500/30 bg-indigo-500/15 text-indigo-700 dark:text-indigo-300" },
  device: {
    label: t("Device privacy data"),
    chip: "border-pink-500/30 bg-pink-500/15 text-pink-700 dark:text-pink-300",
  },
  ui_render: { label: t("UI rendering"), chip: "border-teal-500/30 bg-teal-500/15 text-teal-700 dark:text-teal-300" },
  kernel_driver: {
    label: t("Kernel driver"),
    chip: "border-orange-500/30 bg-orange-500/15 text-orange-700 dark:text-orange-300",
  },
};

const MAPPING_SOURCE_LABEL: Record<string, { label: string; chip: string }> = {
  human: {
    label: t("Manually named"),
    chip: "border-emerald-500/30 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300",
  },
  ai: {
    label: t("Inferred by AI"),
    chip: "border-indigo-500/30 bg-indigo-500/15 text-indigo-700 dark:text-indigo-300",
  },
  inherited: {
    label: t("Inherited from another version"),
    chip: "border-sky-500/30 bg-sky-500/15 text-sky-700 dark:text-sky-300",
  },
};

function toCallGraphLang(lang?: string): CallGraphLang {
  const cleaned = lang?.trim().toLowerCase();
  return cleaned ? (cleaned as CallGraphLang) : "native";
}

function formatBytes(size?: number): string {
  if (typeof size !== "number" || !Number.isFinite(size) || size < 0) return "—";
  if (size < 1024) return `${size} B`;
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KB`;
  if (size < 1024 * 1024 * 1024) return `${(size / (1024 * 1024)).toFixed(2)} MB`;
  return `${(size / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function formatUpdatedAt(ts?: string): string | undefined {
  if (!present(ts)) return undefined;
  const ms = Date.parse(ts ?? "");
  if (Number.isNaN(ms)) return ts;
  return new Date(ms).toLocaleString("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23",
  });
}

function parentDir(path: string, name: string): string | undefined {
  if (!path || path === name) return undefined;
  const idx = path.lastIndexOf("/");
  if (idx <= 0) return undefined;
  return path.slice(0, idx);
}

function makeSymbolTabKey(nodeId: string): string {
  return `symbol:${nodeId}`;
}

function makeFileTabKey(kind: "archive" | "workspace", path: string): string {
  return `${kind}:${path}`;
}

function layerBadgeInfo(layer?: string) {
  if (!layer) return undefined;
  return (
    LAYER_META[layer as CallGraphLayer] ?? {
      label: layer,
      chip: "border-border bg-muted text-muted-foreground",
    }
  );
}

function behaviorBadgeInfo(behavior?: string) {
  if (!behavior) return undefined;
  return (
    BEHAVIOR_META[behavior as CallGraphBehavior] ?? {
      label: behavior,
      chip: "border-border bg-muted text-muted-foreground",
    }
  );
}

function sourceBadgeInfo(source?: string) {
  if (!source) return undefined;
  return (
    MAPPING_SOURCE_LABEL[source] ?? {
      label: source,
      chip: "border-border bg-muted text-muted-foreground",
    }
  );
}

function tabIconForKind(kind: ReaderTab["kind"]): LucideIcon {
  if (kind === "symbol") return Code2Icon;
  if (kind === "archive") return ArchiveIcon;
  return FileCode2Icon;
}

function inspectorHeading(tab: ReaderTab | null): string {
  if (!tab) return t("Review panel");
  if (tab.kind === "symbol") return t("Review and rename symbols");
  return t("File properties");
}

interface CodeContentViewerProps {
  lines: LineEntry[];
  isBinary: boolean;
  wrapLines: boolean;
  searchQuery: string;
  matchesByLine: Map<number, SearchMatch[]>;
  activeMatchIndex: number;
  activeMatchLineNo?: number;
}

const CodeContentViewer = React.memo(function CodeContentViewer({
  lines,
  isBinary,
  wrapLines,
  searchQuery,
  matchesByLine,
  activeMatchIndex,
  activeMatchLineNo,
}: CodeContentViewerProps) {
  const lineRefs = React.useRef<Map<number, HTMLDivElement>>(new Map());

  React.useEffect(() => {
    if (activeMatchLineNo === undefined || activeMatchIndex < 0) return;
    const el = lineRefs.current.get(activeMatchLineNo);
    if (el) {
      el.scrollIntoView({ block: "center", behavior: "smooth" });
    }
  }, [activeMatchLineNo, activeMatchIndex]);

  const setLineRef = React.useCallback((lineNo: number, el: HTMLDivElement | null) => {
    if (el) {
      lineRefs.current.set(lineNo, el);
    } else {
      lineRefs.current.delete(lineNo);
    }
  }, []);

  const renderLineText = (line: LineEntry) => {
    const lineMatches = searchQuery ? matchesByLine.get(line.lineNo) : undefined;
    if (!lineMatches || lineMatches.length === 0) {
      return line.text.length > 0 ? line.text : " ";
    }
    const parts: React.ReactNode[] = [];
    let cursor = 0;
    for (const m of lineMatches) {
      if (m.start > cursor) {
        parts.push(<React.Fragment key={`t-${m.start}`}>{line.text.slice(cursor, m.start)}</React.Fragment>);
      }
      const isCurrent = m.globalIndex === activeMatchIndex;
      parts.push(
        <mark
          key={`m-${m.globalIndex}`}
          className={cn(
            "rounded-[2px] px-0.5 text-foreground",
            isCurrent
              ? "bg-amber-400/90 ring-1 ring-amber-600/60 dark:bg-amber-500/80 dark:text-zinc-950"
              : "bg-amber-300/40 dark:bg-amber-400/30",
          )}
        >
          {line.text.slice(m.start, m.end)}
        </mark>,
      );
      cursor = m.end;
    }
    if (cursor < line.text.length) {
      parts.push(<React.Fragment key={`tail-${cursor}`}>{line.text.slice(cursor)}</React.Fragment>);
    }
    return parts;
  };

  return (
    <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
      {isBinary && (
        <div className="flex shrink-0 items-center gap-2 border-b bg-amber-500/10 px-3 py-1.5 text-[11px] text-amber-800 dark:text-amber-200">
          <BinaryIcon className="size-3.5 shrink-0" />
          <span>{t("Read-only binary preview (hex dump)")}</span>
        </div>
      )}
      <div
        className={cn(
          "min-h-0 flex-1 overflow-auto bg-background/60 font-mono text-[12px] leading-5",
          isBinary && "bg-muted/20",
        )}
      >
        <div className="min-w-max py-2">
          {lines.map((line) => {
            const hasMatch = searchQuery.length > 0 && matchesByLine.has(line.lineNo);
            const isActiveLine = activeMatchLineNo === line.lineNo;
            return (
              <div
                key={line.lineNo}
                ref={(el) => setLineRef(line.lineNo, el)}
                className={cn(
                  "flex items-stretch hover:bg-muted/40",
                  isActiveLine && "bg-amber-500/15 hover:bg-amber-500/20",
                  !isActiveLine && hasMatch && "bg-amber-500/5",
                )}
              >
                <span className="sticky left-0 w-12 shrink-0 select-none border-border/50 border-r bg-card/95 pr-2.5 pl-2 text-right text-[11px] text-muted-foreground/60 tabular-nums">
                  {line.lineNo}
                </span>
                <span
                  className={cn(
                    "min-w-0 flex-1 pr-4 pl-3 text-foreground/95",
                    wrapLines ? "whitespace-pre-wrap break-all" : "whitespace-pre",
                  )}
                >
                  {renderLineText(line)}
                </span>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
});

interface XrefListProps {
  title: string;
  items: RevlabCodeXref[];
  direction: "caller" | "callee";
  emptyText: string;
  onOpenSymbol: (nodeId: string, fallbackTitle: string) => void;
}

function XrefList({ title, items, direction, emptyText, onOpenSymbol }: XrefListProps) {
  const Icon = direction === "caller" ? ArrowUpRightIcon : ArrowDownRightIcon;
  return (
    <div className="flex flex-col gap-1.5">
      <div className="flex items-center justify-between">
        <span className="font-medium text-muted-foreground text-xs">{title}</span>
        <Badge variant="secondary" className="h-4 px-1.5 font-mono text-[10px]">
          {items.length}
        </Badge>
      </div>
      {items.length === 0 ? (
        <div className="rounded-lg border border-dashed px-2.5 py-2 text-[11px] text-muted-foreground">{emptyText}</div>
      ) : (
        <ul className="flex flex-col gap-1">
          {items.map((xref) => {
            const sem = present(xref.semantic_name);
            const displayTitle = sem ?? xref.name;
            return (
              <li key={`${direction}-${xref.id}-${xref.edge_kind}`}>
                <button
                  type="button"
                  onClick={() => onOpenSymbol(xref.id, displayTitle)}
                  className="group flex w-full min-w-0 items-start gap-2 rounded-lg border border-transparent bg-muted/35 px-2.5 py-1.5 text-left transition-colors hover:border-border hover:bg-muted/70"
                >
                  <Icon className="mt-0.5 size-3.5 shrink-0 text-muted-foreground group-hover:text-foreground" />
                  <div className="min-w-0 flex-1">
                    {sem ? (
                      <>
                        <div className="truncate font-medium text-foreground text-xs" title={sem}>
                          {sem}
                        </div>
                        <div className="truncate font-mono text-[10.5px] text-muted-foreground" title={xref.name}>
                          {xref.name}
                        </div>
                      </>
                    ) : (
                      <div className="truncate font-mono text-[11.5px] text-foreground" title={xref.name}>
                        {xref.name}
                      </div>
                    )}
                    <div className="mt-1 flex flex-wrap items-center gap-1">
                      {present(xref.edge_kind) && (
                        <Badge variant="outline" className="h-4 px-1 font-mono text-[9.5px]">
                          {xref.edge_kind}
                        </Badge>
                      )}
                      {xref.hit_count > 0 && (
                        <Badge
                          variant="outline"
                          className="h-4 border-emerald-500/30 bg-emerald-500/10 px-1 font-mono text-[9.5px] text-emerald-700 dark:text-emerald-300"
                        >
                          {t("Hits: {count}", { count: xref.hit_count })}
                        </Badge>
                      )}
                    </div>
                  </div>
                </button>
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}

export function ProjectCodeReader({
  project,
  businessProjectId,
  siblingTargets,
  compact = false,
  onJumpToCallGraph,
  onCiteToResearch,
  onLaunchTask,
  onSymbolUpdated,
}: ProjectCodeReaderProps) {
  const uid = React.useId();

  // Compact mode panel visibility (secondary sidebars collapsed by default to preserve code editor width)
  const [showLeftTree, setShowLeftTree] = React.useState(!compact);
  const [showRightInspector, setShowRightInspector] = React.useState(!compact);

  React.useEffect(() => {
    setShowLeftTree(!compact);
    setShowRightInspector(!compact);
  }, [compact]);

  // Left tree state
  const [tree, setTree] = React.useState<RevlabCodeTree | null>(null);
  const [treeLoading, setTreeLoading] = React.useState(false);
  const [treeError, setTreeError] = React.useState<string | null>(null);
  const [leftView, setLeftView] = React.useState<LeftViewMode>("symbols");
  const [treeSearch, setTreeSearch] = React.useState("");
  const [symbolFilter, setSymbolFilter] = React.useState<SymbolFilter>("all");
  const [collapsedCategories, setCollapsedCategories] = React.useState<Record<string, boolean>>({});

  // Middle IDE tab state
  const [tabs, setTabs] = React.useState<ReaderTab[]>([]);
  const [activeTabKey, setActiveTabKey] = React.useState<string | null>(null);
  const [pageSearch, setPageSearch] = React.useState("");
  const [activeMatchIdx, setActiveMatchIdx] = React.useState(0);
  const [wrapLines, setWrapLines] = React.useState(false);
  const [copiedContent, setCopiedContent] = React.useState(false);
  const [copiedSymbol, setCopiedSymbol] = React.useState(false);

  // Right inspector form state
  const [semanticName, setSemanticName] = React.useState("");
  const [comment, setComment] = React.useState("");
  const [reviewed, setReviewed] = React.useState(false);
  const [savingSymbol, setSavingSymbol] = React.useState(false);

  // Version inheritance state
  const inheritSources = React.useMemo(
    () => (siblingTargets ?? []).filter((item) => item.id !== project.id),
    [siblingTargets, project.id],
  );
  const [inheritFromId, setInheritFromId] = React.useState<string>("");
  const [inheriting, setInheriting] = React.useState(false);

  // Guard refs against stale async responses across project switches and tab close/reopen cycles
  const projectIdRef = React.useRef(project.id);
  projectIdRef.current = project.id;
  const treeReqIdRef = React.useRef(0);
  const tabInstanceSeqRef = React.useRef(0);
  const tabsRef = React.useRef<ReaderTab[]>(tabs);
  tabsRef.current = tabs;

  const loadTree = React.useCallback(async (targetId: string) => {
    const reqId = ++treeReqIdRef.current;
    setTreeLoading(true);
    setTreeError(null);
    try {
      const data = await getCodeTree(targetId);
      if (projectIdRef.current !== targetId || treeReqIdRef.current !== reqId) return;
      setTree(data);
    } catch (e) {
      if (projectIdRef.current !== targetId || treeReqIdRef.current !== reqId) return;
      setTreeError(e instanceof Error ? e.message : String(e));
    } finally {
      if (projectIdRef.current === targetId && treeReqIdRef.current === reqId) {
        setTreeLoading(false);
      }
    }
  }, []);

  // Reset reader state when switching projects
  React.useEffect(() => {
    tabInstanceSeqRef.current += 1;
    setTree(null);
    setTreeError(null);
    setTabs([]);
    setActiveTabKey(null);
    setTreeSearch("");
    setPageSearch("");
    setActiveMatchIdx(0);
    setSemanticName("");
    setComment("");
    setReviewed(false);
    void loadTree(project.id);
  }, [project.id, loadTree]);

  // Keep inherit source selection valid
  React.useEffect(() => {
    if (inheritSources.length === 0) {
      setInheritFromId("");
      return;
    }
    if (!inheritSources.some((item) => item.id === inheritFromId)) {
      setInheritFromId(inheritSources[0].id);
    }
  }, [inheritSources, inheritFromId]);

  const symbolMap = React.useMemo(() => {
    const map = new Map<string, RevlabCodeSymbolItem>();
    for (const sym of tree?.symbols ?? []) {
      map.set(sym.id, sym);
    }
    return map;
  }, [tree]);

  const fileMap = React.useMemo(() => {
    const map = new Map<string, RevlabCodeFileItem>();
    for (const file of tree?.files ?? []) {
      map.set(makeFileTabKey(file.kind, file.path), file);
    }
    return map;
  }, [tree]);

  const activeTab = React.useMemo(() => tabs.find((tab) => tab.key === activeTabKey) ?? null, [tabs, activeTabKey]);

  const activeSymbolItem = React.useMemo(() => {
    if (activeTab?.kind !== "symbol") return undefined;
    const nodeId = activeTab.content?.node_id ?? activeTab.nodeId;
    return nodeId ? symbolMap.get(nodeId) : undefined;
  }, [activeTab, symbolMap]);

  const activeFileItem = React.useMemo(() => {
    if (!activeTab || activeTab.kind === "symbol") return undefined;
    return fileMap.get(activeTab.key);
  }, [activeTab, fileMap]);

  // Fetch tab content into an existing tab entry with strict (targetId, tabKey, instanceId, requestVersion) guard
  const fetchTabContent = React.useCallback(
    async (tab: Pick<ReaderTab, "key" | "instanceId" | "kind" | "nodeId" | "path">) => {
      const targetId = project.id;
      const tabKey = tab.key;
      const instanceId = tab.instanceId;
      const requestVersion = ++tabInstanceSeqRef.current;
      setTabs((prev) =>
        prev.map((item) =>
          item.key === tabKey && item.instanceId === instanceId
            ? { ...item, loading: true, error: undefined, requestVersion }
            : item,
        ),
      );
      try {
        const res = await getCodeFile(targetId, {
          kind: tab.kind,
          nodeId: tab.nodeId,
          path: tab.path,
        });
        if (projectIdRef.current !== targetId) return;
        const resolvedTitle =
          tab.kind === "symbol"
            ? (present(res.mapping?.semantic_name) ?? present(res.title) ?? tab.nodeId ?? t("Symbol"))
            : (present(res.title) ?? tab.path ?? t("File"));
        setTabs((prev) =>
          prev.map((item) =>
            item.key === tabKey && item.instanceId === instanceId && item.requestVersion === requestVersion
              ? {
                  ...item,
                  title: resolvedTitle,
                  loading: false,
                  error: undefined,
                  content: res,
                }
              : item,
          ),
        );
      } catch (e) {
        if (projectIdRef.current !== targetId) return;
        const msg = e instanceof Error ? e.message : String(e);
        setTabs((prev) =>
          prev.map((item) =>
            item.key === tabKey && item.instanceId === instanceId && item.requestVersion === requestVersion
              ? { ...item, loading: false, error: msg }
              : item,
          ),
        );
      }
    },
    [project.id],
  );

  const openSymbolTab = React.useCallback(
    (nodeId: string, fallbackTitle?: string) => {
      const key = makeSymbolTabKey(nodeId);
      const existing = tabsRef.current.find((t) => t.key === key);
      if (existing) {
        setActiveTabKey(key);
        if (existing.error && !existing.loading) {
          void fetchTabContent(existing);
        }
        return;
      }
      const sym = symbolMap.get(nodeId);
      const title = present(sym?.semantic_name) ?? present(sym?.original_name) ?? present(fallbackTitle) ?? nodeId;
      const nextTab: ReaderTab = {
        key,
        instanceId: ++tabInstanceSeqRef.current,
        kind: "symbol",
        nodeId,
        title,
        loading: true,
      };
      tabsRef.current = [...tabsRef.current, nextTab];
      setTabs((prev) => (prev.some((item) => item.key === key) ? prev : [...prev, nextTab]));
      setActiveTabKey(key);
      void fetchTabContent(nextTab);
    },
    [fetchTabContent, symbolMap],
  );

  const openFileTab = React.useCallback(
    (file: RevlabCodeFileItem) => {
      const key = makeFileTabKey(file.kind, file.path);
      const existing = tabsRef.current.find((t) => t.key === key);
      if (existing) {
        setActiveTabKey(key);
        if (existing.error && !existing.loading) {
          void fetchTabContent(existing);
        }
        return;
      }
      const nextTab: ReaderTab = {
        key,
        instanceId: ++tabInstanceSeqRef.current,
        kind: file.kind,
        path: file.path,
        title: file.name || file.path,
        loading: true,
      };
      tabsRef.current = [...tabsRef.current, nextTab];
      setTabs((prev) => (prev.some((item) => item.key === key) ? prev : [...prev, nextTab]));
      setActiveTabKey(key);
      void fetchTabContent(nextTab);
    },
    [fetchTabContent],
  );

  const closeTab = React.useCallback(
    (key: string) => {
      const current = tabsRef.current;
      const idx = current.findIndex((t) => t.key === key);
      if (idx === -1) return;
      const next = current.filter((t) => t.key !== key);
      tabsRef.current = next;
      setTabs(next);
      if (activeTabKey === key) {
        const fallback = next[idx] ?? next[idx - 1] ?? null;
        setActiveTabKey(fallback ? fallback.key : null);
      }
    },
    [activeTabKey],
  );

  const closeOtherTabs = React.useCallback(() => {
    if (!activeTabKey) return;
    setTabs((prev) => prev.filter((t) => t.key === activeTabKey));
  }, [activeTabKey]);

  // Sync right-hand symbol edit form whenever the active symbol tab or its loaded mapping changes
  const activeMapping = activeTab?.kind === "symbol" ? activeTab.content?.mapping : undefined;
  const updatedAt = formatUpdatedAt(activeMapping?.updated_at);
  const activeMappingSyncKey = activeTab
    ? `${activeTab.key}::${activeMapping?.updated_at ?? ""}::${activeMapping?.semantic_name ?? ""}::${activeMapping?.comment ?? ""}::${activeMapping?.reviewed ?? ""}::${activeSymbolItem?.semantic_name ?? ""}::${activeSymbolItem?.comment ?? ""}::${activeSymbolItem?.reviewed ?? ""}`
    : "";

  // biome-ignore lint/correctness/useExhaustiveDependencies: sync form only when selected symbol or its persisted mapping updates
  React.useEffect(() => {
    if (activeTab?.kind !== "symbol") {
      setSemanticName("");
      setComment("");
      setReviewed(false);
      return;
    }
    setSemanticName(activeMapping?.semantic_name ?? activeSymbolItem?.semantic_name ?? "");
    setComment(activeMapping?.comment ?? activeSymbolItem?.comment ?? "");
    setReviewed(activeMapping?.reviewed ?? activeSymbolItem?.reviewed ?? false);
  }, [activeMappingSyncKey]);

  // Reset in-page search index when switching tabs or editing query
  // biome-ignore lint/correctness/useExhaustiveDependencies: reset match cursor on tab or query change
  React.useEffect(() => {
    setActiveMatchIdx(0);
  }, [activeTabKey, pageSearch]);

  // Filtered symbols
  const filteredSymbols = React.useMemo(() => {
    const list = tree?.symbols ?? [];
    const q = treeSearch.trim().toLowerCase();
    return list.filter((sym) => {
      if (symbolFilter === "pseudocode" && !sym.has_pseudocode) return false;
      if (symbolFilter === "reviewed" && !sym.reviewed) return false;
      if (symbolFilter === "unreviewed" && sym.reviewed) return false;
      if (!q) return true;
      const hay = [
        sym.original_name,
        sym.semantic_name,
        sym.pkg,
        sym.addr,
        sym.comment,
        sym.lang,
        sym.layer,
        sym.behavior,
      ]
        .filter(Boolean)
        .join("\n")
        .toLowerCase();
      return hay.includes(q);
    });
  }, [tree, treeSearch, symbolFilter]);

  // Filtered & grouped files
  const groupedFiles = React.useMemo(() => {
    const list = tree?.files ?? [];
    const q = treeSearch.trim().toLowerCase();
    const matched = q
      ? list.filter((f) => {
          const catLabel = fileCategoryMeta(f.category).label;
          const kindLabel = f.kind === "archive" ? "归档 archive" : "工作区 workspace";
          return `${f.name}\n${f.path}\n${catLabel}\n${kindLabel}`.toLowerCase().includes(q);
        })
      : list;

    const byCat = new Map<string, RevlabCodeFileItem[]>();
    for (const f of matched) {
      const key = f.category?.trim() || "other";
      const arr = byCat.get(key);
      if (arr) arr.push(f);
      else byCat.set(key, [f]);
    }

    const groups: Array<{ category: FileCategory; items: RevlabCodeFileItem[] }> = [];
    const seen = new Set<string>();
    for (const cat of FILE_CATEGORY_ORDER) {
      const items = byCat.get(cat);
      if (items && items.length > 0) {
        groups.push({ category: cat, items });
        seen.add(cat);
      }
    }
    const extraCats = [...byCat.keys()].filter((c) => !seen.has(c)).sort((a, b) => a.localeCompare(b));
    for (const cat of extraCats) {
      const items = byCat.get(cat);
      if (items && items.length > 0) {
        groups.push({ category: cat, items });
      }
    }
    return groups;
  }, [tree, treeSearch]);

  // Code lines & in-page search matches for active tab
  const codeLines = React.useMemo<LineEntry[]>(() => {
    const raw = activeTab?.content?.content;
    if (typeof raw !== "string") return [];
    const split = raw.split("\n");
    return split.map((text, idx) => ({ lineNo: idx + 1, text }));
  }, [activeTab?.content?.content]);

  const searchResult = React.useMemo(() => {
    const needle = pageSearch.toLowerCase();
    const matches: SearchMatch[] = [];
    const byLine = new Map<number, SearchMatch[]>();
    let capped = false;
    if (!needle) {
      return { matches, byLine, capped };
    }
    for (const line of codeLines) {
      const lower = line.text.toLowerCase();
      let from = 0;
      while (from <= lower.length - needle.length) {
        const idx = lower.indexOf(needle, from);
        if (idx === -1) break;
        if (matches.length >= MAX_SEARCH_MATCHES) {
          capped = true;
          return { matches, byLine, capped };
        }
        const m: SearchMatch = {
          lineNo: line.lineNo,
          start: idx,
          end: idx + needle.length,
          globalIndex: matches.length,
        };
        matches.push(m);
        const arr = byLine.get(line.lineNo);
        if (arr) {
          arr.push(m);
        } else {
          byLine.set(line.lineNo, [m]);
        }
        from = idx + Math.max(1, needle.length);
      }
    }
    return { matches, byLine, capped };
  }, [codeLines, pageSearch]);

  const safeMatchIdx = searchResult.matches.length > 0 ? Math.min(activeMatchIdx, searchResult.matches.length - 1) : 0;
  const activeMatchLineNo = searchResult.matches.length > 0 ? searchResult.matches[safeMatchIdx]?.lineNo : undefined;

  const jumpMatch = (delta: number) => {
    const total = searchResult.matches.length;
    if (total === 0) return;
    setActiveMatchIdx((prev) => (prev + delta + total) % total);
  };

  // Copy helpers
  const handleCopyContent = async () => {
    const text = activeTab?.content?.content ?? "";
    if (!text) return;
    const ok = await copyText(text);
    if (ok) {
      setCopiedContent(true);
      toast.success(t("Full text copied to the clipboard"));
      window.setTimeout(() => setCopiedContent(false), 1800);
    } else {
      toast.error(t("Copy failed. Check clipboard permissions."));
    }
  };

  const handleCopyPath = async (path: string) => {
    const ok = await copyText(path);
    if (ok) {
      toast.success(t("File path copied"));
    } else {
      toast.error(t("Failed to copy file path"));
    }
  };

  const handleCopyOriginalSymbol = async (orig: string) => {
    const ok = await copyText(orig);
    if (ok) {
      setCopiedSymbol(true);
      toast.success(t("Original symbol name copied"));
      window.setTimeout(() => setCopiedSymbol(false), 1800);
    } else {
      toast.error(t("Failed to copy original symbol name"));
    }
  };

  // Cite to research note
  const handleCiteActive = () => {
    if (!onCiteToResearch || !activeTab) return;
    if (activeTab.kind === "symbol") {
      const nodeId = activeTab.content?.node_id ?? activeTab.nodeId ?? "";
      const orig =
        present(activeTab.content?.mapping?.original_name) ??
        present(activeSymbolItem?.original_name) ??
        present(activeTab.content?.title) ??
        nodeId;
      const addr = present(activeSymbolItem?.addr);
      const citation = addr ? `${orig} (${addr})` : orig;
      const sem = present(semanticName) ?? present(activeTab.content?.mapping?.semantic_name);
      const note = present(comment) ?? present(activeTab.content?.mapping?.comment);
      const summaryParts = [sem, note].filter(Boolean);
      onCiteToResearch(citation, summaryParts.length > 0 ? summaryParts.join(" · ") : undefined);
      return;
    }
    const path = activeTab.path ?? activeTab.content?.path ?? activeTab.title;
    const kindPrefix = activeTab.kind === "archive" ? "archive" : "workspace";
    const citation = `${kindPrefix}:${path}`;
    const sizeLabel = formatBytes(activeTab.content?.size ?? activeFileItem?.size);
    const langLabel = present(activeTab.content?.language);
    const summary = langLabel ? `${activeTab.title} (${langLabel}, ${sizeLabel})` : `${activeTab.title} (${sizeLabel})`;
    onCiteToResearch(citation, summary);
  };

  // Launch AI deep decompile for active symbol
  const handleLaunchDeepDecompile = () => {
    if (activeTab?.kind !== "symbol") return;
    const nodeId = activeTab.content?.node_id ?? activeTab.nodeId ?? "";
    if (!nodeId) return;
    const orig =
      present(activeTab.content?.mapping?.original_name) ??
      present(activeSymbolItem?.original_name) ??
      present(activeTab.content?.title) ??
      nodeId;
    const sem =
      present(semanticName) ??
      present(activeTab.content?.mapping?.semantic_name) ??
      present(activeSymbolItem?.semantic_name);
    const focusNode: CallGraphNode = {
      id: nodeId,
      label: orig,
      symbol: orig,
      package_name: activeSymbolItem?.pkg,
      address: activeSymbolItem?.addr,
      language: toCallGraphLang(activeSymbolItem?.lang ?? activeTab.content?.language),
      hit_count: activeSymbolItem?.hit_count ?? 0,
      pseudocode: activeTab.content?.content,
      semantic_name: sem,
      summary: present(comment) ?? present(activeTab.content?.mapping?.comment),
      layer: activeSymbolItem?.layer as CallGraphLayer | undefined,
      behavior: activeSymbolItem?.behavior as CallGraphBehavior | undefined,
    };
    onLaunchTask({
      target: project,
      template: "native_deep",
      focusNode,
    });
  };

  // Save semantic symbol mapping
  const handleSaveSymbol = async () => {
    if (activeTab?.kind !== "symbol") return;
    const symbolId = activeTab.content?.node_id ?? activeTab.nodeId;
    if (!symbolId) return;
    const reqTargetId = project.id;
    const reqTabKey = activeTab.key;
    const reqTabInstanceId = activeTab.instanceId;
    const originalName =
      present(activeTab.content?.mapping?.original_name) ??
      present(activeSymbolItem?.original_name) ??
      present(activeTab.content?.title) ??
      symbolId;
    const trimmedSem = semanticName.trim();
    const trimmedComment = comment.trim();

    setSavingSymbol(true);
    try {
      const saved = await upsertSymbol(reqTargetId, {
        symbol_id: symbolId,
        original_name: originalName,
        semantic_name: trimmedSem,
        comment: trimmedComment,
        reviewed,
        source: "human",
      });
      if (projectIdRef.current !== reqTargetId) return;

      // Update left tree state immediately
      setTree((prev) => {
        if (!prev || prev.target_id !== reqTargetId) return prev;
        const nextSymbols = prev.symbols.map((item) =>
          item.id === symbolId
            ? {
                ...item,
                semantic_name: saved.semantic_name,
                comment: saved.comment,
                reviewed: saved.reviewed,
                mapping_source: saved.source,
              }
            : item,
        );
        return {
          ...prev,
          symbols: nextSymbols,
          stats: {
            ...prev.stats,
            reviewed_count: nextSymbols.filter((s) => s.reviewed).length,
          },
        };
      });

      // Update open tab title and mapping immediately (strict tabKey + instanceId guard)
      setTabs((prev) =>
        prev.map((tab) => {
          if (tab.key !== reqTabKey || tab.instanceId !== reqTabInstanceId) return tab;
          return {
            ...tab,
            title: present(saved.semantic_name) ?? originalName,
            content: tab.content ? { ...tab.content, mapping: saved } : tab.content,
          };
        }),
      );

      onSymbolUpdated?.();
      toast.success(t("Symbol mapping saved and synced to the call graph"));
    } catch (e) {
      if (projectIdRef.current === reqTargetId) {
        toast.error(t("Failed to save symbol mapping: {error}", { error: e instanceof Error ? e.message : String(e) }));
      }
    } finally {
      if (projectIdRef.current === reqTargetId) {
        setSavingSymbol(false);
      }
    }
  };

  // Inherit symbol mappings from a sibling target
  const handleInheritSymbols = async () => {
    if (!inheritFromId) return;
    const reqTargetId = project.id;
    setInheriting(true);
    try {
      const res = await inheritSymbols(reqTargetId, inheritFromId);
      if (projectIdRef.current !== reqTargetId) return;
      toast.success(
        t("Inherited: {count} · Manually reviewed mappings kept in this version: {kept}", {
          count: res.inherited,
          kept: res.skipped_reviewed,
        }),
      );
      await loadTree(reqTargetId);
      if (projectIdRef.current !== reqTargetId) return;
      const openSymbolTabs = tabsRef.current.filter((tab) => tab.kind === "symbol");
      if (openSymbolTabs.length > 0) {
        await Promise.allSettled(openSymbolTabs.map((tab) => fetchTabContent(tab)));
      }
      if (projectIdRef.current !== reqTargetId) return;
      onSymbolUpdated?.();
    } catch (e) {
      if (projectIdRef.current === reqTargetId) {
        toast.error(
          t("Failed to inherit symbol mappings: {error}", { error: e instanceof Error ? e.message : String(e) }),
        );
      }
    } finally {
      if (projectIdRef.current === reqTargetId) {
        setInheriting(false);
      }
    }
  };

  const stats = tree?.stats ?? {
    file_count: tree?.files.length ?? 0,
    symbol_count: tree?.symbols.length ?? 0,
    pseudocode_count: (tree?.symbols ?? []).filter((s) => s.has_pseudocode).length,
    reviewed_count: (tree?.symbols ?? []).filter((s) => s.reviewed).length,
  };

  const activeOriginalName =
    activeTab?.kind === "symbol"
      ? (present(activeTab.content?.mapping?.original_name) ??
        present(activeSymbolItem?.original_name) ??
        present(activeTab.content?.title) ??
        activeTab.nodeId ??
        "")
      : "";

  const activeCallers = activeTab?.content?.callers ?? [];
  const activeCallees = activeTab?.content?.callees ?? [];

  const persistedSem = activeMapping?.semantic_name ?? activeSymbolItem?.semantic_name ?? "";
  const persistedComment = activeMapping?.comment ?? activeSymbolItem?.comment ?? "";
  const persistedReviewed = activeMapping?.reviewed ?? activeSymbolItem?.reviewed ?? false;
  const isFormDirty =
    activeTab?.kind === "symbol" &&
    (semanticName !== persistedSem || comment !== persistedComment || reviewed !== persistedReviewed);

  const quickOpenSymbols = React.useMemo(() => {
    const syms = tree?.symbols ?? [];
    const withPseudo = syms.filter((s) => s.has_pseudocode);
    return (withPseudo.length > 0 ? withPseudo : syms).slice(0, 4);
  }, [tree]);

  const toggleCategory = (cat: FileCategory) => {
    setCollapsedCategories((prev) => ({ ...prev, [cat]: !prev[cat] }));
  };

  const symbolFilterItems: ReadonlyArray<{ id: SymbolFilter; label: string }> = [
    { id: "all", label: t("All") },
    { id: "pseudocode", label: t("With pseudocode") },
    { id: "reviewed", label: t("Manually reviewed") },
    { id: "unreviewed", label: t("Unreviewed") },
  ];

  return (
    <div className="flex min-w-0 flex-col gap-3">
      <div className="flex min-w-0 items-center justify-between gap-2">
        <span className="truncate text-xs text-muted-foreground">{activeTab?.title ?? targetLabel(project)}</span>
        <ReviewWorkbench
          scope={JSON.stringify(["reader", project.id, project.sha256])}
          initial={
            activeTab?.content &&
            !activeTab.loading &&
            !activeTab.error &&
            !activeTab.content.truncated &&
            !activeTab.content.is_binary &&
            !activeTab.content.is_synthetic
              ? { title: activeTab.path ?? activeTab.title, before: activeTab.content.content }
              : undefined
          }
        />
      </div>
      <CodeRecoveryPanel
        key={JSON.stringify([project.id, project.sha256, businessProjectId])}
        target={project.id}
        project={businessProjectId}
        tree={tree?.target_id === project.id ? tree : null}
        active={activeTab}
        onNode={onJumpToCallGraph}
      />
      {treeError && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-destructive/40 bg-destructive/5 px-3 py-2 text-destructive text-xs">
          <span className="min-w-0 break-all">
            {t("Failed to load code and symbol tree: {error}", { error: treeError })}
          </span>
          <Button size="sm" variant="outline" className="h-7 text-xs" onClick={() => void loadTree(project.id)}>
            {t("Retry")}
          </Button>
        </div>
      )}

      {/* Compact mode drawer toggles to open Symbol Tree or XRefs on demand without crushing editor width */}
      {compact && (
        <div className="flex min-w-0 flex-wrap items-center gap-1.5 rounded-lg border bg-muted/20 px-2.5 py-1.5">
          <Button size="xs" variant={showLeftTree ? "secondary" : "outline"} onClick={() => setShowLeftTree((v) => !v)}>
            <LayersIcon className="size-3" />
            {t("Symbols and files overview")} ({stats.symbol_count})
          </Button>
          <Button
            size="xs"
            variant={showRightInspector ? "secondary" : "outline"}
            onClick={() => setShowRightInspector((v) => !v)}
          >
            <Code2Icon className="size-3" />
            {t("Review panel")}
          </Button>
        </div>
      )}

      {/* Three-column IDE workspace (full mode) or single-column full-width reader with on-demand drawers (compact mode) */}
      <div
        className={cn(
          "min-w-0 gap-3",
          compact
            ? "flex flex-col"
            : "grid lg:h-[min(78vh,840px)] lg:min-h-[620px] lg:grid-cols-[288px_minmax(0,1fr)_312px] xl:grid-cols-[310px_minmax(0,1fr)_332px]",
        )}
      >
        {/* ======================== LEFT COLUMN: DUAL-VIEW TREE ======================== */}
        {(!compact || showLeftTree) && (
          <aside
            aria-label={t("Symbol and file tree")}
            className={cn(
              "flex min-w-0 flex-col overflow-hidden rounded-xl border bg-card",
              compact ? "max-h-[300px] min-h-[200px]" : "max-h-[520px] min-h-[380px] lg:max-h-none",
            )}
          >
            {/* Stats strip + refresh */}
            <div className="shrink-0 border-b bg-muted/20 p-2.5">
              <div className="mb-2 flex items-center justify-between gap-2">
                <div className="flex min-w-0 items-center gap-1.5">
                  <LayersIcon className="size-3.5 shrink-0 text-indigo-500" />
                  <span className="truncate font-semibold text-xs">{t("Symbols and files overview")}</span>
                </div>
                <Button
                  size="icon-xs"
                  variant="ghost"
                  disabled={treeLoading}
                  onClick={() => void loadTree(project.id)}
                  title={t("Refresh symbol and file tree")}
                  aria-label={t("Refresh symbol and file tree")}
                >
                  <RefreshCwIcon className={cn(treeLoading && "animate-spin")} />
                </Button>
              </div>
              <div className="grid grid-cols-4 gap-1.5">
                <div className="rounded-lg border bg-background/80 px-2 py-1 text-center">
                  <div className="font-mono font-semibold text-xs tabular-nums">{stats.file_count}</div>
                  <div className="text-[10px] text-muted-foreground">{t("Files")}</div>
                </div>
                <div className="rounded-lg border bg-background/80 px-2 py-1 text-center">
                  <div className="font-mono font-semibold text-xs tabular-nums">{stats.symbol_count}</div>
                  <div className="text-[10px] text-muted-foreground">{t("Symbols")}</div>
                </div>
                <div className="rounded-lg border bg-background/80 px-2 py-1 text-center">
                  <div className="font-mono font-semibold text-indigo-600 text-xs tabular-nums dark:text-indigo-400">
                    {stats.pseudocode_count}
                  </div>
                  <div className="text-[10px] text-muted-foreground">{t("Pseudocode")}</div>
                </div>
                <div className="rounded-lg border bg-background/80 px-2 py-1 text-center">
                  <div className="font-mono font-semibold text-emerald-600 text-xs tabular-nums dark:text-emerald-400">
                    {stats.reviewed_count}
                  </div>
                  <div className="text-[10px] text-muted-foreground">{t("Reviewed")}</div>
                </div>
              </div>
            </div>

            {/* View switcher + Search + Filter */}
            <div className="flex shrink-0 flex-col gap-2 border-b p-2.5">
              <div className="grid grid-cols-2 gap-1 rounded-lg bg-muted/60 p-0.5">
                <button
                  type="button"
                  onClick={() => setLeftView("symbols")}
                  className={cn(
                    "truncate rounded-md px-2 py-1 font-medium text-[11.5px] transition-colors",
                    leftView === "symbols"
                      ? "bg-background text-foreground shadow-xs"
                      : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  {t("Symbols ({count})", { count: stats.symbol_count })}
                </button>
                <button
                  type="button"
                  onClick={() => setLeftView("files")}
                  className={cn(
                    "truncate rounded-md px-2 py-1 font-medium text-[11.5px] transition-colors",
                    leftView === "files"
                      ? "bg-background text-foreground shadow-xs"
                      : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  {t("Archive and decompiled files ({count})", { count: stats.file_count })}
                </button>
              </div>

              <div className="relative">
                <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
                <Input
                  value={treeSearch}
                  onChange={(e) => setTreeSearch(e.target.value)}
                  placeholder={
                    leftView === "symbols"
                      ? t("Search symbol names, semantic names or addresses…")
                      : t("Search file names, paths or categories…")
                  }
                  className="h-7 pr-7 pl-8 text-xs"
                />
                {treeSearch && (
                  <button
                    type="button"
                    onClick={() => setTreeSearch("")}
                    aria-label={t("Clear search field")}
                    className="absolute top-1/2 right-2 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                  >
                    <XIcon className="size-3.5" />
                  </button>
                )}
              </div>

              {leftView === "symbols" && (
                <div className="flex flex-wrap gap-1">
                  {symbolFilterItems.map((flt) => {
                    const active = symbolFilter === flt.id;
                    return (
                      <button
                        key={flt.id}
                        type="button"
                        onClick={() => setSymbolFilter(flt.id)}
                        className={cn(
                          "rounded-md border px-2 py-0.5 text-[11px] transition-colors",
                          active
                            ? "border-primary/40 bg-primary/10 font-medium text-primary"
                            : "border-transparent bg-muted/50 text-muted-foreground hover:bg-muted hover:text-foreground",
                        )}
                      >
                        {flt.label}
                      </button>
                    );
                  })}
                </div>
              )}
            </div>

            {/* Scrollable tree body */}
            <div className="min-h-0 flex-1 overflow-y-auto p-1.5">
              {(() => {
                if (treeLoading && !tree) {
                  return (
                    <div className="flex h-40 items-center justify-center gap-2 text-muted-foreground text-xs">
                      <Loader2Icon className="size-4 animate-spin" />
                      {t("Loading code and symbol index…")}
                    </div>
                  );
                }
                if (leftView === "symbols") {
                  if (filteredSymbols.length === 0) {
                    return (
                      <div className="flex flex-col items-center gap-2 px-3 py-10 text-center">
                        <Code2Icon className="size-6 text-muted-foreground/50" />
                        <p className="text-muted-foreground text-xs leading-relaxed">
                          {(tree?.symbols.length ?? 0) === 0
                            ? t(
                                "No symbols for this sample yet. Run static analysis in the call graph or start an AI decompilation task.",
                              )
                            : t("No symbols match the current search or filters.")}
                        </p>
                        {(treeSearch || symbolFilter !== "all") && (
                          <Button
                            size="xs"
                            variant="outline"
                            onClick={() => {
                              setTreeSearch("");
                              setSymbolFilter("all");
                            }}
                          >
                            {t("Reset filters")}
                          </Button>
                        )}
                      </div>
                    );
                  }
                  return (
                    <ul className="flex flex-col gap-1">
                      {filteredSymbols.map((sym) => {
                        const tabKey = makeSymbolTabKey(sym.id);
                        const isActive = activeTabKey === tabKey;
                        const sem = present(sym.semantic_name);
                        const layerInfo = layerBadgeInfo(sym.layer);
                        const behaviorInfo = behaviorBadgeInfo(sym.behavior);
                        return (
                          <li key={sym.id} className="min-w-0">
                            <button
                              type="button"
                              onClick={() => {
                                openSymbolTab(sym.id, sem ?? sym.original_name);
                                if (compact) setShowLeftTree(false);
                              }}
                              className={cn(
                                "flex w-full min-w-0 flex-col gap-1 rounded-lg border px-2.5 py-2 text-left transition-colors",
                                isActive
                                  ? "border-primary/40 bg-primary/10"
                                  : "border-transparent hover:border-border/70 hover:bg-muted/50",
                              )}
                            >
                              <div className="flex min-w-0 items-start justify-between gap-1.5">
                                <div className="min-w-0 flex-1">
                                  {sem ? (
                                    <>
                                      <div className="truncate font-medium text-foreground text-xs" title={sem}>
                                        {sem}
                                      </div>
                                      <div
                                        className="truncate font-mono text-[10.5px] text-muted-foreground"
                                        title={sym.original_name}
                                      >
                                        {sym.original_name}
                                      </div>
                                    </>
                                  ) : (
                                    <div
                                      className="truncate font-medium font-mono text-[11.5px] text-foreground"
                                      title={sym.original_name}
                                    >
                                      {sym.original_name}
                                    </div>
                                  )}
                                </div>
                                {sym.reviewed && (
                                  <span
                                    title={t("Manually reviewed")}
                                    className="mt-0.5 shrink-0 text-emerald-600 dark:text-emerald-400"
                                  >
                                    <CheckCircle2Icon className="size-3.5" />
                                  </span>
                                )}
                              </div>

                              <div className="flex min-w-0 flex-wrap items-center gap-1">
                                {layerInfo && (
                                  <span
                                    className={cn(
                                      "inline-flex h-4 items-center rounded border px-1 text-[10px] leading-none",
                                      layerInfo.chip,
                                    )}
                                  >
                                    {layerInfo.label}
                                  </span>
                                )}
                                {behaviorInfo && (
                                  <span
                                    className={cn(
                                      "inline-flex h-4 items-center rounded border px-1 text-[10px] leading-none",
                                      behaviorInfo.chip,
                                    )}
                                  >
                                    {behaviorInfo.label}
                                  </span>
                                )}
                                {sym.has_pseudocode && (
                                  <span className="inline-flex h-4 items-center rounded border border-indigo-500/30 bg-indigo-500/10 px-1 text-[10px] text-indigo-700 leading-none dark:text-indigo-300">
                                    {t("Pseudocode")}
                                  </span>
                                )}
                                {present(sym.addr) && (
                                  <span
                                    className="max-w-full truncate font-mono text-[10px] text-muted-foreground"
                                    title={sym.addr}
                                  >
                                    {sym.addr}
                                  </span>
                                )}
                              </div>
                            </button>
                          </li>
                        );
                      })}
                    </ul>
                  );
                }
                if (groupedFiles.length === 0) {
                  return (
                    <div className="flex flex-col items-center gap-2 px-3 py-10 text-center">
                      <FolderArchiveIcon className="size-6 text-muted-foreground/50" />
                      <p className="text-muted-foreground text-xs leading-relaxed">
                        {(tree?.files.length ?? 0) === 0
                          ? t("No archive or decompiled files are available for this sample.")
                          : t("No files match this keyword.")}
                      </p>
                      {treeSearch && (
                        <Button size="xs" variant="outline" onClick={() => setTreeSearch("")}>
                          {t("Clear search field")}
                        </Button>
                      )}
                    </div>
                  );
                }
                return (
                  <div className="flex flex-col gap-1.5">
                    {tree?.files_truncated && (
                      <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-2.5 py-1.5 text-[11px] text-amber-800 dark:text-amber-200">
                        {t("Only the first indexed files are shown. Search by keyword to narrow the list.")}
                      </div>
                    )}
                    {groupedFiles.map((group) => {
                      const meta = fileCategoryMeta(group.category);
                      const CatIcon = meta.icon;
                      const collapsed = Boolean(collapsedCategories[group.category]);
                      return (
                        <div key={group.category} className="flex flex-col gap-0.5">
                          <button
                            type="button"
                            onClick={() => toggleCategory(group.category)}
                            className="flex w-full items-center gap-1.5 rounded-md px-2 py-1 text-left font-medium text-[11px] text-muted-foreground hover:bg-muted/60 hover:text-foreground"
                          >
                            {collapsed ? (
                              <ChevronRightIcon className="size-3.5 shrink-0" />
                            ) : (
                              <ChevronDownIcon className="size-3.5 shrink-0" />
                            )}
                            <CatIcon className={cn("size-3.5 shrink-0", meta.tone)} />
                            <span className="min-w-0 flex-1 truncate">{meta.label}</span>
                            <span className="shrink-0 font-mono text-[10px]">{group.items.length}</span>
                          </button>

                          {!collapsed && (
                            <ul className="flex flex-col gap-0.5 pl-2">
                              {group.items.map((file) => {
                                const key = makeFileTabKey(file.kind, file.path);
                                const isActive = activeTabKey === key;
                                const dir = parentDir(file.path, file.name);
                                return (
                                  <li key={key} className="min-w-0">
                                    <button
                                      type="button"
                                      onClick={() => {
                                        openFileTab(file);
                                        if (compact) setShowLeftTree(false);
                                      }}
                                      title={file.path}
                                      className={cn(
                                        "flex w-full min-w-0 items-start gap-2 rounded-lg border px-2 py-1.5 text-left transition-colors",
                                        isActive
                                          ? "border-primary/40 bg-primary/10"
                                          : "border-transparent hover:border-border/70 hover:bg-muted/50",
                                      )}
                                    >
                                      <FileIcon className={cn("mt-0.5 size-3.5 shrink-0", meta.tone)} />
                                      <div className="min-w-0 flex-1">
                                        <div className="truncate font-medium text-foreground text-xs">{file.name}</div>
                                        {dir && (
                                          <div className="truncate font-mono text-[10px] text-muted-foreground">
                                            {dir}
                                          </div>
                                        )}
                                        <div className="mt-1 flex items-center gap-1.5">
                                          <span
                                            className={cn(
                                              "inline-flex h-4 items-center rounded border px-1 text-[9.5px] leading-none",
                                              file.kind === "archive"
                                                ? "border-amber-500/30 bg-amber-500/10 text-amber-700 dark:text-amber-300"
                                                : "border-sky-500/30 bg-sky-500/10 text-sky-700 dark:text-sky-300",
                                            )}
                                          >
                                            {file.kind === "archive" ? t("Archive") : t("Sample workspace")}
                                          </span>
                                          <span className="font-mono text-[10px] text-muted-foreground tabular-nums">
                                            {formatBytes(file.size)}
                                          </span>
                                        </div>
                                      </div>
                                    </button>
                                  </li>
                                );
                              })}
                            </ul>
                          )}
                        </div>
                      );
                    })}
                  </div>
                );
              })()}
            </div>
          </aside>
        )}

        {/* ======================== MIDDLE COLUMN: IDE MULTI-TAB READER ======================== */}
        <section
          aria-label={t("Code and decompilation reader")}
          className={cn(
            "flex min-w-0 flex-col overflow-hidden rounded-xl border bg-card",
            compact ? "min-h-[420px] flex-1" : "max-h-[680px] min-h-[460px] lg:max-h-none",
          )}
        >
          {/* Tab Strip */}
          <div className="flex h-10 shrink-0 items-center border-b bg-muted/25">
            <div className="flex min-w-0 flex-1 items-center overflow-x-auto px-1">
              {tabs.length === 0 ? (
                <span className="px-2.5 text-muted-foreground text-xs">{t("No open tabs")}</span>
              ) : (
                tabs.map((tab) => {
                  const active = tab.key === activeTabKey;
                  const symReviewed =
                    tab.kind === "symbol" &&
                    Boolean(
                      tab.content?.mapping?.reviewed ?? (tab.nodeId ? symbolMap.get(tab.nodeId)?.reviewed : false),
                    );
                  const TabIcon = tabIconForKind(tab.kind);
                  return (
                    <div
                      key={tab.key}
                      className={cn(
                        "group flex h-8 max-w-[210px] shrink-0 items-center gap-1 rounded-t-lg border-x border-t px-2 text-xs transition-colors",
                        active
                          ? "border-border bg-card font-medium text-foreground"
                          : "border-transparent text-muted-foreground hover:bg-muted/60 hover:text-foreground",
                      )}
                    >
                      <button
                        type="button"
                        onClick={() => setActiveTabKey(tab.key)}
                        title={tab.path ?? tab.content?.mapping?.original_name ?? tab.title}
                        className="flex min-w-0 flex-1 items-center gap-1.5 text-left"
                      >
                        <TabIcon className="size-3.5 shrink-0 text-muted-foreground" />
                        <span className="truncate">{tab.title}</span>
                        {symReviewed && (
                          <span
                            title={t("Manually reviewed")}
                            className="size-1.5 shrink-0 rounded-full bg-emerald-500"
                          />
                        )}
                      </button>
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          closeTab(tab.key);
                        }}
                        aria-label={t("Close {title}", { title: tab.title })}
                        title={t("Close tab")}
                        className="rounded p-0.5 text-muted-foreground/70 hover:bg-muted hover:text-foreground"
                      >
                        <XIcon className="size-3" />
                      </button>
                    </div>
                  );
                })
              )}
            </div>
            {tabs.length > 1 && activeTabKey && (
              <div className="shrink-0 border-l px-1.5">
                <Button
                  size="xs"
                  variant="ghost"
                  onClick={closeOtherTabs}
                  className="text-[11px] text-muted-foreground"
                >
                  {t("Close other tabs")}
                </Button>
              </div>
            )}
          </div>

          {/* Active Tab Action & Search Toolbars */}
          {activeTab ? (
            <>
              <div className="flex shrink-0 flex-col gap-2 border-b bg-muted/15 px-3 py-2">
                {/* Row 1: Title/metadata + Quick Actions */}
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex min-w-0 flex-1 flex-wrap items-center gap-1.5">
                    <span
                      className="max-w-full truncate font-medium font-mono text-xs"
                      title={activeTab.path ?? activeOriginalName ?? activeTab.title}
                    >
                      {activeTab.kind === "symbol"
                        ? activeOriginalName || activeTab.title
                        : activeTab.path || activeTab.title}
                    </span>
                    {present(activeTab.content?.language) && (
                      <Badge variant="outline" className="h-4 px-1.5 font-mono text-[10px]">
                        {activeTab.content?.language}
                      </Badge>
                    )}
                    {activeTab.kind !== "symbol" && (
                      <Badge variant="secondary" className="h-4 px-1.5 text-[10px]">
                        {activeTab.kind === "archive" ? t("File in archive") : t("Workspace file")}
                      </Badge>
                    )}
                    {activeTab.content?.is_synthetic && (
                      <Badge
                        variant="outline"
                        className="h-4 border-indigo-500/30 bg-indigo-500/10 px-1.5 text-[10px] text-indigo-700 dark:text-indigo-300"
                      >
                        {t("Synthesized view")}
                      </Badge>
                    )}
                    {activeTab.content?.truncated && (
                      <Badge
                        variant="outline"
                        className="h-4 border-amber-500/30 bg-amber-500/10 px-1.5 text-[10px] text-amber-700 dark:text-amber-300"
                      >
                        {t("Content truncated")}
                      </Badge>
                    )}
                  </div>

                  <div className="flex shrink-0 flex-wrap items-center gap-1.5">
                    {activeTab.kind === "symbol" ? (
                      <>
                        <Button
                          size="xs"
                          variant="outline"
                          onClick={() => onJumpToCallGraph(activeTab.content?.node_id ?? activeTab.nodeId)}
                        >
                          <CrosshairIcon />
                          {t("Locate in call graph")}
                        </Button>
                        {onCiteToResearch && (
                          <Button size="xs" variant="outline" onClick={handleCiteActive}>
                            <QuoteIcon />
                            {t("Cite in research notes")}
                          </Button>
                        )}
                        <Button size="xs" variant="default" onClick={handleLaunchDeepDecompile}>
                          <SparklesIcon />
                          {t("In-depth AI decompilation")}
                        </Button>
                      </>
                    ) : (
                      <>
                        <Button
                          size="xs"
                          variant="outline"
                          onClick={() => void handleCopyPath(activeTab.path ?? activeTab.title)}
                        >
                          <CopyIcon />
                          {t("Copy path")}
                        </Button>
                        {onCiteToResearch && (
                          <Button size="xs" variant="outline" onClick={handleCiteActive}>
                            <QuoteIcon />
                            {t("Cite in research notes")}
                          </Button>
                        )}
                      </>
                    )}
                  </div>
                </div>

                {/* Row 2: In-page search + code actions */}
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex min-w-0 flex-1 items-center gap-1.5">
                    <div className="relative w-full max-w-[260px]">
                      <SearchIcon className="pointer-events-none absolute top-1/2 left-2 size-3 -translate-y-1/2 text-muted-foreground" />
                      <Input
                        value={pageSearch}
                        onChange={(e) => setPageSearch(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter") {
                            e.preventDefault();
                            jumpMatch(e.shiftKey ? -1 : 1);
                          }
                        }}
                        placeholder={t("Find in page…")}
                        className="h-7 pr-6 pl-7 text-xs"
                      />
                      {pageSearch && (
                        <button
                          type="button"
                          onClick={() => setPageSearch("")}
                          aria-label={t("Clear in-page search")}
                          className="absolute top-1/2 right-1.5 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                        >
                          <XIcon className="size-3" />
                        </button>
                      )}
                    </div>
                    {pageSearch && (
                      <div className="flex shrink-0 items-center gap-1">
                        <span className="font-mono text-[11px] text-muted-foreground tabular-nums">
                          {searchResult.matches.length === 0
                            ? t("0 matches")
                            : `${safeMatchIdx + 1}/${searchResult.matches.length}${searchResult.capped ? "+" : ""}`}
                        </span>
                        <Button
                          size="icon-xs"
                          variant="ghost"
                          disabled={searchResult.matches.length === 0}
                          onClick={() => jumpMatch(-1)}
                          title={t("Previous match")}
                          aria-label={t("Previous match")}
                        >
                          <ChevronUpIcon />
                        </Button>
                        <Button
                          size="icon-xs"
                          variant="ghost"
                          disabled={searchResult.matches.length === 0}
                          onClick={() => jumpMatch(1)}
                          title={t("Next match")}
                          aria-label={t("Next match")}
                        >
                          <ChevronDownIcon />
                        </Button>
                      </div>
                    )}
                  </div>

                  <div className="flex shrink-0 items-center gap-1">
                    <span className="mr-1 hidden font-mono text-[11px] text-muted-foreground sm:inline">
                      {t("{count} lines", { count: codeLines.length })}
                    </span>
                    <Button
                      size="xs"
                      variant={wrapLines ? "secondary" : "ghost"}
                      onClick={() => setWrapLines((w) => !w)}
                      title={t("Toggle word wrap")}
                    >
                      <WrapTextIcon />
                      {t("Wrap lines")}
                    </Button>
                    <Button
                      size="icon-xs"
                      variant="ghost"
                      disabled={activeTab.loading}
                      onClick={() => void fetchTabContent(activeTab)}
                      title={t("Reload content")}
                      aria-label={t("Reload content")}
                    >
                      <RefreshCwIcon className={cn(activeTab.loading && "animate-spin")} />
                    </Button>
                    <Button
                      size="xs"
                      variant="outline"
                      disabled={!activeTab.content?.content}
                      onClick={() => void handleCopyContent()}
                    >
                      {copiedContent ? <CheckIcon className="text-emerald-500" /> : <CopyIcon />}
                      {t("Copy full text")}
                    </Button>
                  </div>
                </div>
              </div>

              {/* Code / Pseudocode / Hex Viewer */}
              {(() => {
                if (activeTab.loading && !activeTab.content) {
                  return (
                    <div className="flex flex-1 items-center justify-center gap-2 text-muted-foreground text-xs">
                      <Loader2Icon className="size-4 animate-spin" />
                      {t("Loading code and decompilation results…")}
                    </div>
                  );
                }
                if (activeTab.error) {
                  return (
                    <div className="flex flex-1 flex-col items-center justify-center gap-3 p-6 text-center">
                      <p className="max-w-md break-all text-destructive text-xs">{activeTab.error}</p>
                      <Button size="sm" variant="outline" onClick={() => void fetchTabContent(activeTab)}>
                        {t("Reload")}
                      </Button>
                    </div>
                  );
                }
                if (!activeTab.content?.content) {
                  return (
                    <div className="flex flex-1 flex-col items-center justify-center gap-2 p-6 text-center text-muted-foreground text-xs">
                      <FileCode2Icon className="size-7 text-muted-foreground/50" />
                      <span>{t("No code or text to display for this item.")}</span>
                      {activeTab.kind === "symbol" && (
                        <Button size="xs" variant="outline" onClick={handleLaunchDeepDecompile}>
                          <SparklesIcon />
                          {t("Start in-depth AI decompilation")}
                        </Button>
                      )}
                    </div>
                  );
                }
                return (
                  <CodeContentViewer
                    lines={codeLines}
                    isBinary={Boolean(activeTab.content.is_binary)}
                    wrapLines={wrapLines}
                    searchQuery={pageSearch}
                    matchesByLine={searchResult.byLine}
                    activeMatchIndex={safeMatchIdx}
                    activeMatchLineNo={activeMatchLineNo}
                  />
                );
              })()}
            </>
          ) : (
            <div className="flex flex-1 flex-col items-center justify-center gap-4 p-6 text-center">
              <div className="rounded-2xl border bg-muted/30 p-3.5">
                <Code2Icon className="size-7 text-indigo-500" />
              </div>
              <div className="max-w-md space-y-1">
                <div className="font-semibold text-sm">{t("Tabbed code and decompilation reader")}</div>
                <p className="text-muted-foreground text-xs leading-relaxed">
                  {t(
                    "Select a symbol, archive file or decompiled file in the tree on the left to open it in a separate tab. View line numbers, highlight search results, follow cross-references and assign semantic names.",
                  )}
                </p>
              </div>
              {quickOpenSymbols.length > 0 && (
                <div className="flex max-w-lg flex-wrap items-center justify-center gap-1.5">
                  {quickOpenSymbols.map((sym) => {
                    const label = present(sym.semantic_name) ?? sym.original_name;
                    return (
                      <Button
                        key={sym.id}
                        size="xs"
                        variant="outline"
                        className="max-w-[220px]"
                        onClick={() => openSymbolTab(sym.id, label)}
                        title={sym.original_name}
                      >
                        <Code2Icon className="shrink-0" />
                        <span className="truncate">{label}</span>
                      </Button>
                    );
                  })}
                </div>
              )}
            </div>
          )}
        </section>

        {/* ======================== RIGHT COLUMN: SYMBOL REVIEW, XREFS & INHERIT ======================== */}
        {(!compact || showRightInspector) && (
          <aside
            aria-label={t("Symbol review and inheritance across versions")}
            className={cn(
              "flex min-w-0 flex-col overflow-hidden rounded-xl border bg-card",
              compact ? "max-h-[340px] min-h-[220px]" : "max-h-[640px] min-h-[380px] lg:max-h-none",
            )}
          >
            {/* Inspector Header */}
            <div className="flex h-10 shrink-0 items-center justify-between border-b bg-muted/20 px-3">
              <span className="truncate font-semibold text-xs">{inspectorHeading(activeTab)}</span>
              {activeTab?.kind === "symbol" && (
                <div className="flex shrink-0 items-center gap-1">
                  {(() => {
                    const srcInfo = sourceBadgeInfo(activeMapping?.source ?? activeSymbolItem?.mapping_source);
                    if (!srcInfo) return null;
                    return (
                      <span
                        className={cn(
                          "inline-flex h-4 items-center rounded border px-1.5 text-[10px] leading-none",
                          srcInfo.chip,
                        )}
                      >
                        {srcInfo.label}
                      </span>
                    );
                  })()}
                  {reviewed && (
                    <span className="inline-flex h-4 items-center gap-0.5 rounded border border-emerald-500/30 bg-emerald-500/15 px-1.5 text-[10px] text-emerald-700 leading-none dark:text-emerald-300">
                      <CheckCircle2Icon className="size-2.5" />
                      {t("Reviewed")}
                    </span>
                  )}
                </div>
              )}
            </div>

            {/* Scrollable Inspector Body */}
            <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto p-3">
              {(() => {
                if (activeTab?.kind === "symbol") {
                  return (
                    <>
                      {/* Original Symbol Name (Read-only) */}
                      <div className="flex flex-col gap-1.5">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-medium text-muted-foreground text-xs">
                            {t("Original symbol name (read-only)")}
                          </span>
                          <Button
                            size="xs"
                            variant="ghost"
                            disabled={!activeOriginalName}
                            onClick={() => void handleCopyOriginalSymbol(activeOriginalName)}
                            className="h-5 px-1.5 text-[11px]"
                          >
                            {copiedSymbol ? <CheckIcon className="text-emerald-500" /> : <CopyIcon />}
                            {t("Copy")}
                          </Button>
                        </div>
                        <div
                          className="select-all break-all rounded-lg border bg-muted/35 px-2.5 py-2 font-mono text-[11.5px] leading-snug"
                          title={activeOriginalName}
                        >
                          {activeOriginalName || "—"}
                        </div>
                        {(present(activeSymbolItem?.pkg) ??
                          present(activeSymbolItem?.addr) ??
                          present(activeSymbolItem?.lang)) && (
                          <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-muted-foreground">
                            {present(activeSymbolItem?.lang) && (
                              <Badge variant="outline" className="h-4 px-1.5 font-mono text-[10px]">
                                {activeSymbolItem?.lang}
                              </Badge>
                            )}
                            {present(activeSymbolItem?.addr) && (
                              <span className="font-mono text-[10.5px]">{activeSymbolItem?.addr}</span>
                            )}
                            {present(activeSymbolItem?.pkg) && (
                              <span className="min-w-0 truncate font-mono text-[10.5px]" title={activeSymbolItem?.pkg}>
                                {activeSymbolItem?.pkg}
                              </span>
                            )}
                          </div>
                        )}
                      </div>

                      {/* Semantic Rename & Review Form */}
                      <form
                        className="flex flex-col gap-2.5 rounded-xl border bg-muted/15 p-2.5"
                        onSubmit={(e) => {
                          e.preventDefault();
                          void handleSaveSymbol();
                        }}
                      >
                        <label htmlFor={`${uid}-sem-name`} className="flex flex-col gap-1 font-medium text-xs">
                          <span>{t("Semantic name in Chinese")}</span>
                          <Input
                            id={`${uid}-sem-name`}
                            value={semanticName}
                            onChange={(e) => setSemanticName(e.target.value)}
                            placeholder={t("e.g. Login request HMAC-SHA256 signature")}
                            className="h-8 bg-background text-xs"
                          />
                        </label>

                        <label htmlFor={`${uid}-comment`} className="flex flex-col gap-1 font-medium text-xs">
                          <span>{t("Analysis notes")}</span>
                          <Textarea
                            id={`${uid}-comment`}
                            value={comment}
                            onChange={(e) => setComment(e.target.value)}
                            rows={4}
                            placeholder={t(
                              "Document parameter meanings, algorithm logic, key origins or reverse engineering findings…",
                            )}
                            className="bg-background text-xs leading-relaxed"
                          />
                        </label>

                        <div className="flex items-start gap-2 rounded-lg border bg-background/70 px-2.5 py-2">
                          <Checkbox
                            id={`${uid}-reviewed`}
                            checked={reviewed}
                            onCheckedChange={(checked) => setReviewed(checked === true)}
                            className="mt-0.5"
                          />
                          <label
                            htmlFor={`${uid}-reviewed`}
                            className="cursor-pointer select-none text-[11.5px] leading-snug"
                          >
                            {t("Manually reviewed (protected from overwrites during inheritance)")}
                          </label>
                        </div>

                        <div className="flex flex-col gap-1.5 pt-0.5">
                          <Button type="submit" size="sm" disabled={savingSymbol} className="w-full">
                            {savingSymbol ? <Loader2Icon className="animate-spin" /> : <SaveIcon />}
                            {t("Save and sync to call graph")}
                          </Button>
                          <div className="flex items-center justify-between text-[10.5px] text-muted-foreground">
                            <span>{isFormDirty ? t("Unsaved edits") : t("Matches saved record")}</span>
                            {updatedAt && <span>{t("Updated at {time}", { time: updatedAt })}</span>}
                          </div>
                        </div>
                      </form>

                      {/* Cross-references: Callers & Callees */}
                      <div className="flex flex-col gap-3 border-t pt-3">
                        <XrefList
                          title={t("Calling functions")}
                          items={activeCallers}
                          direction="caller"
                          emptyText={t("No known callers")}
                          onOpenSymbol={(id, title) => openSymbolTab(id, title)}
                        />
                        <XrefList
                          title={t("Called functions")}
                          items={activeCallees}
                          direction="callee"
                          emptyText={t("No known callees")}
                          onOpenSymbol={(id, title) => openSymbolTab(id, title)}
                        />
                      </div>
                    </>
                  );
                }
                if (activeTab) {
                  return (
                    <div className="flex flex-col gap-3">
                      <div className="rounded-xl border bg-muted/20 p-3 text-xs">
                        <div className="mb-2 font-medium text-foreground">{t("Current file details")}</div>
                        <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-1.5 text-[11.5px]">
                          <dt className="text-muted-foreground">{t("Name")}</dt>
                          <dd className="truncate font-medium" title={activeTab.title}>
                            {activeTab.title}
                          </dd>
                          <dt className="text-muted-foreground">{t("Path")}</dt>
                          <dd className="break-all font-mono text-[11px]">{activeTab.path ?? "—"}</dd>
                          <dt className="text-muted-foreground">{t("Source")}</dt>
                          <dd>
                            {activeTab.kind === "archive"
                              ? t("File in archive (APK/IPA)")
                              : t("Decompiled workspace file")}
                          </dd>
                          {activeFileItem && (
                            <>
                              <dt className="text-muted-foreground">{t("Category")}</dt>
                              <dd>{FILE_CATEGORY_META[activeFileItem.category]?.label ?? activeFileItem.category}</dd>
                            </>
                          )}
                          <dt className="text-muted-foreground">{t("Language")}</dt>
                          <dd className="font-mono">{present(activeTab.content?.language) ?? "—"}</dd>
                          <dt className="text-muted-foreground">{t("Size")}</dt>
                          <dd className="font-mono">{formatBytes(activeTab.content?.size ?? activeFileItem?.size)}</dd>
                          <dt className="text-muted-foreground">{t("Format")}</dt>
                          <dd>
                            {activeTab.content?.is_binary ? t("Binary (read-only hex)") : t("Text / Source code")}
                          </dd>
                        </dl>
                      </div>
                      <p className="text-[11.5px] text-muted-foreground leading-relaxed">
                        {t(
                          "Open a function in Symbols on the left to assign a Chinese semantic name, confirm manual review and follow caller and callee cross-references here.",
                        )}
                      </p>
                    </div>
                  );
                }
                return (
                  <div className="flex flex-1 flex-col items-center justify-center gap-2 py-8 text-center">
                    <Code2Icon className="size-6 text-muted-foreground/50" />
                    <p className="max-w-[240px] text-muted-foreground text-xs leading-relaxed">
                      {t(
                        "Open a symbol on the left to view its read-only original name, add a Chinese semantic name and notes, mark it as manually reviewed and follow cross-references.",
                      )}
                    </p>
                  </div>
                );
              })()}
            </div>

            {/* Bottom Panel: Cross-version Symbol Inheritance (R08) */}
            {inheritSources.length > 0 && (
              <div className="shrink-0 border-t bg-muted/20 p-3">
                <div className="mb-1.5 flex items-center gap-1.5 font-semibold text-xs">
                  <GitMergeIcon className="size-3.5 text-indigo-500" />
                  <span>{t("Inherit symbol mappings from an older version")}</span>
                </div>
                <p className="mb-2 text-[11px] text-muted-foreground leading-snug">
                  {t(
                    "Transfer semantic names from the source sample to this version. Symbols marked as manually reviewed will not be overwritten.",
                  )}
                </p>
                <div className="flex flex-col gap-2">
                  <Select value={inheritFromId} onValueChange={setInheritFromId}>
                    <SelectTrigger size="sm" className="w-full bg-background text-xs">
                      <SelectValue placeholder={t("Choose source sample…")} />
                    </SelectTrigger>
                    <SelectContent>
                      {inheritSources.map((src) => (
                        <SelectItem key={src.id} value={src.id} className="text-xs">
                          <span className="truncate">{targetLabel(src)}</span>
                          <span className="ml-1 font-mono text-[10px] text-muted-foreground">
                            {src.kind} · {src.sha256.slice(0, 8)}
                          </span>
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  <Button
                    size="sm"
                    variant="secondary"
                    disabled={!inheritFromId || inheriting}
                    onClick={() => void handleInheritSymbols()}
                    className="w-full text-xs"
                  >
                    {inheriting ? <Loader2Icon className="animate-spin" /> : <GitMergeIcon />}
                    {t("Inherit symbol mappings")}
                  </Button>
                </div>
              </div>
            )}
          </aside>
        )}
      </div>
    </div>
  );
}
