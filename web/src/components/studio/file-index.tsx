"use client";

import * as React from "react";

import {
  AlertCircleIcon,
  CheckIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
  EyeIcon,
  FileIcon,
  FileTextIcon,
  FolderOpenIcon,
  FolderTreeIcon,
  QuoteIcon,
  SearchIcon,
  ShieldCheckIcon,
  Trash2Icon,
  XIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { cn } from "@/lib/utils";

import {
  buildFileIndexFromFiles,
  DEFAULT_RENDER_LIMIT,
  EMPTY_FILE_INDEX,
  type FileIndexData,
  formatByteSize,
  formatCompactDisambiguator,
  formatDisplayPath,
  type IndexedFileEntry,
  type LazyFileSource,
  MAX_EXPANDED_TYPE_CHIPS,
  MAX_PREVIEW_BYTES,
  MAX_VISIBLE_TYPE_CHIPS,
  queryFileIndex,
  readPlainTextPreview,
  resolveFileListKeyAction,
} from "./file-index-utils";

export interface FileIndexProps {
  projectId: string;
  onCite: (path: string) => void;
}

type PreviewState =
  | { status: "idle" }
  | { status: "loading"; entryId: string; name: string; relativePath: string }
  | {
      status: "ready";
      entryId: string;
      name: string;
      relativePath: string;
      content: string;
      byteLength: number;
      lineCount: number;
    }
  | {
      status: "error";
      entryId: string;
      name: string;
      relativePath: string;
      message: string;
    };

const DIRECTORY_INPUT_ATTRS = {
  webkitdirectory: "",
  directory: "",
} as React.InputHTMLAttributes<HTMLInputElement>;

function formatCount(value: number): string {
  return value.toLocaleString("zh-CN");
}

function FileRow({
  entry,
  rowIndex,
  isActiveRow,
  isPreviewActive,
  isRecentlyCited,
  rowRef,
  onActivateRow,
  onRowKeyDown,
  onPreview,
  onCite,
}: {
  entry: IndexedFileEntry;
  rowIndex: number;
  isActiveRow: boolean;
  isPreviewActive: boolean;
  isRecentlyCited: boolean;
  rowRef: (node: HTMLLIElement | null) => void;
  onActivateRow: (rowIndex: number) => void;
  onRowKeyDown: (event: React.KeyboardEvent<HTMLLIElement>, rowIndex: number, entry: IndexedFileEntry) => void;
  onPreview: (entry: IndexedFileEntry, rowIndex: number) => void;
  onCite: (entry: IndexedFileEntry, rowIndex: number) => void;
}) {
  const displayPath = formatDisplayPath(entry.relativePath);
  const displayDisambiguator = entry.sameNameCount > 1 ? formatCompactDisambiguator(entry.disambiguator) : "";
  const rowTabIndex = isActiveRow ? 0 : -1;

  return (
    <li
      ref={rowRef}
      data-slot="file-index-row"
      data-file-path={entry.relativePath}
      data-active={isActiveRow ? "true" : undefined}
      tabIndex={rowTabIndex}
      onFocus={() => onActivateRow(rowIndex)}
      onKeyDown={(event) => onRowKeyDown(event, rowIndex, entry)}
      className={cn(
        "flex items-start justify-between gap-2 px-3 py-2 text-sm transition-colors hover:bg-muted/50 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-inset",
        isPreviewActive && "bg-muted/70",
      )}
    >
      <div className="min-w-0 flex-1 space-y-1">
        <div className="flex min-w-0 flex-wrap items-center gap-1.5">
          {entry.canPreview ? (
            <FileTextIcon className="size-3.5 shrink-0 text-primary" aria-hidden="true" />
          ) : (
            <FileIcon className="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
          )}
          <span className="min-w-0 max-w-full truncate font-medium text-foreground" title={entry.relativePath}>
            {entry.name}
          </span>
          {entry.sameNameCount > 1 && (
            <Badge
              variant="secondary"
              data-slot="same-name-disambiguator"
              className="min-w-0 max-w-[240px] justify-start font-mono text-[11px]"
              title={`存在 ${entry.sameNameCount} 个同名文件，稳定路径区分：${entry.relativePath}`}
            >
              <span className="min-w-0 truncate">{displayDisambiguator}</span>
            </Badge>
          )}
          {entry.sameNameCount > 1 && (
            <span className="shrink-0 text-[11px] text-muted-foreground">同名 ×{entry.sameNameCount}</span>
          )}
          <Badge
            variant="outline"
            className="h-4 max-w-[140px] justify-start px-1.5 font-mono text-[10px] text-muted-foreground"
            title={entry.typeLabel}
          >
            <span className="min-w-0 truncate">{entry.typeLabel}</span>
          </Badge>
          {entry.previewBlockReason === "too-large" && (
            <span
              className="shrink-0 text-[11px] text-muted-foreground"
              title={`超过 ${formatByteSize(MAX_PREVIEW_BYTES)} 预览上限`}
            >
              &gt;{formatByteSize(MAX_PREVIEW_BYTES)}
            </span>
          )}
        </div>
        <div className="flex min-w-0 items-center gap-2 text-muted-foreground text-xs">
          <span className="min-w-0 flex-1 truncate font-mono" title={entry.relativePath}>
            {displayPath}
          </span>
          <span className="shrink-0 tabular-nums">{formatByteSize(entry.size)}</span>
        </div>
      </div>

      <div className="flex shrink-0 items-center gap-1 pt-0.5">
        {entry.canPreview && (
          <Button
            type="button"
            variant={isPreviewActive ? "secondary" : "ghost"}
            size="xs"
            tabIndex={rowTabIndex}
            aria-pressed={isPreviewActive}
            aria-label={`预览 ${entry.relativePath}`}
            onClick={() => onPreview(entry, rowIndex)}
            title="主动点击后按纯文本只读预览，不执行任何内容"
          >
            <EyeIcon className="size-3" />
            预览
          </Button>
        )}
        <Button
          type="button"
          data-slot="file-index-cite-button"
          variant={isRecentlyCited ? "secondary" : "outline"}
          size="xs"
          tabIndex={rowTabIndex}
          aria-label={isRecentlyCited ? `已引用 ${entry.relativePath}` : `引用 ${entry.relativePath}`}
          onClick={() => onCite(entry, rowIndex)}
          title={`引用相对路径：${entry.relativePath}`}
        >
          {isRecentlyCited ? <CheckIcon className="size-3" /> : <QuoteIcon className="size-3" />}
          {isRecentlyCited ? "已引用" : "引用"}
        </Button>
      </div>
    </li>
  );
}

function FileIndexPanel({ projectId, onCite }: FileIndexProps) {
  const [indexData, setIndexData] = React.useState<FileIndexData>(EMPTY_FILE_INDEX);
  const [query, setQuery] = React.useState("");
  const [selectedTypeKey, setSelectedTypeKey] = React.useState<string | null>(null);
  const [page, setPage] = React.useState(0);
  const [activeRowIndex, setActiveRowIndex] = React.useState(0);
  const [showAllTypes, setShowAllTypes] = React.useState(false);
  const [notice, setNotice] = React.useState<string | null>(null);
  const [preview, setPreview] = React.useState<PreviewState>({ status: "idle" });
  const [recentlyCitedId, setRecentlyCitedId] = React.useState<string | null>(null);
  const [liveStatus, setLiveStatus] = React.useState("");

  const inputRef = React.useRef<HTMLInputElement | null>(null);
  const pickerButtonRef = React.useRef<HTMLButtonElement | null>(null);
  const searchInputRef = React.useRef<HTMLInputElement | null>(null);
  const listRef = React.useRef<HTMLUListElement | null>(null);
  const rowRefs = React.useRef<Array<HTMLLIElement | null>>([]);
  const sourcesRef = React.useRef<Map<string, LazyFileSource>>(new Map());
  const previewReqIdRef = React.useRef(0);
  const aliveRef = React.useRef(true);
  const citeTimerRef = React.useRef<ReturnType<typeof setTimeout> | null>(null);

  const clearCiteTimer = React.useCallback(() => {
    if (citeTimerRef.current !== null) {
      clearTimeout(citeTimerRef.current);
      citeTimerRef.current = null;
    }
  }, []);

  React.useEffect(() => {
    aliveRef.current = true;
    const input = inputRef.current;
    if (input) {
      // Ensure directory-picking property is set across browsers in addition to HTML attributes.
      (input as HTMLInputElement & { webkitdirectory?: boolean }).webkitdirectory = true;
    }
    return () => {
      aliveRef.current = false;
      previewReqIdRef.current += 1;
      sourcesRef.current.clear();
      sourcesRef.current = new Map();
      rowRefs.current = [];
      if (input) {
        input.value = "";
      }
      clearCiteTimer();
    };
  }, [clearCiteTimer]);

  const deferredQuery = React.useDeferredValue(query);

  const queryResult = React.useMemo(
    () =>
      queryFileIndex(indexData, {
        query: deferredQuery,
        typeKey: selectedTypeKey,
        offset: page * DEFAULT_RENDER_LIMIT,
        limit: DEFAULT_RENDER_LIMIT,
      }),
    [indexData, deferredQuery, selectedTypeKey, page],
  );

  const itemCount = queryResult.items.length;
  const safeActiveRowIndex = itemCount === 0 ? -1 : Math.min(activeRowIndex, itemCount - 1);

  const focusRow = React.useCallback((index: number) => {
    setActiveRowIndex(index);
    const node = rowRefs.current[index];
    if (node) {
      node.focus();
      if (typeof node.scrollIntoView === "function") {
        node.scrollIntoView({ block: "nearest" });
      }
    }
  }, []);

  const goToPage = React.useCallback((nextPage: number, focusListAfter = false) => {
    setPage(nextPage);
    setActiveRowIndex(0);
    if (listRef.current) {
      listRef.current.scrollTop = 0;
    }
    if (focusListAfter) {
      queueMicrotask(() => {
        if (!aliveRef.current) return;
        rowRefs.current[0]?.focus();
      });
    }
  }, []);

  const handleOpenPicker = React.useCallback(() => {
    inputRef.current?.click();
  }, []);

  const handleDirectoryChange = React.useCallback(
    (event: React.ChangeEvent<HTMLInputElement>) => {
      if (!aliveRef.current) return;
      const files = event.currentTarget.files;
      // Allow re-picking the same directory later.
      event.currentTarget.value = "";

      if (!files || files.length === 0) {
        setNotice("所选目录为空，未发现可索引的文件。");
        return;
      }

      const built = buildFileIndexFromFiles(files);
      previewReqIdRef.current += 1;
      clearCiteTimer();
      sourcesRef.current.clear();
      sourcesRef.current = built.sources;
      rowRefs.current = [];
      setIndexData(built.index);
      setQuery("");
      setSelectedTypeKey(null);
      setPage(0);
      setActiveRowIndex(0);
      setShowAllTypes(false);
      setNotice(null);
      setPreview({ status: "idle" });
      setRecentlyCitedId(null);
      setLiveStatus(`已索引 ${formatCount(built.index.totalCount)} 个本地文件。`);
    },
    [clearCiteTimer],
  );

  const handleClearIndex = React.useCallback(() => {
    previewReqIdRef.current += 1;
    sourcesRef.current.clear();
    sourcesRef.current = new Map();
    rowRefs.current = [];
    if (inputRef.current) {
      inputRef.current.value = "";
    }
    clearCiteTimer();
    setIndexData(EMPTY_FILE_INDEX);
    setQuery("");
    setSelectedTypeKey(null);
    setPage(0);
    setActiveRowIndex(0);
    setShowAllTypes(false);
    setNotice(null);
    setPreview({ status: "idle" });
    setRecentlyCitedId(null);
    setLiveStatus("已清空本地文件索引。");
    queueMicrotask(() => {
      if (aliveRef.current) {
        pickerButtonRef.current?.focus();
      }
    });
  }, [clearCiteTimer]);

  const handleQueryChange = React.useCallback((event: React.ChangeEvent<HTMLInputElement>) => {
    setQuery(event.target.value);
    setPage(0);
    setActiveRowIndex(0);
    if (listRef.current) {
      listRef.current.scrollTop = 0;
    }
  }, []);

  const handleClearQuery = React.useCallback(() => {
    setQuery("");
    setPage(0);
    setActiveRowIndex(0);
    if (listRef.current) {
      listRef.current.scrollTop = 0;
    }
    searchInputRef.current?.focus();
  }, []);

  const handleResetFilters = React.useCallback(() => {
    setQuery("");
    setSelectedTypeKey(null);
    setPage(0);
    setActiveRowIndex(0);
    if (listRef.current) {
      listRef.current.scrollTop = 0;
    }
    searchInputRef.current?.focus();
  }, []);

  const handleSelectType = React.useCallback((nextKey: string | null) => {
    setSelectedTypeKey((current) => (current === nextKey ? null : nextKey));
    setPage(0);
    setActiveRowIndex(0);
    if (listRef.current) {
      listRef.current.scrollTop = 0;
    }
  }, []);

  const handleCiteTarget = React.useCallback(
    (entryId: string, relativePath: string) => {
      if (!aliveRef.current) return;
      onCite(relativePath);
      setRecentlyCitedId(entryId);
      setLiveStatus(`已引用路径：${relativePath}`);
      clearCiteTimer();
      citeTimerRef.current = setTimeout(() => {
        if (aliveRef.current) {
          setRecentlyCitedId(null);
        }
      }, 1500);
    },
    [clearCiteTimer, onCite],
  );

  const handleCiteEntry = React.useCallback(
    (entry: IndexedFileEntry, rowIndex: number) => {
      setActiveRowIndex(rowIndex);
      handleCiteTarget(entry.id, entry.relativePath);
    },
    [handleCiteTarget],
  );

  const handlePreviewEntry = React.useCallback((entry: IndexedFileEntry, rowIndex: number) => {
    setActiveRowIndex(rowIndex);
    const reqId = previewReqIdRef.current + 1;
    previewReqIdRef.current = reqId;
    setPreview({
      status: "loading",
      entryId: entry.id,
      name: entry.name,
      relativePath: entry.relativePath,
    });

    const source = sourcesRef.current.get(entry.id);
    void readPlainTextPreview(entry, source).then((result) => {
      if (!aliveRef.current || previewReqIdRef.current !== reqId) return;
      if (result.ok) {
        setPreview({
          status: "ready",
          entryId: result.entryId,
          name: result.name,
          relativePath: result.relativePath,
          content: result.content,
          byteLength: result.byteLength,
          lineCount: result.lineCount,
        });
      } else {
        setPreview({
          status: "error",
          entryId: result.entryId,
          name: entry.name,
          relativePath: result.relativePath,
          message: result.message,
        });
      }
    });
  }, []);

  const handleClosePreview = React.useCallback(
    (restoreFocus = false) => {
      const closedEntryId = preview.status !== "idle" ? preview.entryId : null;
      previewReqIdRef.current += 1;
      setPreview({ status: "idle" });
      if (!restoreFocus) return;
      const targetIndex =
        closedEntryId !== null ? queryResult.items.findIndex((item) => item.id === closedEntryId) : -1;
      queueMicrotask(() => {
        if (!aliveRef.current) return;
        if (targetIndex >= 0) {
          focusRow(targetIndex);
        } else if (safeActiveRowIndex >= 0) {
          focusRow(safeActiveRowIndex);
        } else {
          searchInputRef.current?.focus();
        }
      });
    },
    [focusRow, preview, queryResult.items, safeActiveRowIndex],
  );

  const handleSearchKeyDown = React.useCallback(
    (event: React.KeyboardEvent<HTMLInputElement>) => {
      if (event.nativeEvent.isComposing) return;
      if (event.key === "Escape" && query.length > 0) {
        event.preventDefault();
        event.stopPropagation();
        setQuery("");
        setPage(0);
        setActiveRowIndex(0);
        return;
      }
      if (event.key === "ArrowDown" && itemCount > 0) {
        event.preventDefault();
        focusRow(safeActiveRowIndex >= 0 ? safeActiveRowIndex : 0);
      }
    },
    [focusRow, itemCount, query.length, safeActiveRowIndex],
  );

  const handleRowKeyDown = React.useCallback(
    (event: React.KeyboardEvent<HTMLLIElement>, rowIndex: number, entry: IndexedFileEntry) => {
      if (event.nativeEvent.isComposing) return;
      const navAction = resolveFileListKeyAction(event.key, rowIndex, itemCount);
      if (navAction) {
        if (navAction.preventDefault) event.preventDefault();
        focusRow(navAction.nextIndex);
        return;
      }

      if (event.key === "Enter" && event.target === event.currentTarget) {
        event.preventDefault();
        if (entry.canPreview) {
          handlePreviewEntry(entry, rowIndex);
        } else {
          const citeBtn = event.currentTarget.querySelector<HTMLButtonElement>('[data-slot="file-index-cite-button"]');
          citeBtn?.focus();
        }
      }
    },
    [focusRow, handlePreviewEntry, itemCount],
  );

  const handleSectionKeyDown = React.useCallback(
    (event: React.KeyboardEvent<HTMLElement>) => {
      if (event.nativeEvent.isComposing) return;
      if (event.key === "Escape" && preview.status !== "idle") {
        event.preventDefault();
        handleClosePreview(true);
      }
    },
    [handleClosePreview, preview.status],
  );

  const hasFiles = indexData.totalCount > 0;
  const hasActiveFilter = query.trim().length > 0 || selectedTypeKey !== null;
  const visibleTypeLimit = showAllTypes ? MAX_EXPANDED_TYPE_CHIPS : MAX_VISIBLE_TYPE_CHIPS;
  const baseVisibleTypes = indexData.typeCounts.slice(0, visibleTypeLimit);
  const selectedTypeMissingFromVisible =
    selectedTypeKey !== null && !baseVisibleTypes.some((item) => item.key === selectedTypeKey)
      ? indexData.typeCounts.find((item) => item.key === selectedTypeKey)
      : undefined;
  const visibleTypes = selectedTypeMissingFromVisible
    ? [...baseVisibleTypes, selectedTypeMissingFromVisible]
    : baseVisibleTypes;
  const hiddenTypeCount = Math.max(0, indexData.typeCounts.length - visibleTypes.length);

  const rangeStart = queryResult.totalMatches === 0 ? 0 : queryResult.offset + 1;
  const rangeEnd = queryResult.offset + queryResult.items.length;
  const currentPage = queryResult.page;
  const totalPages = queryResult.totalPages;
  const isPreviewRecentlyCited = preview.status !== "idle" && recentlyCitedId === preview.entryId;

  return (
    <section
      data-slot="file-index"
      data-project-id={projectId}
      aria-label="本地文件索引"
      onKeyDown={handleSectionKeyDown}
      className="flex min-w-0 flex-col gap-3 text-card-foreground"
    >
      <input
        ref={inputRef}
        type="file"
        multiple
        {...DIRECTORY_INPUT_ATTRS}
        tabIndex={-1}
        aria-hidden="true"
        onChange={handleDirectoryChange}
        className="sr-only"
      />
      <p role="status" aria-live="polite" className="sr-only">
        {liveStatus}
      </p>

      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2">
          <FolderTreeIcon className="size-4 shrink-0 text-primary" aria-hidden="true" />
          <h2 className="truncate font-medium text-foreground text-sm">本地文件索引</h2>
          <Badge variant="secondary" className="gap-1 font-normal text-[11px]">
            <ShieldCheckIcon className="size-3" aria-hidden="true" />
            仅本地元数据 · 不上传
          </Badge>
        </div>

        <div className="flex shrink-0 items-center gap-1.5">
          <Button ref={pickerButtonRef} type="button" variant="outline" size="sm" onClick={handleOpenPicker}>
            <FolderOpenIcon className="size-3.5" />
            {hasFiles ? "更换目录" : "选择目录"}
          </Button>
          {hasFiles && (
            <Button type="button" variant="ghost" size="sm" onClick={handleClearIndex}>
              <Trash2Icon className="size-3.5" />
              清空
            </Button>
          )}
        </div>
      </div>

      {notice && (
        <div
          role="status"
          className="flex items-center justify-between gap-2 rounded-lg border border-border bg-muted/40 px-3 py-2 text-muted-foreground text-xs"
        >
          <span>{notice}</span>
          <Button type="button" variant="ghost" size="icon-xs" onClick={() => setNotice(null)} aria-label="关闭提示">
            <XIcon className="size-3" />
          </Button>
        </div>
      )}

      {!hasFiles ? (
        <div className="flex flex-col items-center justify-center gap-2.5 rounded-lg border border-border border-dashed bg-muted/20 px-4 py-7 text-center">
          <FolderOpenIcon className="size-7 text-muted-foreground/70" aria-hidden="true" />
          <div className="space-y-1">
            <p className="font-medium text-foreground text-sm">尚未索引本地研究目录</p>
            <p className="max-w-md text-muted-foreground text-xs leading-relaxed">本地只读 · 文件不会上传</p>
            <p className="max-w-md text-muted-foreground text-xs leading-relaxed">
              预览范围：TXT、Markdown · ≤ {formatByteSize(MAX_PREVIEW_BYTES)}
            </p>
          </div>
          <Button type="button" size="sm" onClick={handleOpenPicker}>
            <FolderOpenIcon className="size-3.5" />
            选择本地目录
          </Button>
        </div>
      ) : (
        <div className="flex min-w-0 flex-col gap-3">
          {/* Summary metrics */}
          <div className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1.5 rounded-lg bg-muted/40 px-3 py-2 text-muted-foreground text-xs">
            {indexData.rootLabel && (
              <span
                className="min-w-0 max-w-full truncate font-mono text-foreground"
                title={`根目录：${indexData.rootLabel}`}
              >
                目录：{indexData.rootLabel}
              </span>
            )}
            <span className="tabular-nums">共 {formatCount(indexData.totalCount)} 个文件</span>
            <span className="tabular-nums">{formatByteSize(indexData.totalBytes)}</span>
            <span className="tabular-nums">{formatCount(indexData.typeCounts.length)} 种类型</span>
            {indexData.sameNameGroupCount > 0 && (
              <span className="text-foreground tabular-nums">同名组：{formatCount(indexData.sameNameGroupCount)}</span>
            )}
            <span className="tabular-nums">可预览文本：{formatCount(indexData.previewableCount)}</span>
          </div>

          {/* File type counts filter chips (bounded rendering) */}
          <fieldset className="flex flex-wrap items-center gap-1.5 border-0 p-0" aria-label="按文件类型统计与筛选">
            <Button
              type="button"
              variant={selectedTypeKey === null ? "secondary" : "outline"}
              size="xs"
              aria-pressed={selectedTypeKey === null}
              onClick={() => handleSelectType(null)}
              className="tabular-nums"
            >
              全部 ({formatCount(indexData.totalCount)})
            </Button>
            {visibleTypes.map((typeItem) => {
              const active = selectedTypeKey === typeItem.key;
              return (
                <Button
                  key={typeItem.key}
                  type="button"
                  variant={active ? "secondary" : "outline"}
                  size="xs"
                  aria-pressed={active}
                  onClick={() => handleSelectType(typeItem.key)}
                  title={`${typeItem.label} (${formatCount(typeItem.count)})`}
                  className="max-w-[180px] font-mono tabular-nums"
                >
                  <span className="min-w-0 truncate">{typeItem.label}</span>
                  <span className="shrink-0">({formatCount(typeItem.count)})</span>
                </Button>
              );
            })}
            {!showAllTypes && hiddenTypeCount > 0 && (
              <Button type="button" variant="ghost" size="xs" onClick={() => setShowAllTypes(true)}>
                展开其余 {formatCount(hiddenTypeCount)} 种
              </Button>
            )}
            {showAllTypes && indexData.typeCounts.length > MAX_VISIBLE_TYPE_CHIPS && (
              <Button type="button" variant="ghost" size="xs" onClick={() => setShowAllTypes(false)}>
                收起类型
              </Button>
            )}
            {showAllTypes && hiddenTypeCount > 0 && (
              <span className="px-1 text-[11px] text-muted-foreground">
                另有 {formatCount(hiddenTypeCount)} 种未展开（请用路径搜索）
              </span>
            )}
          </fieldset>

          {/* Relative path search */}
          <div className="flex flex-col gap-1.5">
            <div className="relative flex items-center">
              <SearchIcon
                className="pointer-events-none absolute left-2.5 size-3.5 text-muted-foreground"
                aria-hidden="true"
              />
              <Input
                ref={searchInputRef}
                type="search"
                value={query}
                onChange={handleQueryChange}
                onKeyDown={handleSearchKeyDown}
                placeholder="按相对路径搜索（支持空格多关键词，例如 docs notes .md）"
                aria-label="按相对路径搜索"
                className="pr-8 pl-8 font-mono text-xs"
              />
              {query.length > 0 && (
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-xs"
                  onClick={handleClearQuery}
                  aria-label="清除搜索关键词"
                  className="absolute right-1"
                >
                  <XIcon className="size-3" />
                </Button>
              )}
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 text-muted-foreground text-xs">
              <span className="tabular-nums">
                {queryResult.totalMatches === 0
                  ? "未找到匹配的相对路径"
                  : `显示第 ${formatCount(rangeStart)}–${formatCount(rangeEnd)} 项，匹配 ${formatCount(
                      queryResult.totalMatches,
                    )} / ${formatCount(indexData.totalCount)} 项（每页上限 ${DEFAULT_RENDER_LIMIT} 项）`}
              </span>
              {hasActiveFilter && (
                <Button type="button" variant="ghost" size="xs" onClick={handleResetFilters}>
                  重置筛选
                </Button>
              )}
            </div>
          </div>

          {/* Bounded file list */}
          {queryResult.items.length === 0 ? (
            <div className="rounded-lg border border-border bg-muted/20 px-4 py-6 text-center text-muted-foreground text-xs">
              当前筛选条件下没有匹配的文件，可调整路径关键词或切换文件类型。
            </div>
          ) : (
            <div className="overflow-hidden rounded-lg border border-border bg-background">
              <ul
                ref={listRef}
                className="max-h-[420px] divide-y divide-border overflow-y-auto"
                aria-label="本地文件列表"
              >
                {queryResult.items.map((entry, rowIndex) => (
                  <FileRow
                    key={entry.id}
                    entry={entry}
                    rowIndex={rowIndex}
                    isActiveRow={rowIndex === safeActiveRowIndex}
                    isPreviewActive={preview.status !== "idle" && preview.entryId === entry.id}
                    isRecentlyCited={recentlyCitedId === entry.id}
                    rowRef={(node) => {
                      rowRefs.current[rowIndex] = node;
                    }}
                    onActivateRow={setActiveRowIndex}
                    onRowKeyDown={handleRowKeyDown}
                    onPreview={handlePreviewEntry}
                    onCite={handleCiteEntry}
                  />
                ))}
              </ul>

              {totalPages > 1 && (
                <div className="flex flex-wrap items-center justify-between gap-2 border-border border-t bg-muted/30 px-3 py-2 text-muted-foreground text-xs">
                  <span className="tabular-nums">
                    第 {formatCount(currentPage + 1)} / {formatCount(totalPages)} 页
                  </span>
                  <div className="flex items-center gap-1">
                    <Button
                      type="button"
                      variant="outline"
                      size="xs"
                      disabled={currentPage <= 0}
                      onClick={() => goToPage(0, true)}
                    >
                      首页
                    </Button>
                    <Button
                      type="button"
                      variant="outline"
                      size="xs"
                      disabled={currentPage <= 0}
                      onClick={() => {
                        const next = Math.max(0, currentPage - 1);
                        goToPage(next, next === 0);
                      }}
                    >
                      <ChevronLeftIcon className="size-3" />
                      上一页
                    </Button>
                    <Button
                      type="button"
                      variant="outline"
                      size="xs"
                      disabled={currentPage >= totalPages - 1}
                      onClick={() => {
                        const next = Math.min(totalPages - 1, currentPage + 1);
                        goToPage(next, next === totalPages - 1);
                      }}
                    >
                      下一页
                      <ChevronRightIcon className="size-3" />
                    </Button>
                    <Button
                      type="button"
                      variant="outline"
                      size="xs"
                      disabled={currentPage >= totalPages - 1}
                      onClick={() => goToPage(totalPages - 1, true)}
                    >
                      末页
                    </Button>
                  </div>
                </div>
              )}
            </div>
          )}

          {/* Explicit click plain-text preview panel (strictly plain text, never executed) */}
          {preview.status !== "idle" && (
            <div
              data-slot="file-plain-text-preview"
              className="flex min-w-0 flex-col gap-2 rounded-lg border border-border bg-muted/25 p-3"
            >
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div className="min-w-0 flex-1 space-y-0.5">
                  <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                    <FileTextIcon className="size-3.5 shrink-0 text-primary" aria-hidden="true" />
                    <span
                      className="min-w-0 max-w-full truncate font-medium text-foreground text-sm"
                      title={preview.name}
                    >
                      {preview.name}
                    </span>
                    <Badge variant="secondary" className="font-normal text-[10px]">
                      纯文本只读 · 不执行
                    </Badge>
                    {preview.status === "ready" && (
                      <span className="text-muted-foreground text-xs tabular-nums">
                        {formatByteSize(preview.byteLength)} · {formatCount(preview.lineCount)} 行
                      </span>
                    )}
                  </div>
                  <p className="break-all font-mono text-muted-foreground text-xs" title={preview.relativePath}>
                    {preview.relativePath}
                  </p>
                </div>

                <div className="flex shrink-0 items-center gap-1">
                  <Button
                    type="button"
                    variant={isPreviewRecentlyCited ? "secondary" : "outline"}
                    size="xs"
                    onClick={() => handleCiteTarget(preview.entryId, preview.relativePath)}
                    title={`引用相对路径：${preview.relativePath}`}
                  >
                    {isPreviewRecentlyCited ? <CheckIcon className="size-3" /> : <QuoteIcon className="size-3" />}
                    {isPreviewRecentlyCited ? "已引用" : "引用此文件"}
                  </Button>
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-xs"
                    onClick={() => handleClosePreview(true)}
                    aria-label="关闭纯文本预览"
                  >
                    <XIcon className="size-3.5" />
                  </Button>
                </div>
              </div>

              {preview.status === "loading" && (
                <p className="py-4 text-center text-muted-foreground text-xs">正在读取本地纯文本内容…</p>
              )}

              {preview.status === "error" && (
                <div
                  role="alert"
                  className="flex items-start gap-2 rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-destructive text-xs"
                >
                  <AlertCircleIcon className="mt-0.5 size-3.5 shrink-0" aria-hidden="true" />
                  <span>{preview.message}</span>
                </div>
              )}

              {preview.status === "ready" &&
                (preview.content.length === 0 ? (
                  <p className="rounded-md border border-border bg-background px-3 py-4 text-center text-muted-foreground text-xs">
                    （空文件）
                  </p>
                ) : (
                  <textarea
                    readOnly
                    value={preview.content}
                    rows={Math.min(16, Math.max(4, preview.lineCount))}
                    aria-label="纯文本预览内容"
                    className="max-h-72 w-full resize-y overflow-auto whitespace-pre-wrap break-words rounded-md border border-border bg-background p-3 font-mono text-foreground text-xs leading-relaxed focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  />
                ))}
            </div>
          )}
        </div>
      )}
    </section>
  );
}

/**
 * Local research directory metadata index.
 * Resets completely via keyed remount whenever projectId changes.
 */
export function FileIndex({ projectId, onCite }: FileIndexProps) {
  return <FileIndexPanel key={projectId} projectId={projectId} onCite={onCite} />;
}
