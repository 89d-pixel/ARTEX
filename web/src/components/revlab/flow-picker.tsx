"use client";

import * as React from "react";

import {
  CheckIcon,
  ChevronDownIcon,
  CrosshairIcon,
  FileDownIcon,
  InfoIcon,
  ListTreeIcon,
  PinIcon,
  PinOffIcon,
  SearchIcon,
  SparklesIcon,
  XIcon,
} from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { cn } from "@/lib/utils";

import type { CallGraphFeatureFlow } from "./types";

export interface FlowPickerSharedProps {
  flows: CallGraphFeatureFlow[];
  activeFlowId: string | null;
  focusOnly: boolean;
  hasActivePath?: boolean;
  search: string;
  onSearchChange: (q: string) => void;
  onSelectFlow: (id: string | null) => void;
  onFocusOnlyChange: (v: boolean) => void;
  onInspectFlow: () => void;
  onReport: (flow: CallGraphFeatureFlow) => void;
  onLaunch: (flow: CallGraphFeatureFlow) => void;
  getFlowColor: (flow: CallGraphFeatureFlow, index: number) => string;
  getFlowNodeCount: (flow: CallGraphFeatureFlow) => number;
}

export interface FlowPickerProps extends FlowPickerSharedProps {
  pinnedOutline: boolean;
  onPinnedOutlineChange: (pinned: boolean) => void;
}

function filterFlows(flows: CallGraphFeatureFlow[], query: string) {
  const q = query.trim().toLowerCase();
  return flows
    .map((flow, index) => ({ flow, index }))
    .filter(({ flow }) => {
      if (!q) return true;
      const hay = [flow.title, flow.summary, flow.category, flow.id].filter(Boolean).join(" ").toLowerCase();
      return hay.includes(q);
    });
}

export function FlowPicker({
  flows,
  activeFlowId,
  focusOnly,
  hasActivePath = false,
  pinnedOutline,
  search,
  onSearchChange,
  onSelectFlow,
  onFocusOnlyChange,
  onPinnedOutlineChange,
  onInspectFlow,
  onReport,
  onLaunch,
  getFlowColor,
  getFlowNodeCount,
}: FlowPickerProps) {
  const [open, setOpen] = React.useState(false);
  const [highlightIdx, setHighlightIdx] = React.useState(0);
  const triggerRef = React.useRef<HTMLButtonElement>(null);
  const inputRef = React.useRef<HTMLInputElement>(null);
  const listRef = React.useRef<HTMLDivElement>(null);
  const uid = React.useId();

  const activeIndex = flows.findIndex((f) => f.id === activeFlowId);
  const activeFlow = activeIndex >= 0 ? flows[activeIndex] : null;
  const activeColor = activeFlow ? getFlowColor(activeFlow, activeIndex) : undefined;

  const filtered = React.useMemo(() => filterFlows(flows, search), [flows, search]);

  // Never show the Popover when the Left Outline Rail is pinned.
  React.useEffect(() => {
    if (pinnedOutline && open) setOpen(false);
  }, [pinnedOutline, open]);

  // Reset keyboard highlight when search or open state changes.
  React.useEffect(() => {
    if (!open) return;
    if (activeFlowId) {
      const idx = filtered.findIndex(({ flow }) => flow.id === activeFlowId);
      setHighlightIdx(idx >= 0 ? idx + 1 : 0);
    } else {
      setHighlightIdx(0);
    }
    const raf = requestAnimationFrame(() => inputRef.current?.focus());
    return () => cancelAnimationFrame(raf);
  }, [open, activeFlowId, filtered]);

  const totalOptions = 1 + filtered.length; // 0 = "All views", 1..N = filtered flows

  const closeAndReturnFocus = React.useCallback(() => {
    setOpen(false);
    setTimeout(() => triggerRef.current?.focus(), 0);
  }, []);

  const commitHighlight = React.useCallback(
    (idx: number) => {
      if (idx <= 0) {
        onSelectFlow(null);
      } else {
        const entry = filtered[idx - 1];
        if (entry) onSelectFlow(entry.flow.id === activeFlowId && !hasActivePath ? null : entry.flow.id);
      }
      closeAndReturnFocus();
    },
    [filtered, activeFlowId, hasActivePath, onSelectFlow, closeAndReturnFocus],
  );

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      setHighlightIdx((prev) => (prev + 1) % totalOptions);
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setHighlightIdx((prev) => (prev - 1 + totalOptions) % totalOptions);
    } else if (e.key === "Enter") {
      e.preventDefault();
      commitHighlight(highlightIdx);
    } else if (e.key === "Escape") {
      e.preventDefault();
      closeAndReturnFocus();
    }
  };

  // Scroll highlighted option into view on keyboard navigation.
  React.useEffect(() => {
    if (!open || !listRef.current) return;
    const item = listRef.current.querySelector<HTMLElement>(`[data-flow-option-idx="${highlightIdx}"]`);
    item?.scrollIntoView({ block: "nearest" });
  }, [highlightIdx, open]);

  const hasFlows = flows.length > 0;

  return (
    <div className="inline-flex min-w-0 shrink items-center gap-0.5" data-testid="flow-picker">
      <Popover
        open={!pinnedOutline && open}
        onOpenChange={(next) => {
          if (pinnedOutline) {
            onPinnedOutlineChange(false);
            setOpen(true);
            return;
          }
          setOpen(next);
        }}
      >
        <PopoverTrigger asChild>
          <button
            ref={triggerRef}
            type="button"
            disabled={!hasFlows}
            aria-label={t("Feature flows")}
            aria-expanded={!pinnedOutline && open}
            data-active-flow-id={activeFlow?.id ?? ""}
            data-active-flow-title={activeFlow?.title ?? ""}
            title={activeFlow ? activeFlow.summary || activeFlow.title : t("Feature flows")}
            className={cn(
              "inline-flex h-7 min-w-0 max-w-[220px] shrink items-center gap-1.5 rounded-md border bg-background px-2 text-xs transition-colors hover:bg-accent hover:text-accent-foreground disabled:cursor-not-allowed disabled:opacity-50",
              activeFlow && "border-indigo-500/50 bg-indigo-500/[0.06]",
              pinnedOutline && "border-primary/40 bg-accent/60",
            )}
          >
            {activeFlow ? (
              <span className="size-2 shrink-0 rounded-full" style={{ backgroundColor: activeColor }} />
            ) : (
              <ListTreeIcon className="size-3.5 shrink-0 text-muted-foreground" />
            )}
            <span className="min-w-0 truncate font-medium">
              {activeFlow ? activeFlow.title : `${t("Feature flows")} (${flows.length})`}
            </span>
            <ChevronDownIcon className="size-3 shrink-0 text-muted-foreground" />
          </button>
        </PopoverTrigger>
        <PopoverContent
          align="start"
          sideOffset={6}
          className="z-50 flex max-h-[420px] w-[360px] flex-col gap-0 overflow-hidden rounded-lg border bg-popover p-0 shadow-lg"
          onEscapeKeyDown={(event) => {
            event.preventDefault();
            closeAndReturnFocus();
          }}
          onKeyDown={handleKeyDown}
        >
          {/* Search + Pin header */}
          <div className="flex shrink-0 items-center gap-1.5 border-b px-2.5 py-2">
            <div className="relative flex-1">
              <SearchIcon className="pointer-events-none absolute top-1/2 left-2 size-3.5 -translate-y-1/2 text-muted-foreground" />
              <Input
                ref={inputRef}
                value={search}
                onKeyDown={(event) => {
                  if (event.key !== "Escape") return;
                  event.preventDefault();
                  event.stopPropagation();
                  closeAndReturnFocus();
                }}
                onChange={(e) => {
                  onSearchChange(e.target.value);
                  setHighlightIdx(0);
                }}
                placeholder={`${t("Search")}…`}
                className="h-7 pl-7 text-xs"
              />
            </div>
            <Button
              size="sm"
              type="button"
              variant="outline"
              className="h-7 shrink-0 gap-1 px-2 text-[11px]"
              title={t("Pin")}
              aria-label={t("Pin")}
              onClick={() => {
                setOpen(false);
                onPinnedOutlineChange(true);
              }}
            >
              <PinIcon className="size-3" />
              {t("Pin")}
            </Button>
          </div>

          {/* Scrollable vertical list with FULL natural-wrapping titles */}
          <div
            ref={listRef}
            role="listbox"
            aria-label={t("Feature flows")}
            className="min-h-0 flex-1 overflow-y-auto p-1"
          >
            <button
              type="button"
              role="option"
              aria-selected={activeFlowId === null}
              data-flow-option-idx={0}
              onClick={() => {
                onSelectFlow(null);
                closeAndReturnFocus();
              }}
              onMouseEnter={() => setHighlightIdx(0)}
              className={cn(
                "flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-xs transition-colors",
                highlightIdx === 0 && "bg-accent text-accent-foreground",
                activeFlowId === null && "font-semibold",
              )}
            >
              <CheckIcon className={cn("size-3.5 shrink-0", activeFlowId === null ? "opacity-100" : "opacity-0")} />
              <span className="min-w-0 flex-1 whitespace-normal break-words leading-snug">{t("All views")}</span>
              <span className="ml-2 shrink-0 font-mono text-[10px] text-muted-foreground tabular-nums">
                {flows.length}
              </span>
            </button>

            {filtered.length === 0 ? (
              <div className="px-3 py-6 text-center text-xs text-muted-foreground">{t("No matching items")}</div>
            ) : (
              filtered.map(({ flow, index }, i) => {
                const optionIdx = i + 1;
                const active = flow.id === activeFlowId;
                const color = getFlowColor(flow, index);
                const count = getFlowNodeCount(flow);
                return (
                  <button
                    key={flow.id}
                    type="button"
                    role="option"
                    aria-selected={active}
                    data-flow-option-idx={optionIdx}
                    data-flow-id={flow.id}
                    data-flow-title={flow.title}
                    onClick={() => {
                      onSelectFlow(active && !hasActivePath ? null : flow.id);
                      closeAndReturnFocus();
                    }}
                    onMouseEnter={() => setHighlightIdx(optionIdx)}
                    className={cn(
                      "flex w-full items-start gap-2 rounded-md px-2 py-1.5 text-left text-xs transition-colors",
                      highlightIdx === optionIdx && "bg-accent text-accent-foreground",
                      active && "bg-indigo-500/10",
                    )}
                  >
                    <span className="mt-1 size-2 shrink-0 rounded-full" style={{ backgroundColor: color }} />
                    <span className="min-w-0 flex-1">
                      <span className="block whitespace-normal break-words font-medium leading-snug">{flow.title}</span>
                      {flow.summary && (
                        <span className="mt-0.5 block line-clamp-2 whitespace-normal break-words text-[10.5px] text-muted-foreground leading-snug">
                          {flow.summary}
                        </span>
                      )}
                    </span>
                    <span className="mt-0.5 ml-2 w-8 shrink-0 text-right font-mono text-[10px] text-muted-foreground tabular-nums">
                      {count}
                    </span>
                  </button>
                );
              })
            )}
          </div>

          {/* Footer actions when a flow is selected */}
          {activeFlow && (
            <div className="flex shrink-0 flex-col gap-2 border-t bg-muted/30 px-2.5 py-2">
              <div className="flex items-center justify-between gap-2">
                <label htmlFor={`${uid}-focus`} className="flex cursor-pointer items-center gap-1.5 text-xs">
                  <Switch id={`${uid}-focus`} size="sm" checked={focusOnly} onCheckedChange={onFocusOnlyChange} />
                  <span>{t("Show only this flow")}</span>
                </label>
                <span className="font-mono text-[10px] text-muted-foreground tabular-nums">
                  {t("{n} nodes", { n: getFlowNodeCount(activeFlow) })}
                </span>
              </div>
              <div className="flex items-center gap-1.5">
                <Button
                  size="sm"
                  type="button"
                  variant="outline"
                  className="h-6 flex-1 gap-1 px-2 text-[11px]"
                  onClick={() => {
                    setOpen(false);
                    onInspectFlow();
                  }}
                >
                  <InfoIcon className="size-3" />
                  {t("Details")}
                </Button>
                <Button
                  size="sm"
                  type="button"
                  variant="outline"
                  className="h-6 flex-1 gap-1 px-2 text-[11px]"
                  onClick={() => {
                    setOpen(false);
                    onReport(activeFlow);
                  }}
                >
                  <FileDownIcon className="size-3" />
                  {t("Flow report")}
                </Button>
                <Button
                  size="sm"
                  type="button"
                  variant="outline"
                  className="h-6 flex-1 gap-1 px-2 text-[11px]"
                  onClick={() => {
                    setOpen(false);
                    onLaunch(activeFlow);
                  }}
                >
                  <SparklesIcon className="size-3 text-indigo-500" />
                  {t("AI deep-dive")}
                </Button>
              </div>
            </div>
          )}
        </PopoverContent>
      </Popover>

      {/* Inline controls when a flow is active (all inside the same 40px row) */}
      {activeFlow && (
        <>
          <Button
            size="icon"
            type="button"
            variant={focusOnly ? "secondary" : "ghost"}
            className={cn("size-7 shrink-0", focusOnly && "text-indigo-600 dark:text-indigo-400")}
            title={t("Show only this flow")}
            aria-label={t("Show only this flow")}
            aria-pressed={focusOnly}
            onClick={() => onFocusOnlyChange(!focusOnly)}
          >
            <CrosshairIcon className="size-3.5" />
          </Button>
          <Button
            size="icon"
            type="button"
            variant="ghost"
            className="size-7 shrink-0"
            title={t("Details")}
            aria-label={t("Details")}
            onClick={onInspectFlow}
          >
            <InfoIcon className="size-3.5" />
          </Button>
          <Button
            size="icon"
            type="button"
            variant="ghost"
            className="size-7 shrink-0 text-muted-foreground hover:text-foreground"
            title={t("Clear")}
            aria-label={t("Clear")}
            onClick={() => {
              onSelectFlow(null);
              onFocusOnlyChange(false);
            }}
          >
            <XIcon className="size-3.5" />
          </Button>
        </>
      )}
    </div>
  );
}

export interface FlowOutlineRailProps extends FlowPickerSharedProps {
  onUnpin: () => void;
}

export function FlowOutlineRail({
  flows,
  activeFlowId,
  focusOnly,
  hasActivePath = false,
  search,
  onSearchChange,
  onSelectFlow,
  onFocusOnlyChange,
  onInspectFlow,
  onReport,
  onLaunch,
  getFlowColor,
  getFlowNodeCount,
  onUnpin,
}: FlowOutlineRailProps) {
  const uid = React.useId();
  const activeIndex = flows.findIndex((f) => f.id === activeFlowId);
  const activeFlow = activeIndex >= 0 ? flows[activeIndex] : null;
  const filtered = React.useMemo(() => filterFlows(flows, search), [flows, search]);

  return (
    <aside
      data-testid="flow-outline-rail"
      className="flex min-h-0 w-[240px] shrink-0 flex-col overflow-hidden border-r bg-card"
    >
      <div className="flex h-9 shrink-0 items-center justify-between gap-1 border-b px-2.5">
        <span className="flex min-w-0 items-center gap-1.5 font-semibold text-xs">
          <ListTreeIcon className="size-3.5 shrink-0 text-muted-foreground" />
          <span className="truncate">{t("Feature flows")}</span>
          <span className="font-mono text-[10px] text-muted-foreground tabular-nums">({flows.length})</span>
        </span>
        <Button
          size="icon"
          type="button"
          variant="ghost"
          className="size-6 shrink-0"
          title={t("Unpin")}
          aria-label={t("Unpin")}
          onClick={onUnpin}
        >
          <PinOffIcon className="size-3.5" />
        </Button>
      </div>

      <div className="shrink-0 border-b px-2 py-1.5">
        <div className="relative">
          <SearchIcon className="pointer-events-none absolute top-1/2 left-2 size-3 -translate-y-1/2 text-muted-foreground" />
          <Input
            value={search}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder={`${t("Search")}…`}
            className="h-7 pl-7 text-xs"
          />
        </div>
      </div>

      <div role="listbox" aria-label={t("Feature flows")} className="min-h-0 flex-1 overflow-y-auto p-1">
        <button
          type="button"
          role="option"
          aria-selected={activeFlowId === null}
          onClick={() => onSelectFlow(null)}
          className={cn(
            "flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-xs transition-colors hover:bg-accent",
            activeFlowId === null && "bg-accent font-semibold text-accent-foreground",
          )}
        >
          <span className="min-w-0 flex-1 whitespace-normal break-words leading-snug">{t("All views")}</span>
          <span className="shrink-0 font-mono text-[10px] text-muted-foreground tabular-nums">{flows.length}</span>
        </button>

        {filtered.length === 0 ? (
          <div className="px-2 py-6 text-center text-xs text-muted-foreground">{t("No matching items")}</div>
        ) : (
          filtered.map(({ flow, index }) => {
            const active = flow.id === activeFlowId;
            const color = getFlowColor(flow, index);
            const count = getFlowNodeCount(flow);
            return (
              <button
                key={flow.id}
                type="button"
                role="option"
                aria-selected={active}
                data-flow-id={flow.id}
                data-flow-title={flow.title}
                onClick={() => onSelectFlow(active && !hasActivePath ? null : flow.id)}
                className={cn(
                  "flex w-full items-start gap-2 rounded-md px-2 py-1.5 text-left text-xs transition-colors hover:bg-accent",
                  active && "bg-indigo-500/10 font-medium text-foreground",
                )}
              >
                <span className="mt-1 size-2 shrink-0 rounded-full" style={{ backgroundColor: color }} />
                <span className="min-w-0 flex-1 whitespace-normal break-words leading-snug">{flow.title}</span>
                <span className="mt-0.5 ml-1 w-7 shrink-0 text-right font-mono text-[10px] text-muted-foreground tabular-nums">
                  {count}
                </span>
              </button>
            );
          })
        )}
      </div>

      {activeFlow && (
        <div className="flex shrink-0 flex-col gap-1.5 border-t bg-muted/30 p-2">
          <label htmlFor={`${uid}-rail-only`} className="flex cursor-pointer items-center gap-1.5 text-[11px]">
            <Switch id={`${uid}-rail-only`} size="sm" checked={focusOnly} onCheckedChange={onFocusOnlyChange} />
            <span className="truncate">{t("Show only this flow")}</span>
          </label>
          <div className="flex items-center gap-1">
            <Button
              size="sm"
              type="button"
              variant="outline"
              className="h-6 flex-1 gap-1 px-1.5 text-[10.5px]"
              onClick={onInspectFlow}
            >
              <InfoIcon className="size-3" />
              {t("Details")}
            </Button>
            <Button
              size="sm"
              type="button"
              variant="outline"
              className="h-6 flex-1 gap-1 px-1.5 text-[10.5px]"
              onClick={() => onReport(activeFlow)}
            >
              <FileDownIcon className="size-3" />
              {t("Report")}
            </Button>
            <Button
              size="sm"
              type="button"
              variant="outline"
              className="h-6 flex-1 gap-1 px-1.5 text-[10.5px]"
              onClick={() => onLaunch(activeFlow)}
            >
              <SparklesIcon className="size-3 text-indigo-500" />
              AI
            </Button>
          </div>
        </div>
      )}
    </aside>
  );
}
