"use client";

import * as React from "react";

import { AlertTriangleIcon, Loader2Icon, RefreshCwIcon, SearchIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { locale, t } from "@/i18n";

import { searchTargetWorkbench } from "./api";
import type { RevlabSearchResult } from "./types";

export interface GlobalSearchDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  targetId: string;
  onJumpResult: (res: RevlabSearchResult) => void;
}

function searchKindLabel(kind: string): string {
  const isZh = locale === "zh-CN";
  switch (kind) {
    case "node":
      return isZh ? "节点" : "Node";
    case "symbol":
      return isZh ? "符号" : "Symbol";
    case "struct":
      return isZh ? "结构体" : "Struct";
    case "struct_field":
      return isZh ? "结构字段" : "Struct Field";
    case "research_line":
      return isZh ? "研究线" : "Research Line";
    case "research_entry":
      return isZh ? "研究记录" : "Research Entry";
    case "evidence":
      return isZh ? "时间线/证据" : "Timeline / Evidence";
    default:
      return kind;
  }
}

export function GlobalSearchDialog({ open, onOpenChange, targetId, onJumpResult }: GlobalSearchDialogProps) {
  const [query, setQuery] = React.useState("");
  const [scope, setScope] = React.useState("all");
  const [status, setStatus] = React.useState<"idle" | "loading" | "ready" | "error">("idle");
  const [errorMsg, setErrorMsg] = React.useState<string | null>(null);
  const [results, setResults] = React.useState<RevlabSearchResult[]>([]);
  const [retrySeq, setRetrySeq] = React.useState(0);

  const reqSeqRef = React.useRef(0);
  const isZh = locale === "zh-CN";

  // biome-ignore lint/correctness/useExhaustiveDependencies: retrySeq is an explicit retry trigger.
  React.useEffect(() => {
    const trimmed = query.trim();
    if (!open || !trimmed) {
      reqSeqRef.current += 1;
      setStatus("idle");
      setErrorMsg(null);
      setResults([]);
      return;
    }
    const seq = ++reqSeqRef.current;
    const ac = new AbortController();
    setStatus("loading");
    setErrorMsg(null);
    const timer = window.setTimeout(async () => {
      try {
        const res = await searchTargetWorkbench(targetId, trimmed, scope, ac.signal);
        if (seq === reqSeqRef.current && !ac.signal.aborted) {
          setResults(res.results ?? []);
          setStatus("ready");
          setErrorMsg(null);
        }
      } catch (e) {
        if (seq === reqSeqRef.current && !ac.signal.aborted) {
          setResults([]);
          setStatus("error");
          const fallback = isZh ? "搜索请求失败" : "Search request failed";
          setErrorMsg(e instanceof Error ? e.message : fallback);
        }
      }
    }, 180);
    return () => {
      window.clearTimeout(timer);
      ac.abort();
    };
  }, [open, query, scope, targetId, retrySeq, isZh]);

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-2xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2 text-base">
            <SearchIcon className="size-4 text-primary" />
            {t("Global Workbench Search")}
          </DialogTitle>
          <DialogDescription>
            {t("Search across call graph nodes, symbols, structs, research notes, and evidence.")}
          </DialogDescription>
        </DialogHeader>

        <div className="flex gap-2">
          <Input
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t("Type symbol, method, struct field, or research keyword...")}
          />
          <select
            value={scope}
            onChange={(e) => setScope(e.target.value)}
            aria-label={isZh ? "搜索范围" : "Search scope"}
            className="h-9 rounded-md border border-input bg-background px-2 text-xs"
          >
            <option value="all">{t("All")}</option>
            <option value="nodes">{t("Call Graph")}</option>
            <option value="symbols">{t("Symbols")}</option>
            <option value="structs">{t("Structs")}</option>
            <option value="research">{t("Research")}</option>
            <option value="evidence">{t("Evidence")}</option>
          </select>
        </div>

        <div className="max-h-80 space-y-1.5 overflow-auto">
          {status === "idle" && (
            <div className="py-6 text-center text-xs text-muted-foreground">
              {isZh
                ? "输入关键词检索节点、符号、结构体字段、研究记录或时间线证据。"
                : "Enter a keyword to search nodes, symbols, struct fields, research entries, or timeline evidence."}
            </div>
          )}
          {status === "loading" && (
            <div className="flex items-center justify-center gap-2 py-6 text-xs text-muted-foreground">
              <Loader2Icon className="size-3.5 animate-spin" />
              {t("Searching...")}
            </div>
          )}
          {status === "error" && (
            <div className="flex flex-col items-center justify-center gap-2 rounded-md border border-destructive/30 bg-destructive/5 px-3 py-5 text-center text-xs">
              <div className="flex items-center gap-1.5 font-medium text-destructive">
                <AlertTriangleIcon className="size-3.5 shrink-0" />
                <span>{isZh ? "搜索失败" : "Search failed"}</span>
              </div>
              {errorMsg && <div className="max-w-md break-words text-[11px] text-muted-foreground">{errorMsg}</div>}
              <Button
                size="sm"
                type="button"
                variant="outline"
                className="h-7 gap-1 px-2.5 text-xs"
                onClick={() => setRetrySeq((s) => s + 1)}
              >
                <RefreshCwIcon className="size-3" />
                {t("Retry")}
              </Button>
            </div>
          )}
          {status === "ready" && results.length === 0 && (
            <div className="py-6 text-center text-xs text-muted-foreground">{t("No matching items")}</div>
          )}
          {status === "ready" &&
            results.map((r) => (
              <button
                key={`${r.kind}:${r.id}`}
                type="button"
                onClick={() => {
                  onJumpResult(r);
                  onOpenChange(false);
                }}
                className="flex w-full items-center justify-between gap-2 rounded-md border border-border/60 bg-card px-3 py-2 text-left text-xs hover:bg-muted/50"
              >
                <div className="min-w-0">
                  <div className="truncate font-medium text-foreground">{r.title}</div>
                  {r.subtitle && <div className="truncate text-[11px] text-muted-foreground">{r.subtitle}</div>}
                </div>
                <div className="flex shrink-0 items-center gap-1.5">
                  {r.location && <span className="font-mono text-[10px] text-muted-foreground">{r.location}</span>}
                  <Badge variant="outline" className="text-[10px]">
                    {searchKindLabel(r.kind)}
                  </Badge>
                </div>
              </button>
            ))}
        </div>
      </DialogContent>
    </Dialog>
  );
}
