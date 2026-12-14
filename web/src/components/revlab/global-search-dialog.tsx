"use client";

import * as React from "react";

import { AlertTriangleIcon, Loader2Icon, RefreshCwIcon, SearchIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { t } from "@/i18n";

import { searchTargetWorkbench } from "./api";
import type { RevlabSearchResult } from "./types";

export interface GlobalSearchDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  targetId: string;
  businessProjectId?: string;
  onJumpResult: (res: RevlabSearchResult) => void;
}

function searchKindLabel(kind: string): string {
  switch (kind) {
    case "node":
      return t("Node");
    case "symbol":
      return t("Symbol");
    case "struct":
      return t("Struct");
    case "struct_field":
      return t("Struct Field");
    case "research_line":
      return t("Research Line");
    case "research_entry":
      return t("Research Entry");
    case "evidence":
      return t("Timeline / Evidence");
    default:
      return kind;
  }
}

export function GlobalSearchDialog({
  open,
  onOpenChange,
  targetId,
  businessProjectId,
  onJumpResult,
}: GlobalSearchDialogProps) {
  const [query, setQuery] = React.useState("");
  const [scope, setScope] = React.useState("all");
  const [status, setStatus] = React.useState<"idle" | "loading" | "ready" | "error">("idle");
  const [errorMsg, setErrorMsg] = React.useState<string | null>(null);
  const [results, setResults] = React.useState<RevlabSearchResult[]>([]);
  const [partialErrors, setPartialErrors] = React.useState<Record<string, string> | null>(null);
  const [retrySeq, setRetrySeq] = React.useState(0);

  const reqSeqRef = React.useRef(0);

  // biome-ignore lint/correctness/useExhaustiveDependencies: retrySeq is an explicit retry trigger.
  React.useEffect(() => {
    const trimmed = query.trim();
    if (!open || !trimmed) {
      reqSeqRef.current += 1;
      setStatus("idle");
      setErrorMsg(null);
      setResults([]);
      setPartialErrors(null);
      return;
    }
    const seq = ++reqSeqRef.current;
    const ac = new AbortController();
    setStatus("loading");
    setErrorMsg(null);
    setPartialErrors(null);
    const timer = window.setTimeout(async () => {
      try {
        const res = await searchTargetWorkbench(targetId, trimmed, scope, ac.signal, businessProjectId);
        if (seq === reqSeqRef.current && !ac.signal.aborted) {
          setResults(res.results ?? []);
          const pe =
            res.partial_errors && typeof res.partial_errors === "object" && Object.keys(res.partial_errors).length > 0
              ? res.partial_errors
              : null;
          setPartialErrors(pe);
          setStatus("ready");
          setErrorMsg(null);
        }
      } catch (e) {
        if (seq === reqSeqRef.current && !ac.signal.aborted) {
          setResults([]);
          setPartialErrors(null);
          setStatus("error");
          setErrorMsg(e instanceof Error ? e.message : t("Search request failed"));
        }
      }
    }, 180);
    return () => {
      window.clearTimeout(timer);
      ac.abort();
    };
  }, [open, query, scope, targetId, businessProjectId, retrySeq]);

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
            aria-label={t("Search scope")}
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
              {t("Enter a keyword to search nodes, symbols, struct fields, research entries, or timeline evidence.")}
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
                <span>{t("Search failed")}</span>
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
          {status === "ready" && partialErrors && (
            <div
              role="status"
              data-testid="search-partial-errors"
              className="flex items-start gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 px-2.5 py-2 text-[11px] text-amber-800 dark:text-amber-300"
            >
              <AlertTriangleIcon className="mt-0.5 size-3.5 shrink-0" />
              <div className="min-w-0 flex-1 space-y-0.5">
                <div className="font-medium">
                  {t("Some search domains failed; showing results from available domains only")}
                </div>
                <div className="break-words text-[10.5px] opacity-90">
                  {Object.entries(partialErrors)
                    .map(([k, v]) => `${searchKindLabel(k)}: ${v}`)
                    .join(" · ")}
                </div>
              </div>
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
