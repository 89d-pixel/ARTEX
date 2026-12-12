"use client";

import * as React from "react";

import { Loader2Icon, SearchIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { t } from "@/i18n";

import { searchTargetWorkbench } from "./api";
import type { RevlabSearchResult } from "./types";

export interface GlobalSearchDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  targetId: string;
  onJumpResult: (res: RevlabSearchResult) => void;
}

export function GlobalSearchDialog({ open, onOpenChange, targetId, onJumpResult }: GlobalSearchDialogProps) {
  const [query, setQuery] = React.useState("");
  const [scope, setScope] = React.useState("all");
  const [loading, setLoading] = React.useState(false);
  const [results, setResults] = React.useState<RevlabSearchResult[]>([]);

  const reqSeqRef = React.useRef(0);

  React.useEffect(() => {
    const trimmed = query.trim();
    if (!open || !trimmed) {
      reqSeqRef.current += 1;
      setLoading(false);
      setResults([]);
      return;
    }
    const seq = ++reqSeqRef.current;
    const ac = new AbortController();
    const timer = window.setTimeout(async () => {
      setLoading(true);
      try {
        const res = await searchTargetWorkbench(targetId, trimmed, scope, ac.signal);
        if (seq === reqSeqRef.current && !ac.signal.aborted) {
          setResults(res.results ?? []);
        }
      } catch {
        if (seq === reqSeqRef.current && !ac.signal.aborted) {
          setResults([]);
        }
      } finally {
        if (seq === reqSeqRef.current) {
          setLoading(false);
        }
      }
    }, 180);
    return () => {
      window.clearTimeout(timer);
      ac.abort();
    };
  }, [open, query, scope, targetId]);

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
            className="h-9 rounded-md border border-input bg-background px-2 text-xs"
          >
            <option value="all">{t("All")}</option>
            <option value="nodes">{t("Call Graph")}</option>
            <option value="symbols">{t("Symbols")}</option>
            <option value="structs">{t("Structs")}</option>
            <option value="research">{t("Research")}</option>
          </select>
        </div>

        <div className="max-h-80 space-y-1.5 overflow-auto">
          {loading && (
            <div className="flex items-center gap-2 py-6 text-xs text-muted-foreground">
              <Loader2Icon className="size-3.5 animate-spin" />
              {t("Searching...")}
            </div>
          )}
          {!loading && query.trim() && results.length === 0 && (
            <div className="py-6 text-center text-xs text-muted-foreground">{t("No matching items")}</div>
          )}
          {results.map((r) => (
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
                  {r.kind}
                </Badge>
              </div>
            </button>
          ))}
        </div>
      </DialogContent>
    </Dialog>
  );
}
