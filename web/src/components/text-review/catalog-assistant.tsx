"use client";

import * as React from "react";

import { ChevronLeft, ChevronRight, FilePenLine, Search, Sparkles, X } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { t } from "@/i18n";

import { availableModel, type CatalogLine, catalogLines, findLines, suggestLines } from "./catalog-assistant-utils";

type Props = { source: string; question: string; onUse: (answer: string, line: number) => void };
type State =
  | { status: "checking" | "ready" | "running" | "cancelled" | "failed" }
  | Awaited<ReturnType<typeof suggestLines>>;

const pageSize = 5;

export function CatalogAssistant(props: Props) {
  // Reset synchronously, including when switching back to a previously opened document.
  return <AssistantView key={`${props.source.length}:${props.source}${props.question}`} {...props} />;
}

function AssistantView({ source, question, onUse }: Props) {
  const [state, setState] = React.useState<State>({ status: "checking" });
  const active = React.useRef<AbortController | null>(null);
  const [query, setQuery] = React.useState("");
  const [offset, setOffset] = React.useState(0);
  const lines = React.useMemo(() => catalogLines(source), [source]);
  const hits = React.useMemo(() => findLines(lines, query), [lines, query]);

  React.useEffect(() => {
    let disposed = false;
    void availableModel(globalThis).then((ready) => {
      if (!disposed) setState({ status: ready ? "ready" : "unavailable" });
    });
    return () => {
      disposed = true;
      active.current?.abort();
    };
  }, []);

  async function summarize() {
    if (active.current) return;
    const controller = new AbortController();
    active.current = controller;
    setState({ status: "running" });
    try {
      const result = await suggestLines(globalThis, lines, question, controller.signal);
      if (!controller.signal.aborted) setState(result);
    } catch {
      if (!controller.signal.aborted) setState({ status: "failed" });
    } finally {
      if (active.current === controller) active.current = null;
    }
  }

  function cancel() {
    active.current?.abort();
    active.current = null;
    setState({ status: "cancelled" });
  }

  const labels = {
    checking: t("Checking…"),
    ready: t("Ready"),
    unavailable: t("Model unavailable"),
    running: t("Summarizing…"),
    failed: t("Summary failed"),
    cancelled: t("Cancelled"),
    long: t("Input too long"),
    empty: t("No verified lines"),
    done: t("Suggested lines"),
  };
  const running = state.status === "running";

  function excerpt({ line, text }: CatalogLine) {
    return (
      <li key={line} className="min-w-0 py-2">
        <div className="mb-1 flex flex-wrap items-center justify-between gap-1">
          <span className="text-muted-foreground text-xs tabular-nums">{t("Line {line}", { line })}</span>
          <Button
            type="button"
            size="xs"
            variant="outline"
            className="h-auto min-h-7 max-w-full whitespace-normal"
            onClick={() => onUse(text, line)}
          >
            <FilePenLine aria-hidden />
            {t("Use as unreviewed draft")}
          </Button>
        </div>
        <blockquote dir="auto" className="max-h-40 overflow-auto whitespace-pre-wrap border-s-2 ps-2 leading-5">
          {text}
        </blockquote>
      </li>
    );
  }

  return (
    <section className="min-w-0 divide-y bg-background text-foreground text-sm [overflow-wrap:anywhere]">
      <div className="bg-muted/25 p-2">
        <div className="flex flex-wrap items-center gap-2">
          <h3 className="font-medium">{t("Local summary")}</h3>
          <span role="status" className="text-muted-foreground text-xs">
            {labels[state.status]}
          </span>
          {state.status !== "unavailable" && (
            <Button
              type="button"
              size="sm"
              variant={running ? "outline" : "secondary"}
              className="ms-auto h-auto min-h-8 max-w-full whitespace-normal"
              disabled={!lines.length || state.status === "checking" || state.status === "long"}
              onClick={running ? cancel : summarize}
            >
              {running ? <X aria-hidden /> : <Sparkles aria-hidden />}
              {running ? t("Cancel") : t("Summarize")}
            </Button>
          )}
        </div>
        {state.status === "done" && <ul className="divide-y">{state.picks.map(excerpt)}</ul>}
      </div>
      <div className="p-2">
        <div className="mb-2 flex flex-wrap items-center gap-1">
          <h3 className="me-auto font-medium">{t("Source excerpts")}</h3>
          {hits.length > pageSize && (
            <>
              <Button
                type="button"
                size="icon-sm"
                variant="ghost"
                aria-label={t("Previous")}
                title={t("Previous")}
                disabled={!offset}
                onClick={() => setOffset(offset - pageSize)}
              >
                <ChevronLeft />
              </Button>
              <span className="text-muted-foreground text-xs tabular-nums">
                {offset + 1}–{Math.min(offset + pageSize, hits.length)} / {hits.length}
              </span>
              <Button
                type="button"
                size="icon-sm"
                variant="ghost"
                aria-label={t("Next")}
                title={t("Next")}
                disabled={offset + pageSize >= hits.length}
                onClick={() => setOffset(offset + pageSize)}
              >
                <ChevronRight />
              </Button>
            </>
          )}
        </div>
        <div className="relative">
          <Search aria-hidden className="pointer-events-none absolute start-2 top-2 size-4 text-muted-foreground" />
          <Input
            type="search"
            className="ps-8"
            value={query}
            autoComplete="off"
            spellCheck={false}
            aria-label={t("Search")}
            placeholder={t("Search")}
            onKeyDown={(event) => {
              if (event.key === "Enter" && !event.nativeEvent.isComposing) event.preventDefault();
            }}
            onChange={(event) => {
              setQuery(event.target.value);
              setOffset(0);
            }}
          />
        </div>
        {hits.length ? (
          <ul className="divide-y">{hits.slice(offset, offset + pageSize).map(excerpt)}</ul>
        ) : (
          <p className="pt-2 text-muted-foreground text-xs">{t("No matches")}</p>
        )}
      </div>
    </section>
  );
}
