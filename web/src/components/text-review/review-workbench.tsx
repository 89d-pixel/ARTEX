"use client";

import * as React from "react";
import {
  Check,
  ChevronLeft,
  ChevronRight,
  Columns2,
  Download,
  FilePlus2,
  Files,
  History,
  ListFilter,
  LockKeyhole,
  LockKeyholeOpen,
  NotebookPen,
  RotateCcw,
  Save,
  Search,
  Upload,
  X,
} from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { t, intlLocale } from "@/i18n";
import { auth } from "@/lib/auth";
import { cn } from "@/lib/utils";
import { compareLines, composeReview } from "./line-review";
import { OutcomePanel, outcomeLabel } from "./review-outcome";
import { CatalogWorkbench, type BoundDocument } from "./catalog-workbench";
import { ReviewVersionDiff } from "./review-version-diff";
import { ReadingCollection } from "./reading-collection";
import { pageText, searchReviews, type TextHit } from "./review-search";
import { listReviews, reviewHistory, saveReview, type SaveAction, type ReviewRecord } from "./review-store";

type Props = {
  desktop?: { close: () => void; download: typeof exportText };
  startCatalog?: boolean;
  initiallyOpen?: boolean;
  onCatalog?: () => void;
  bound?: BoundDocument;
  scope: string;
  initial?: { title: string; before: string; after?: string };
};
type Mode = "edit" | "compare" | "before" | "after" | "result" | "note" | "history" | "outcome" | "collection";
const modes = () => ({
  edit: t("Edit"),
  compare: t("Compare"),
  before: t("Original text"),
  after: t("Revised text"),
  result: t("Reviewed text"),
  note: t("Logic notes"),
  outcome: t("Question and answer"),
  history: t("History"),
  collection: t("Read saved documents"),
});
function fresh(initial?: Props["initial"]): ReviewRecord {
  return {
    id: crypto.randomUUID(),
    version: 0,
    updatedAt: 0,
    title: initial?.title ?? "",
    before: initial?.before ?? "",
    after: initial?.after ?? initial?.before ?? "",
    note: "",
    decisions: {},
    locked: false,
  };
}

function exportText(name: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/plain;charset=utf-8" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = name.replace(/[\\/:*?"<>|]/g, "_") + (name.endsWith(".json") ? "" : ".txt");
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function TextPage({ text, line = 1 }: { text: string; line?: number }) {
  const [index, setIndex] = React.useState(Math.ceil(line / 300));
  const page = React.useMemo(() => pageText(text, index), [text, index]);
  const rows = page.content.split(/\r\n|[\r\n\u2028\u2029]/u);
  if (page.page < page.pages) rows.pop();
  const anchor = React.useRef<HTMLDivElement>(null);
  React.useEffect(() => {
    anchor.current?.scrollIntoView({ block: "center" });
  }, [line]);
  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="flex items-center gap-2 border-b px-3 py-1 text-xs tabular-nums">
        {t("{count} lines", { count: page.totalLines })}
        <Button
          className="ml-auto"
          size="icon-sm"
          variant="ghost"
          aria-label={t("Previous page")}
          disabled={page.page === 1}
          onClick={() => setIndex(page.page - 1)}
        >
          <ChevronLeft />
        </Button>
        {page.page} / {page.pages}
        <Button
          size="icon-sm"
          variant="ghost"
          aria-label={t("Next page")}
          disabled={page.page === page.pages}
          onClick={() => setIndex(page.page + 1)}
        >
          <ChevronRight />
        </Button>
      </div>
      <div
        key={page.page}
        className="min-h-0 flex-1 overflow-auto py-2 font-mono text-xs leading-6"
        data-testid="review-text"
      >
        {rows.map((row, i) => {
          const n = i + page.startLine;
          return (
            <div
              key={n}
              ref={n === line ? anchor : undefined}
              className={cn("grid grid-cols-[4rem_minmax(0,1fr)] pr-3", n === line && line > 1 && "bg-amber-500/15")}
            >
              <span className="select-none pr-3 text-right text-muted-foreground">{n}</span>
              <span className="whitespace-pre-wrap [overflow-wrap:anywhere]">{row}</span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

function Editor({
  side,
  value,
  disabled,
  change,
}: {
  side: "before" | "after";
  value: string;
  disabled: boolean;
  change: (value: string, title?: string) => void;
}) {
  const picker = React.useRef<HTMLInputElement>(null);
  const generation = React.useRef(0);
  React.useLayoutEffect(
    () => () => {
      generation.current += 1;
    },
    [disabled, value],
  );
  const label = modes()[side];
  return (
    <div className="flex min-h-0 min-w-0 flex-col">
      <div className="flex items-center justify-between border-b px-3 py-1.5 text-xs font-medium">
        {label}
        <Button variant="ghost" size="xs" disabled={disabled} onClick={() => picker.current?.click()}>
          <Upload />
          {t("Import text")}
        </Button>
        <input
          ref={picker}
          type="file"
          hidden
          disabled={disabled}
          onChange={async (event) => {
            const file = event.target.files?.[0];
            event.target.value = "";
            if (!file) return;
            const token = ++generation.current;
            if (file.size > 8 * 1024 * 1024) {
              toast.error(t("Text files must be 8 MiB or smaller"));
              return;
            }
            try {
              const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(await file.arrayBuffer());
              if (token !== generation.current) return;
              if (text.includes("\0")) throw new Error();
              change(text, file.name);
            } catch {
              if (token === generation.current) toast.error(t("Could not read UTF-8 text"));
            }
          }}
        />
      </div>
      <Textarea
        data-testid={"review-" + side}
        aria-label={label}
        value={value}
        readOnly={disabled}
        spellCheck={false}
        onChange={(event) => change(event.target.value)}
        className="min-h-0 flex-1 resize-none rounded-none border-0 p-3 font-mono text-xs leading-6 shadow-none [field-sizing:fixed]"
      />
    </div>
  );
}

export function ReviewWorkbench({ scope, initial, desktop, startCatalog = false, initiallyOpen = false }: Props) {
  const [open, setOpen] = React.useState(Boolean(desktop) || initiallyOpen);
  const [library, setLibrary] = React.useState(startCatalog);
  const blockClose = React.useRef(() => false);
  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!next && blockClose.current()) return;
        if (desktop && !next) desktop.close();
        else {
          setOpen(next);
          if (!next) setLibrary(startCatalog);
        }
      }}
    >
      {!desktop && (
        <DialogTrigger asChild>
          <Button variant="outline" size="sm" data-testid={startCatalog ? "open-catalog" : "review-open"}>
            {startCatalog ? <Files /> : <Columns2 />}
            {startCatalog ? t("Build library") : t("Text review")}
          </Button>
        </DialogTrigger>
      )}
      <DialogContent
        data-testid="review-dialog"
        className={
          desktop
            ? "flex h-dvh max-h-dvh w-screen max-w-none flex-col gap-0 overflow-hidden rounded-none p-0 sm:max-w-none"
            : "flex h-[92dvh] max-h-[92dvh] w-[96vw] max-w-[96vw] flex-col gap-0 overflow-hidden rounded-lg p-0 sm:max-w-[1480px]"
        }
      >
        {open &&
          (library ? (
            <CatalogWorkbench
              owner={JSON.stringify([desktop ? "desktop" : (auth.getCurrentUser()?.username ?? "local"), scope])}
              blockClose={blockClose}
              back={() => setLibrary(false)}
              renderDocument={(binding) => (
                <ReviewPanel
                  key={JSON.stringify([binding.scope, binding.record.id])}
                  desktop={desktop}
                  scope={binding.scope}
                  blockClose={binding.blockClose}
                  bound={binding}
                />
              )}
              download={desktop?.download ?? exportText}
            />
          ) : (
            <ReviewPanel
              desktop={desktop}
              key={scope}
              scope={scope}
              initial={initial}
              blockClose={blockClose}
              onCatalog={
                !initial && (desktop || scope === "workspace")
                  ? () => {
                      if (!blockClose.current()) setLibrary(true);
                    }
                  : undefined
              }
            />
          ))}
      </DialogContent>
    </Dialog>
  );
}

function ReviewPanel({
  bound,
  onCatalog,
  scope,
  initial,
  blockClose,
  desktop,
}: Props & { blockClose: React.MutableRefObject<() => boolean> }) {
  const download = desktop?.download ?? exportText;
  const [key] = React.useState(
    () => bound?.scope ?? JSON.stringify([desktop ? "desktop" : (auth.getCurrentUser()?.username ?? "local"), scope]),
  );
  const [base, setBase] = React.useState(() => bound?.record ?? fresh(initial));
  const [doc, setDoc] = React.useState(base);
  const [docs, setDocs] = React.useState<ReviewRecord[]>([]);
  const [query, setQuery] = React.useState("");
  const [mode, setMode] = React.useState<Mode>("edit");
  const [history, setHistory] = React.useState<ReviewRecord[]>([]);
  const [busy, setBusy] = React.useState(false);
  const [listState, setListState] = React.useState<"loading" | "ready" | "error">("loading");
  const [historyState, setHistoryState] = React.useState<"loading" | "ready" | "error">("loading");
  const [problem, setProblem] = React.useState("");
  const [sidebar, setSidebar] = React.useState(false);
  const [onlyChanges, setOnlyChanges] = React.useState(false);
  const [line, setLine] = React.useState(1);
  const [jump, setJump] = React.useState(0);
  const [refresh, setRefresh] = React.useState(0);
  const dirty = doc !== base;
  const disabled = busy || doc.locked;
  const labels = modes();
  const chunks = React.useMemo(
    () => (mode === "edit" ? [] : compareLines(doc.before, doc.after)),
    [doc.before, doc.after, mode],
  );
  const changed = chunks.filter((c) => c.changed);
  const pending = changed.filter((c) => !doc.decisions[c.id]).length;
  const accepted = changed.filter((c) => doc.decisions[c.id] === "accept").length;
  const [annotation, setAnnotation] = React.useState<string | null>(null);
  const deferred = React.useDeferredValue(query);
  const { hits, truncated } = React.useMemo(() => searchReviews(docs, deferred), [docs, deferred]);
  const result = mode === "result" ? composeReview(chunks, doc.decisions) : "";
  const errorText = t("Local review storage unavailable");
  const currentId = doc.id;
  const allowDiscard = React.useCallback(
    () => !busy && (!dirty || window.confirm(t("Discard unsaved changes?"))),
    [dirty, busy],
  );
  React.useLayoutEffect(() => {
    blockClose.current = () => !allowDiscard();
    const guard = (e: BeforeUnloadEvent) => {
      if (dirty || busy) {
        e.preventDefault();
        e.returnValue = "";
      }
    };
    window.addEventListener("beforeunload", guard);
    return () => {
      window.removeEventListener("beforeunload", guard);
      blockClose.current = () => false;
    };
  }, [allowDiscard, blockClose, dirty, busy]);
  React.useEffect(() => {
    if (bound) return;
    let valid = true;
    setListState("loading");
    listReviews(key)
      .then((items) => {
        if (valid) {
          setDocs(items);
          setListState("ready");
        }
      })
      .catch(() => {
        if (valid) {
          setDocs([]);
          setListState("error");
        }
      });
    return () => {
      valid = false;
    };
  }, [key, refresh, errorText, bound]);
  React.useEffect(() => {
    let valid = true;
    if (mode === "history") {
      setHistory([]);
      setHistoryState("loading");
      reviewHistory(key, currentId)
        .then((items) => {
          if (valid) {
            setHistory(items);
            setHistoryState("ready");
          }
        })
        .catch(() => {
          if (valid) setHistoryState("error");
        });
    }
    return () => {
      valid = false;
    };
  }, [key, currentId, mode, refresh, errorText]);
  function navigate(next: Mode, at = 1) {
    if (next === "history" && mode !== "history") setHistoryState("loading");
    setMode(next);
    setLine(at);
    setJump((n) => n + 1);
    setSidebar(false);
  }
  function choose(next: ReviewRecord, hit?: TextHit) {
    if (!allowDiscard()) return;
    setDoc(next);
    setBase(next);
    setProblem("");
    setOnlyChanges(false);
    setAnnotation(null);
    setHistory([]);
    navigate(hit ? (hit.side === "title" ? "edit" : hit.side) : next.version ? "compare" : "edit", hit?.line);
  }
  function updateText(side: "before" | "after", text: string, filename?: string) {
    if (disabled || (bound && side === "before") || doc[side] === text) return;
    if (
      (Object.keys(doc.decisions).length || Object.keys(doc.sections ?? {}).length) &&
      !window.confirm(t("Editing either text clears its review decisions and section notes. Continue?"))
    )
      return;
    setAnnotation(null);
    setDoc((prev) =>
      prev.id === currentId && !prev.locked
        ? {
            ...prev,
            [side]: text,
            sourceLine: side === "before" ? undefined : prev.sourceLine,
            decisions: {},
            sections: {},
            title: prev.title || filename || "",
          }
        : prev,
    );
  }
  async function save(next: ReviewRecord, action?: SaveAction) {
    if (busy || !next.title.trim()) return;
    if (bound && (next.before !== bound.record.before || next.id !== bound.record.id || action?.kind === "review"))
      return;
    setBusy(true);
    setProblem("");
    try {
      const stored = await saveReview(key, doc.id, base.version, next, action);
      bound?.onStored(stored);
      setBase(stored);
      setDoc(stored);
      setAnnotation(null);
      setDocs((old) => [stored, ...old.filter((item) => item.id !== stored.id)]);
      setRefresh((n) => n + 1);
    } catch (e) {
      setProblem(
        e instanceof Error && ["locked", "conflict"].includes(e.message)
          ? t("Another tab changed this review. Reload before saving.")
          : errorText,
      );
      setRefresh((n) => n + 1);
    } finally {
      setBusy(false);
    }
  }
  const text = mode === "before" ? doc.before : mode === "after" ? doc.after : result;
  return (
    <>
      {bound ? (
        <div className="flex flex-wrap items-center gap-2 border-b px-3 py-1.5" data-testid="bound-document">
          <Button
            size="xs"
            type="button"
            variant="outline"
            data-testid="review-return-feature"
            onClick={bound.leave}
            disabled={busy}
          >
            <ChevronLeft />
            {t("Single feature")}
          </Button>
          <span className="truncate text-xs text-muted-foreground">
            {t("Text review")} · {bound.record.title}
          </span>
        </div>
      ) : (
        <div className="flex min-w-0 flex-wrap items-center gap-2 border-b py-2 pl-3 pr-12">
          <Button
            data-testid="review-library"
            className="md:hidden"
            size="icon-sm"
            variant="ghost"
            aria-label={t("Documents")}
            onClick={() => setSidebar((v) => !v)}
          >
            <Files />
          </Button>
          <DialogTitle className="flex items-center gap-2 text-sm tracking-normal">
            <Columns2 className="size-4 text-teal-600 dark:text-teal-400" />
            {t("Text review")}
          </DialogTitle>
          {onCatalog && (
            <Button type="button" size="xs" variant="outline" onClick={onCatalog} data-testid="review-catalog">
              <Files />
              {t("Build library")}
            </Button>
          )}
          <DialogDescription className="min-w-0 text-xs">
            {desktop
              ? t("Local to this app · Source files unchanged")
              : t("Local to this browser · Source files unchanged")}
          </DialogDescription>
        </div>
      )}
      <div className="relative flex min-h-0 flex-1">
        {!bound && (
          <aside
            className={cn(
              "min-h-0 w-64 shrink-0 flex-col gap-2 border-r bg-muted/20 p-3 md:flex",
              sidebar
                ? "absolute inset-y-0 left-0 z-10 flex max-w-full bg-popover shadow-md md:static md:shadow-none"
                : "hidden",
            )}
          >
            <Button
              size="sm"
              variant="outline"
              data-testid="review-new"
              disabled={busy}
              onClick={() => {
                setQuery("");
                choose(fresh());
              }}
            >
              <FilePlus2 />
              {t("New review")}
            </Button>
            <div className="relative">
              <Search className="absolute top-2.5 left-2.5 size-4 text-muted-foreground" />
              <Input
                data-testid="review-search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder={t("Search saved texts")}
                aria-label={t("Search saved texts")}
                className="pl-8 text-xs"
              />
            </div>
            <div className="flex items-center justify-between text-xs text-muted-foreground">
              {deferred ? t("Matches") : t("Documents")}
              <span>{deferred ? hits.length + (truncated ? "+" : "") : docs.length}</span>
            </div>
            <div className="min-h-0 flex-1 space-y-1 overflow-auto">
              {!deferred &&
                docs.map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    data-testid="review-doc"
                    className={cn(
                      "block w-full rounded-md px-2 py-2 text-left text-xs hover:bg-muted",
                      item.id === doc.id && "bg-accent",
                    )}
                    disabled={busy}
                    onClick={() => choose(item)}
                  >
                    <span className="flex items-center gap-1 font-medium">
                      <span className="flex-1 truncate">{item.title}</span>
                      {item.locked && <LockKeyhole className="size-3" />}
                    </span>
                    <span className="mt-1 block text-muted-foreground">
                      v{item.version} · {new Date(item.updatedAt).toLocaleString(intlLocale)}
                    </span>
                  </button>
                ))}
              {deferred &&
                hits.map((hit, i) => (
                  <button
                    type="button"
                    data-testid="review-hit"
                    key={i}
                    className="block w-full rounded-md p-2 text-left text-xs hover:bg-muted"
                    disabled={busy}
                    onClick={() => {
                      const item = docs.find((d) => d.id === hit.id);
                      if (item) choose(item, hit);
                    }}
                  >
                    <span className="block truncate font-medium">{docs.find((d) => d.id === hit.id)?.title}</span>
                    <span className="text-muted-foreground">
                      {hit.side === "title" ? t("Title") : labels[hit.side]} · {hit.line}:{hit.column}
                    </span>
                    <span className="mt-1 line-clamp-2 break-all font-mono">{hit.excerpt}</span>
                  </button>
                ))}
              {listState === "loading" && <p className="p-2 text-xs text-muted-foreground">{t("Loading…")}</p>}
              {listState === "ready" && deferred && !hits.length && (
                <p className="p-2 text-xs text-muted-foreground">{t("No matches")}</p>
              )}
              {listState === "ready" && !deferred && !docs.length && (
                <p className="p-2 text-xs text-muted-foreground">{t("No saved reviews")}</p>
              )}
            </div>
          </aside>
        )}
        <section className="flex min-h-0 min-w-0 flex-1 flex-col">
          {mode !== "collection" && (
            <div className="flex flex-wrap items-center gap-1.5 border-b p-2">
              <Input
                data-testid="review-title"
                className="h-8 min-w-32 flex-1 text-sm font-medium"
                aria-label={t("Title")}
                placeholder={t("Review title")}
                readOnly={disabled || !!bound}
                value={doc.title}
                onChange={(e) => setDoc({ ...doc, title: e.target.value })}
              />
              <span data-testid="review-version" className="px-1 font-mono text-xs text-muted-foreground">
                v{doc.version}
                {dirty ? " *" : ""}
              </span>
              {(!bound || doc.locked) && (
                <Button
                  data-testid={doc.locked ? "review-unlock" : "review-lock"}
                  variant="outline"
                  size="icon-sm"
                  title={doc.locked ? t("Unlock") : t("Lock")}
                  aria-label={doc.locked ? t("Unlock") : t("Lock")}
                  disabled={busy || dirty || !doc.version}
                  onClick={() => void save({ ...doc, locked: !doc.locked })}
                >
                  {doc.locked ? <LockKeyhole /> : <LockKeyholeOpen />}
                </Button>
              )}
              <Button
                size="sm"
                data-testid="review-save"
                disabled={disabled || !doc.title.trim() || (!dirty && !!doc.version)}
                onClick={() => void save(doc)}
              >
                <Save />
                {t("Save")}
              </Button>
            </div>
          )}
          {(listState === "error" || (mode === "history" && historyState === "error")) && (
            <div role="alert" className="flex flex-wrap items-center gap-2 border-b px-3 py-2 text-xs text-destructive">
              {errorText}
              <Button size="xs" variant="outline" onClick={() => setRefresh((n) => n + 1)}>
                {t("Reload")}
              </Button>
            </div>
          )}
          {problem && (
            <div
              role="alert"
              className="flex flex-wrap items-center justify-between gap-1 border-b p-2 text-xs text-destructive"
            >
              {problem}
              <Button
                size="xs"
                variant="outline"
                disabled={busy}
                onClick={async () => {
                  if (!allowDiscard()) return;
                  setBusy(true);
                  try {
                    const data = await listReviews(key);
                    const latest = data.find((d) => d.id === doc.id);
                    if (latest) {
                      bound?.onStored(latest);
                      setDoc(latest);
                      setBase(latest);
                      setAnnotation(null);
                      setHistory([]);
                      navigate("compare");
                    }
                    setProblem("");
                    setRefresh((n) => n + 1);
                  } catch {
                    setProblem(errorText);
                  } finally {
                    setBusy(false);
                  }
                }}
              >
                {t("Reload")}
              </Button>
            </div>
          )}
          <div className="flex flex-wrap gap-1 border-b p-1.5">
            {(Object.keys(labels) as Mode[])
              .filter((id) => !bound || (id !== "collection" && id !== "outcome"))
              .map((id) => (
                <Button
                  size="xs"
                  disabled={busy || (id === "collection" && (dirty || !docs.length))}
                  key={id}
                  data-testid={"review-" + (id === "before" || id === "after" ? "view-" : "") + id}
                  aria-pressed={mode === id}
                  variant={mode === id ? "secondary" : "ghost"}
                  onClick={() => navigate(id)}
                >
                  {id === "history" ? (
                    <History />
                  ) : id === "compare" ? (
                    <Columns2 />
                  ) : id === "note" ? (
                    <NotebookPen />
                  ) : null}
                  {labels[id]}
                </Button>
              ))}
          </div>
          {mode === "outcome" && (
            <OutcomePanel
              doc={doc}
              busy={busy}
              dirty={dirty}
              download={download}
              jump={(at) => navigate("before", at)}
              review={() => void save(doc, { kind: "review" })}
              edit={(name, value) =>
                setDoc((prev) => ({
                  ...prev,
                  [name]: value,
                  ...(name === "question" ? { sourceLine: undefined } : {}),
                }))
              }
            />
          )}
          {mode === "collection" && listState === "ready" && (
            <ReadingCollection docs={docs} open={choose} download={download} />
          )}
          {mode === "edit" && (
            <div className="grid min-h-0 flex-1 grid-rows-2 divide-y sm:grid-cols-2 sm:grid-rows-1 sm:divide-x sm:divide-y-0">
              {(["before", "after"] as const).map((side) => (
                <Editor
                  key={doc.id + side}
                  side={side}
                  value={doc[side]}
                  disabled={disabled || (!!bound && side === "before")}
                  change={(value, filename) => updateText(side, value, filename)}
                />
              ))}
            </div>
          )}
          {mode === "note" && (
            <div className="min-h-0 flex-1 divide-y overflow-y-auto">
              <Textarea
                key={jump}
                aria-label={labels.note}
                className="min-h-36 resize-y rounded-none border-none p-4 leading-7"
                value={doc.note}
                readOnly={disabled}
                placeholder={t("Logic notes")}
                onChange={(e) => setDoc({ ...doc, note: e.target.value })}
              />
              {changed.map(
                (c) =>
                  doc.sections?.[c.id] && (
                    <div className="space-y-2 p-3" key={c.id}>
                      <div className="flex flex-wrap gap-1">
                        <Button
                          size="xs"
                          variant="outline"
                          data-testid="review-note-source"
                          onClick={() => navigate("before", c.oldLine)}
                        >
                          <ChevronLeft />
                          {labels.before} · L{c.oldLine}
                        </Button>
                        <Button size="xs" variant="outline" onClick={() => navigate("after", c.newLine)}>
                          {labels.after} · L{c.newLine}
                          <ChevronRight />
                        </Button>
                      </div>
                      <p data-testid="review-section-note" className="whitespace-pre-wrap break-words text-sm">
                        {doc.sections[c.id]}
                      </p>
                    </div>
                  ),
              )}
            </div>
          )}
          {(mode === "compare" || mode === "result") && (
            <div className="flex flex-wrap items-center gap-2 border-b bg-muted/20 px-3 py-1.5 text-xs tabular-nums">
              <span>{t("{count} changes", { count: changed.length })}</span>
              <span className="text-emerald-700 dark:text-emerald-400">
                {t("{count} accepted", { count: accepted })}
              </span>
              <span className="text-muted-foreground">{t("{count} pending", { count: pending })}</span>
              {mode === "compare" ? (
                <Button
                  variant={onlyChanges ? "secondary" : "ghost"}
                  size="xs"
                  aria-pressed={onlyChanges}
                  onClick={() => setOnlyChanges((v) => !v)}
                >
                  <ListFilter />
                  {t("Changes only")}
                </Button>
              ) : (
                pending > 0 && (
                  <span className="text-amber-700 dark:text-amber-400">
                    {t("Pending changes keep the original text")}
                  </span>
                )
              )}
            </div>
          )}
          {mode === "compare" && (
            <div className="min-h-0 flex-1 overflow-auto">
              {!changed.length && (
                <div className="border-b p-3 text-xs text-muted-foreground">{t("No differences")}</div>
              )}
              {chunks
                .filter((c) => c.changed || !onlyChanges)
                .map((c) => (
                  <div key={c.id} className="border-b" data-testid={c.changed ? "review-change" : undefined}>
                    {c.changed && (
                      <div className="flex flex-wrap items-center gap-1 px-2 py-1 text-xs">
                        <span className="mr-auto font-mono text-muted-foreground">
                          L{c.oldLine} → L{c.newLine}
                        </span>
                        <Button
                          data-testid="review-annotate"
                          aria-label={t("Section notes")}
                          title={t("Section notes")}
                          aria-expanded={annotation === c.id}
                          onClick={() => setAnnotation(annotation === c.id ? null : c.id)}
                          size="icon-xs"
                          variant={doc.sections?.[c.id] ? "secondary" : "ghost"}
                        >
                          <NotebookPen />
                        </Button>
                        {(["accept", "reject"] as const).map((value) => (
                          <Button
                            key={value}
                            size="xs"
                            variant={doc.decisions[c.id] === value ? "secondary" : "ghost"}
                            aria-pressed={doc.decisions[c.id] === value}
                            data-testid={"review-" + value}
                            disabled={disabled}
                            onClick={() => setDoc({ ...doc, decisions: { ...doc.decisions, [c.id]: value } })}
                          >
                            {value === "accept" ? (
                              <Check className="text-emerald-600" />
                            ) : (
                              <X className="text-rose-600" />
                            )}
                            {value === "accept" ? t("Accept") : t("Reject")}
                          </Button>
                        ))}
                        <Button
                          variant="ghost"
                          size="icon-xs"
                          title={t("Undo")}
                          aria-label={t("Undo")}
                          disabled={disabled || !doc.decisions[c.id]}
                          onClick={() => {
                            const decisions = { ...doc.decisions };
                            delete decisions[c.id];
                            setDoc({ ...doc, decisions });
                          }}
                        >
                          <RotateCcw />
                        </Button>
                      </div>
                    )}
                    {c.changed && annotation === c.id && (
                      <Textarea
                        data-testid="review-section"
                        className="rounded-none border-x-0 px-3 text-xs"
                        placeholder={t("Section notes")}
                        aria-label={t("Section notes")}
                        readOnly={disabled}
                        value={doc.sections?.[c.id] ?? ""}
                        onChange={(event) => {
                          const sections = { ...doc.sections };
                          if (event.target.value) sections[c.id] = event.target.value;
                          else delete sections[c.id];
                          setDoc({ ...doc, sections });
                        }}
                      />
                    )}
                    <div className="grid min-w-0 divide-y sm:grid-cols-2 sm:divide-x sm:divide-y-0">
                      {(["before", "after"] as const).map((side) => (
                        <div
                          key={side}
                          className={cn(
                            "min-w-0 px-3 py-1.5",
                            c.changed && (side === "before" ? "bg-rose-500/10" : "bg-emerald-500/10"),
                          )}
                        >
                          <span className="text-[11px] text-muted-foreground">
                            {labels[side]} · L{side === "before" ? c.oldLine : c.newLine}
                          </span>
                          <pre className="whitespace-pre-wrap font-mono text-xs leading-5 [overflow-wrap:anywhere]">
                            {c[side] || "∅"}
                          </pre>
                        </div>
                      ))}
                    </div>
                  </div>
                ))}
            </div>
          )}
          {mode === "history" && (
            <div className="min-h-0 flex-1 divide-y overflow-y-auto">
              {historyState === "loading" && <p className="p-4 text-xs text-muted-foreground">{t("Loading…")}</p>}
              {historyState === "ready" && !history.length && (
                <p className="p-4 text-xs text-muted-foreground">{t("No saved reviews")}</p>
              )}
              {history.map((item, idx) => (
                <details className="p-3 text-xs" key={item.version}>
                  <summary data-testid={"review-history-" + item.version} className="cursor-pointer break-all">
                    v{item.version} · {item.title} · {new Date(item.updatedAt).toLocaleString(intlLocale)}{" "}
                    {item.locked ? t("Locked") : ""}
                  </summary>
                  <ReviewVersionDiff current={item} previous={history[idx + 1]} />
                  {item.question && (
                    <p className="mt-2 whitespace-pre-wrap break-words">
                      {item.question} · {outcomeLabel(item)}
                      <br />
                      {item.answer}
                    </p>
                  )}
                  {item.restoredFrom && <p>{t("Restored from v{version}", { version: item.restoredFrom })}</p>}
                  <div className="mt-3 flex flex-wrap gap-2">
                    <Button
                      data-testid={"review-restore-" + item.version}
                      variant="outline"
                      size="xs"
                      disabled={disabled || dirty || item.version === base.version}
                      onClick={() => void save(doc, { kind: "restore", version: item.version })}
                    >
                      <RotateCcw />
                      {t("Restore as new version")}
                    </Button>
                  </div>
                  <pre className="mt-2 whitespace-pre-wrap [overflow-wrap:anywhere]">{item.note}</pre>
                  {Object.entries(item.sections ?? {}).map(([id, note]) => (
                    <p key={id} className="mt-2 whitespace-pre-wrap [overflow-wrap:anywhere]">
                      {id} · {note}
                    </p>
                  ))}
                  <pre className="mt-2 whitespace-pre-wrap font-mono [overflow-wrap:anywhere]">{item.after}</pre>
                </details>
              ))}
            </div>
          )}
          {(mode === "before" || mode === "after" || mode === "result") && (
            <>
              <TextPage key={jump} text={text} line={line} />
              <div className="flex justify-end border-t p-2">
                <Button
                  size="sm"
                  variant="outline"
                  data-testid="review-export"
                  onClick={() => download((doc.title || "review") + "." + mode, text)}
                >
                  <Download />
                  {t("Export text")}
                </Button>
              </div>
            </>
          )}
        </section>
      </div>
    </>
  );
}
