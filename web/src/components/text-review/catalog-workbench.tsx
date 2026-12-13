"use client";
import * as React from "react";
import {
  ArrowLeft,
  BookOpen,
  CheckCircle2,
  CircleDashed,
  Download,
  FileCheck2,
  FileJson2,
  FolderOpen,
  GitCompare,
  History,
  Layers,
  ListChecks,
  RefreshCw,
  Save,
  ScanLine,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { DialogTitle, DialogDescription } from "@/components/ui/dialog";
import { t, intlLocale } from "@/i18n";
import { cn } from "@/lib/utils";
import { parseBuildCatalog, diffBuildCatalog, exampleCatalog, type BuildCatalog } from "./build-catalog";
import {
  loadCatalogs,
  importCatalog,
  reviewScope,
  selectedFeatures,
  attachedModules,
  featureRecord,
  digest,
  type CatalogEntry,
} from "./catalog-records";
import { citedLine, outcomeStatus, listReviews, saveReview, reviewHistory, type ReviewRecord } from "./review-store";
import { OutcomePanel, outcomeLabel } from "./review-outcome";
import { ReviewVersionDiff } from "./review-version-diff";
import { revisionSummary } from "./line-review";
import { CatalogAssistant } from "./catalog-assistant";

export type BoundDocument = {
  scope: string;
  record: ReviewRecord;
  blockClose: React.MutableRefObject<() => boolean>;
  onStored: (row: ReviewRecord) => void;
  leave: () => void;
};
type Props = {
  renderDocument: (binding: BoundDocument) => React.ReactNode;
  owner: string;
  back: () => void;
  blockClose: React.MutableRefObject<() => boolean>;
  download: (name: string, text: string) => void;
};
const inputClass = "h-8 min-w-0 max-w-full rounded-md border bg-background px-2 text-xs";
const buildName = (b: CatalogEntry) => b.catalog.appId + " · " + b.catalog.version + " · " + b.fingerprint.slice(0, 8);
const priorityClass = (record: ReviewRecord) =>
  ({
    reviewed: "text-emerald-600 dark:text-emerald-400",
    blocked: "text-amber-600 dark:text-amber-400",
    conflict: "text-destructive",
    unanswered: "text-muted-foreground",
    partial: "text-amber-600 dark:text-amber-400",
    ready: "text-blue-600 dark:text-blue-400",
  })[outcomeStatus(record)];

function exportSnapshot(build: CatalogEntry, selected: string | null, docs: Map<string, ReviewRecord>) {
  const cat = build.catalog;
  const features = selectedFeatures(cat, selected).map((f) => {
    const record = featureRecord(f, docs.get(f.id));
    return {
      id: f.id,
      title: f.title,
      modules: f.moduleIds,
      version: record.version || null,
      document: record.version ? revisionSummary(record.before, record.after, record.decisions) : null,
      restoredFrom: record.restoredFrom ?? null,
      question: record.question || null,
      answer: record.answer || null,
      status: outcomeStatus(record),
      answerAt: record.answerAt ?? null,
      updatedAt: record.updatedAt || null,
      unresolved: record.unresolved || null,
      blocker: record.blocker || null,
      conflict: record.conflict || null,
      source: citedLine(record).trim() ? { line: Number(record.sourceLine), text: citedLine(record) } : null,
    };
  });
  return JSON.stringify(
    {
      schema: "release-review/3",
      scope: selected === null ? "catalog" : "feature",
      appId: cat.appId,
      version: cat.version,
      declaredSha256: cat.sha256 ?? null,
      documentSha256: build.fingerprint,
      generatedAt: new Date().toISOString(),
      modules: attachedModules(cat, selected),
      features,
    },
    null,
    2,
  );
}

export function CatalogWorkbench({ owner, back, blockClose, download, renderDocument }: Props) {
  const [builds, setBuilds] = React.useState<CatalogEntry[]>([]);
  const [selected, setSelected] = React.useState("");
  const [pending, setPending] = React.useState(true);
  const [failure, setFailure] = React.useState(false);
  const [stamp, reload] = React.useReducer((n: number) => n + 1, 0);
  const [fileError, setFileError] = React.useState("");
  const [hash, setHash] = React.useState("");
  const input = React.useRef<HTMLInputElement>(null);
  const apk = React.useRef<HTMLInputElement>(null);
  const active = builds.find((b) => b.fingerprint === selected);
  const guard = React.useRef(() => false);
  React.useLayoutEffect(() => {
    blockClose.current = () => pending || guard.current();
    return () => {
      blockClose.current = () => false;
    };
  }, [pending, blockClose]);
  React.useEffect(() => {
    let live = true;
    setPending(true);
    setFailure(false);
    loadCatalogs(owner)
      .then((items) => {
        if (live) {
          setBuilds(items);
          setSelected((k) => (items.some((b) => b.fingerprint === k) ? k : (items[0]?.fingerprint ?? "")));
        }
      })
      .catch(() => {
        if (live) setFailure(true);
      })
      .finally(() => {
        if (live) setPending(false);
      });
    return () => {
      live = false;
    };
  }, [owner, stamp]);
  function select(id: string) {
    if (pending || guard.current()) return;
    setSelected(id);
    setHash("");
    setFileError("");
  }
  async function add(data: File | BuildCatalog) {
    if (pending || guard.current()) return;
    setFileError("");
    setPending(true);
    try {
      if (data instanceof File && data.size > 8 * 1024 * 1024) throw Error("size");
      const catalog = parseBuildCatalog(
        data instanceof File
          ? new TextDecoder("utf-8", { fatal: true }).decode(await data.arrayBuffer())
          : JSON.stringify(data),
      );
      const entry = await importCatalog(owner, catalog);
      setBuilds((old) => [entry, ...old.filter((b) => b.fingerprint !== entry.fingerprint)]);
      setSelected(entry.fingerprint);
      setHash("");
      setFailure(false);
    } catch {
      setFileError(t("Could not import the build catalog. Check the JSON file and size."));
    } finally {
      setPending(false);
    }
  }
  async function check(file: File) {
    if (!active || pending) return;
    setFileError("");
    setHash("");
    setPending(true);
    try {
      if (!file.size || file.size > 128 * 1024 * 1024) throw Error("size");
      setHash(await digest(await file.arrayBuffer()));
    } catch {
      setFileError(t("Cannot read this file. Limit: 128 MiB."));
    } finally {
      setPending(false);
    }
  }
  const mismatch = !!hash && !!active?.catalog.sha256 && active.catalog.sha256.toLowerCase() !== hash;
  return (
    <div data-testid="catalog-workbench" className="flex h-full min-h-0 min-w-0 flex-col overflow-hidden text-sm">
      <header className="flex flex-wrap items-center gap-2 border-b px-3 py-2 pr-12">
        <Button
          data-testid="catalog-close"
          size="icon-sm"
          variant="ghost"
          aria-label={t("Back")}
          title={t("Back")}
          disabled={pending}
          onClick={() => {
            if (!guard.current()) back();
          }}
        >
          <ArrowLeft />
        </Button>
        <DialogTitle className="flex items-center gap-2 text-sm">
          <Layers className="size-4 text-teal-600" />
          {t("Build library")}
        </DialogTitle>
        <DialogDescription className="sr-only">{t("Build library")}</DialogDescription>
        {active && (
          <select
            className={cn(inputClass, "w-56 flex-auto sm:flex-none")}
            data-testid="catalog-version"
            aria-label={t("Build version")}
            disabled={pending}
            value={selected}
            onChange={(e) => select(e.target.value)}
          >
            {builds.map((b) => (
              <option key={b.fingerprint} value={b.fingerprint}>
                {buildName(b)}
              </option>
            ))}
          </select>
        )}
        <input
          hidden
          type="file"
          ref={input}
          accept=".json,application/json"
          onChange={(e) => {
            const f = e.target.files?.[0];
            e.target.value = "";
            if (f) void add(f);
          }}
        />
        <input
          hidden
          type="file"
          ref={apk}
          accept=".apk"
          onChange={(e) => {
            const f = e.target.files?.[0];
            e.target.value = "";
            if (f) void check(f);
          }}
        />
        <Button
          size="xs"
          variant="outline"
          data-testid="catalog-import"
          disabled={pending}
          onClick={() => input.current?.click()}
        >
          <FolderOpen />
          {t("Import catalog")}
        </Button>
        <Button
          size="xs"
          variant="ghost"
          disabled={pending}
          onClick={() => download("catalog.example.json", JSON.stringify(exampleCatalog, null, 2))}
        >
          <FileJson2 />
          {t("Template")}
        </Button>
        {active && (
          <Button size="xs" variant="ghost" disabled={pending} onClick={() => apk.current?.click()}>
            <ScanLine />
            {t("Check APK fingerprint")}
          </Button>
        )}
      </header>
      {pending && (
        <p role="status" className="p-2 text-xs">
          {t("Loading…")}
        </p>
      )}
      {failure && (
        <div role="alert" className="p-3 text-destructive">
          {t("Local review storage unavailable")}{" "}
          <Button size="xs" onClick={reload}>
            <RefreshCw />
            {t("Reload")}
          </Button>
        </div>
      )}
      {fileError && (
        <div role="alert" className="border-b p-2 text-xs text-destructive">
          {fileError}
        </div>
      )}
      {hash && (
        <div
          role="status"
          className={cn(
            "border-b px-3 py-1.5 text-xs break-all",
            mismatch ? "text-destructive" : "text-muted-foreground",
          )}
        >
          {!active?.catalog.sha256
            ? t("No declared fingerprint")
            : mismatch
              ? t("Fingerprint mismatch")
              : t("Fingerprint matches")}{" "}
          · SHA-256 {hash}
        </div>
      )}
      {!active && !failure && !pending && (
        <div className="flex flex-1 flex-col items-center justify-center gap-3 p-4 text-center">
          <Layers className="size-9 text-muted-foreground" />
          <strong>{t("No saved builds")}</strong>
          <Button data-testid="catalog-example" onClick={() => void add(exampleCatalog)}>
            <BookOpen />
            {t("Open sample catalog")}
          </Button>
        </div>
      )}
      {active && (
        <BuildPanel
          key={active.fingerprint}
          owner={owner}
          build={active}
          builds={builds}
          guard={guard}
          renderDocument={renderDocument}
          download={download}
          suspended={pending || mismatch}
        />
      )}
    </div>
  );
}

type PanelProps = Pick<Props, "owner" | "download" | "renderDocument"> & {
  build: CatalogEntry;
  builds: CatalogEntry[];
  guard: Props["blockClose"];
  suspended: boolean;
};
function BuildPanel({ owner, download, build, builds, guard, suspended, renderDocument }: PanelProps) {
  const { catalog, fingerprint } = build;
  const scope = reviewScope(owner, fingerprint);
  const [selected, setSelected] = React.useState<string | null>(null);
  const [base, setBase] = React.useState("");
  const [records, setRecords] = React.useState(new Map<string, ReviewRecord>());
  const [draft, setDraft] = React.useState<ReviewRecord | null>(null);
  const [history, setHistory] = React.useState<ReviewRecord[]>([]);
  const [section, setSection] = React.useState<"answer" | "source" | "history" | "assistant">("answer");
  const [state, setState] = React.useState<"loading" | "ready" | "failed" | "saving">("loading");
  const [historyError, setHistoryError] = React.useState(false);
  const [issue, setIssue] = React.useState("");
  const [epoch, refresh] = React.useReducer((n: number) => n + 1, 0);
  const busy = state === "saving" || suspended;
  const feature = selected === null ? undefined : catalog.features.find((row) => row.id === selected);
  const current = feature && featureRecord(feature, records.get(feature.id));
  const doc = draft ?? current;
  const [editing, setEditing] = React.useState(false);
  const documentGuard = React.useRef(() => false);
  const pendingChanges = React.useMemo(
    () => (doc ? revisionSummary(doc.before, doc.after, doc.decisions).pending : 0),
    [doc?.before, doc?.after, doc?.decisions],
  );
  const canReview = doc && !pendingChanges && draft === null && outcomeStatus(doc) === "ready";
  const [line, setLine] = React.useState(1);
  const [q, setQ] = React.useState("");
  const alternatives = builds.filter((b) => b.catalog.appId === catalog.appId && b.fingerprint !== fingerprint);
  const baseline = alternatives.find((b) => b.fingerprint === base);
  const diff = React.useMemo(
    () => (baseline ? diffBuildCatalog(baseline.catalog, catalog) : null),
    [baseline, catalog],
  );
  React.useEffect(() => {
    if (!draft && state !== "saving") return;
    const warn = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      e.returnValue = "";
    };
    window.addEventListener("beforeunload", warn);
    return () => window.removeEventListener("beforeunload", warn);
  }, [draft, state]);
  const blocked = React.useCallback(
    () =>
      state === "saving" ||
      (editing && documentGuard.current()) ||
      (draft !== null && !window.confirm(t("Discard unsaved changes?"))),
    [state, draft, editing],
  );
  React.useLayoutEffect(() => {
    guard.current = blocked;
    return () => {
      guard.current = () => false;
    };
  }, [guard, blocked]);
  React.useEffect(() => {
    let live = true;
    setState("loading");
    setIssue("");
    listReviews(scope)
      .then((rows) => {
        if (!live) return;
        const map = new Map(rows.map((x) => [x.id, x]));
        for (const f of catalog.features) featureRecord(f, map.get(f.id));
        setRecords(map);
        setState("ready");
      })
      .catch(() => {
        if (live) setState("failed");
      });
    return () => {
      live = false;
    };
  }, [scope, catalog, epoch]);
  React.useEffect(() => {
    let live = true;
    setHistoryError(false);
    setHistory([]);
    if (selected !== null && section === "history") {
      reviewHistory(scope, selected)
        .then((rows) => {
          if (live) setHistory(rows);
        })
        .catch(() => {
          if (live) setHistoryError(true);
        });
    }
    return () => {
      live = false;
    };
  }, [scope, selected, section, doc?.version, epoch]);
  function choose(id: string | null) {
    if (busy || blocked()) return;
    setDraft(null);
    setIssue("");
    setSelected(id);
    setSection("answer");
    setLine(1);
  }
  async function save(confirm = false) {
    if (busy || !doc || !current || !feature || state !== "ready" || (confirm && !canReview)) return;
    setState("saving");
    setIssue("");
    try {
      const saved = await saveReview(scope, feature.id, current.version, doc, confirm ? { kind: "review" } : undefined);
      setRecords((old) => new Map(old).set(saved.id, saved));
      setDraft(null);
    } catch (e) {
      setIssue(
        e instanceof Error && e.message === "conflict"
          ? t("Another tab changed this review. Reload before saving.")
          : t("Local review storage unavailable"),
      );
    } finally {
      setState("ready");
    }
  }
  if (state === "loading")
    return (
      <p role="status" className="p-4">
        {t("Loading…")}
      </p>
    );
  if (state === "failed")
    return (
      <p role="alert" className="p-4">
        {t("Local review storage unavailable")}{" "}
        <Button onClick={refresh}>
          <RefreshCw />
          {t("Reload")}
        </Button>
      </p>
    );
  if (editing && feature && current)
    return renderDocument({
      scope,
      record: current,
      blockClose: documentGuard,
      onStored: (row) => {
        const valid = featureRecord(feature, row);
        setRecords((old) => new Map(old).set(feature.id, valid));
        setIssue("");
      },
      leave: () => {
        if (!documentGuard.current()) {
          setEditing(false);
          setSection("answer");
          refresh();
        }
      },
    });
  const visible = catalog.features.filter((f) =>
    [f.title, f.question, f.id].some((x) => x.toLowerCase().includes(q.trim().toLowerCase())),
  );
  const count = catalog.features.filter(
    (f) => outcomeStatus(featureRecord(f, records.get(f.id))) === "reviewed",
  ).length;
  const tabs = {
    answer: t("Question and answer"),
    source: t("Original text"),
    history: t("History"),
    assistant: t("Local assistant"),
  };
  return (
    <div className="flex min-h-0 min-w-0 flex-1 flex-col">
      <div className="flex flex-wrap items-center gap-2 border-b bg-muted/15 px-3 py-2">
        <div className="flex rounded-md border p-0.5" role="group" aria-label={t("Scope")}>
          <Button
            size="xs"
            variant={selected === null ? "secondary" : "ghost"}
            aria-pressed={selected === null}
            data-testid="catalog-all"
            disabled={busy}
            onClick={() => {
              if (selected !== null) choose(null);
            }}
          >
            <Layers />
            {t("All features")}
          </Button>
          <Button
            size="xs"
            variant={feature ? "secondary" : "ghost"}
            aria-pressed={!!feature}
            data-testid="catalog-focus"
            disabled={busy || (!visible.length && !feature)}
            onClick={() => {
              if (!feature && visible.length) choose(visible[0].id);
            }}
          >
            <ListChecks />
            {t("Single feature")}
          </Button>
        </div>
        {feature ? (
          <span className="min-w-0 flex-1 truncate text-xs font-semibold" title={feature.title}>
            {feature.title}
          </span>
        ) : (
          <span data-testid="catalog-count" className="text-xs tabular-nums text-muted-foreground">
            {t("Reviewed")} {count}/{catalog.features.length}
          </span>
        )}
        <Button
          size="xs"
          data-testid="catalog-report"
          className="ml-auto"
          variant="outline"
          disabled={busy || !!draft || !!issue}
          onClick={() =>
            download(
              catalog.appId + "-" + catalog.version + "-" + (selected ?? "all") + ".json",
              exportSnapshot(build, selected, records),
            )
          }
        >
          <Download />
          {t("Export report")}
        </Button>
      </div>
      {issue && (
        <div role="alert" className="p-2 text-xs text-destructive">
          {issue}{" "}
          <Button
            size="xs"
            disabled={busy}
            onClick={() => {
              if (!blocked()) {
                setDraft(null);
                refresh();
              }
            }}
          >
            <RefreshCw />
            {t("Reload")}
          </Button>
        </div>
      )}
      {!feature || !doc ? (
        <div className="min-h-0 flex-1 overflow-auto">
          <div className="flex flex-wrap items-center gap-2 border-b p-3">
            <input
              className={cn(inputClass, "w-48 flex-1")}
              aria-label={t("Search features")}
              data-testid="catalog-search"
              placeholder={t("Search features")}
              value={q}
              onChange={(e) => setQ(e.target.value)}
            />
            {alternatives.length > 0 && (
              <label className="flex min-w-0 items-center gap-1">
                <GitCompare className="size-4 shrink-0" />
                <select
                  className={cn(inputClass, "w-60")}
                  data-testid="catalog-baseline"
                  aria-label={t("Compare versions")}
                  value={base}
                  onChange={(e) => setBase(e.target.value)}
                >
                  <option value="">{t("Compare versions")}</option>
                  {alternatives.map((b) => (
                    <option key={b.fingerprint} value={b.fingerprint}>
                      {buildName(b)}
                    </option>
                  ))}
                </select>
              </label>
            )}
          </div>
          {diff && (
            <div data-testid="catalog-diff" className="grid gap-3 border-b bg-muted/20 p-3 sm:grid-cols-4">
              {(["added", "removed", "changed", "unchanged"] as const).map((k, i) => (
                <div key={k} className="min-w-0 text-xs">
                  <b>
                    {[t("Added"), t("Removed"), t("Changed"), t("Unchanged")][i]} · {diff[k].length}
                  </b>
                  <div className="max-h-24 overflow-auto break-all text-muted-foreground">{diff[k].join(" · ")}</div>
                </div>
              ))}
            </div>
          )}
          <div className="grid min-w-0 lg:grid-cols-[minmax(0,1fr)_270px]">
            <div className="min-w-0 divide-y lg:border-r">
              {!visible.length && <p className="p-4 text-muted-foreground">{t("No matches")}</p>}
              {visible.map((f) => {
                const row = featureRecord(f, records.get(f.id));
                return (
                  <button
                    key={f.id}
                    data-testid="catalog-feature"
                    disabled={busy}
                    className="flex w-full min-w-0 items-center gap-3 px-4 py-3 text-left hover:bg-muted/40"
                    type="button"
                    onClick={() => choose(f.id)}
                  >
                    {outcomeStatus(row) === "reviewed" ? (
                      <CheckCircle2 className="size-4 shrink-0 text-emerald-600" />
                    ) : (
                      <CircleDashed className="size-4 shrink-0 text-muted-foreground" />
                    )}
                    <span className="min-w-0 flex-1">
                      <span className="block truncate font-medium">{f.title}</span>
                      <span className="block truncate text-xs text-muted-foreground">
                        {row.question || t("Unanswered")}
                      </span>
                    </span>
                    <span className={cn("max-w-[36%] text-right text-xs", priorityClass(row))}>
                      {outcomeLabel(row)}
                      <span className="mt-0.5 block text-[11px] text-muted-foreground">
                        {row.answerAt ? new Date(row.answerAt).toLocaleDateString(intlLocale) : "—"}
                      </span>
                    </span>
                  </button>
                );
              })}
            </div>
            <aside className="min-w-0 space-y-3 p-4 text-xs">
              <h3 className="font-semibold">
                {t("Modules")} · {catalog.modules.length}
              </h3>
              {catalog.modules.map((m) => (
                <div key={m.id} className="break-words">
                  <b>{m.title}</b>
                  <p className="text-muted-foreground">{m.description || t("Unknown")}</p>
                </div>
              ))}
              <div className="border-t pt-3">
                <b>APK SHA-256</b>
                <p className="mt-1 break-all font-mono text-muted-foreground">{catalog.sha256 ?? t("Unknown")}</p>
              </div>
            </aside>
          </div>
        </div>
      ) : (
        <>
          <div className="flex flex-wrap items-center gap-1 border-b px-2 py-1.5">
            {(Object.keys(tabs) as Array<keyof typeof tabs>).map((k) => (
              <Button
                key={k}
                data-testid={"catalog-" + k}
                size="xs"
                aria-pressed={section === k}
                variant={section === k ? "secondary" : "ghost"}
                onClick={() => setSection(k)}
              >
                {k === "history" ? <History /> : k === "answer" ? <FileCheck2 /> : null}
                {tabs[k]}
              </Button>
            ))}
            <Button
              type="button"
              size="xs"
              variant="ghost"
              data-testid="catalog-document"
              disabled={busy || !!draft || !!issue}
              onClick={() => setEditing(true)}
            >
              <BookOpen />
              {t("Text review")}
            </Button>
            <span className="ml-auto text-xs tabular-nums text-muted-foreground">
              v{doc.version}
              {draft ? " *" : ""}
            </span>
            <Button size="xs" data-testid="catalog-save" disabled={busy || !draft} onClick={() => void save()}>
              <Save />
              {t("Save")}
            </Button>
          </div>
          {section === "answer" && (
            <OutcomePanel
              doc={doc}
              dirty={!!draft}
              pendingChanges={pendingChanges}
              busy={busy}
              edit={(name, value) =>
                setDraft({ ...doc, [name]: value, ...(name === "question" ? { sourceLine: undefined } : {}) })
              }
              jump={(n) => {
                setLine(n);
                setSection("source");
              }}
              review={() => void save(true)}
              download={download}
            />
          )}
          {section === "source" && (
            <CatalogSource
              source={doc.before}
              line={line}
              modules={attachedModules(catalog, selected)}
              onUse={(n) => {
                if (!busy) {
                  setDraft({ ...doc, sourceLine: String(n) });
                  setSection("answer");
                }
              }}
            />
          )}
          {section === "history" && (
            <div className="min-h-0 flex-1 divide-y overflow-y-auto">
              {historyError && (
                <p role="alert" className="p-3">
                  {t("Local review storage unavailable")}
                </p>
              )}
              {history.map((r, i) => (
                <details key={r.version} className="p-3 text-xs">
                  <summary className="cursor-pointer">
                    v{r.version} · {outcomeLabel(r)} · {new Date(r.updatedAt).toLocaleString(intlLocale)}
                  </summary>
                  <p className="my-2 whitespace-pre-wrap break-words">{r.answer}</p>
                  <ReviewVersionDiff current={r} previous={history[i + 1]} />
                </details>
              ))}
              {!historyError && !doc.version && <p className="p-3 text-muted-foreground">{t("No saved reviews")}</p>}
            </div>
          )}
          {section === "assistant" && (
            <div className="min-h-0 flex-1 overflow-auto p-3">
              <CatalogAssistant
                key={feature.id}
                source={doc.before}
                question={doc.question ?? ""}
                onUse={(answer, line) => {
                  if (!busy) {
                    setDraft({ ...doc, answer, sourceLine: String(line) });
                    setSection("answer");
                  }
                }}
              />
            </div>
          )}
        </>
      )}
    </div>
  );
}

function CatalogSource({
  source,
  line,
  modules,
  onUse,
}: {
  source: string;
  line: number;
  modules: BuildCatalog["modules"];
  onUse: (n: number) => void;
}) {
  const [page, setPage] = React.useState(Math.max(0, Math.floor((line - 1) / 100)));
  const lines = React.useMemo(() => source.split(/\r\n|[\r\n\u2028\u2029]/), [source]);
  const anchor = React.useRef<HTMLButtonElement>(null);
  React.useEffect(() => {
    anchor.current?.scrollIntoView({ block: "nearest" });
  }, [page, line]);
  return (
    <div data-testid="catalog-source-view" className="min-h-0 flex-1 overflow-auto text-xs">
      <div className="sticky top-0 flex flex-wrap items-center gap-2 border-b bg-popover px-3 py-1.5">
        <span className="min-w-0 flex-1 truncate">{modules.map((m) => m.title).join(" · ")}</span>
        <Button size="xs" variant="ghost" disabled={!page} onClick={() => setPage((p) => p - 1)}>
          {t("Previous page")}
        </Button>
        {page + 1}/{Math.ceil(lines.length / 100)}
        <Button
          size="xs"
          variant="ghost"
          disabled={(page + 1) * 100 >= lines.length}
          onClick={() => setPage((p) => p + 1)}
        >
          {t("Next page")}
        </Button>
      </div>
      {!source.trim() ? (
        <p className="p-3">{t("No text on this line")}</p>
      ) : (
        lines.slice(page * 100, page * 100 + 100).map((text, i) => {
          const n = page * 100 + i + 1;
          return (
            <button
              type="button"
              ref={n === line ? anchor : undefined}
              key={n}
              title={t("Cite this line")}
              data-testid="catalog-cite"
              disabled={!text.trim()}
              onClick={() => onUse(n)}
              className={cn(
                "grid w-full grid-cols-[3rem_minmax(0,1fr)] px-2 py-1 text-left font-mono leading-5 hover:bg-accent",
                line === n && "bg-amber-500/15",
              )}
            >
              <span className="text-muted-foreground">{n}</span>
              <span className="whitespace-pre-wrap break-all">{text}</span>
            </button>
          );
        })
      )}
    </div>
  );
}
