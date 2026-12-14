"use client";

import * as React from "react";
import { ArrowUpRight, BookOpen, Download, NotebookPen } from "lucide-react";
import { Button } from "@/components/ui/button";
import { intlLocale, t } from "@/i18n";
import { compareLines, composeReview } from "./line-review";
import type { ReviewRecord } from "./review-store";

type View = "after" | "result" | "notes";

function readDocument(doc: ReviewRecord, view: View) {
  if (view === "after") return doc.after;
  const chunks = compareLines(doc.before, doc.after);
  if (view === "result") return composeReview(chunks, doc.decisions);
  const notes = chunks.flatMap((chunk) => {
    const text = doc.sections?.[chunk.id];
    return text ? ["L" + chunk.oldLine + " → L" + chunk.newLine + " · " + text] : [];
  });
  return [doc.note, ...notes].filter(Boolean).join("\n\n") || "—";
}

export function ReadingCollection({
  docs,
  open,
  download,
}: {
  docs: ReviewRecord[];
  open: (doc: ReviewRecord) => void;
  download: (name: string, text: string) => void;
}) {
  const [view, setView] = React.useState<View>("after");
  const [limit, setLimit] = React.useState(12);
  const ordered = React.useMemo(() => {
    const order = new Intl.Collator(intlLocale, { numeric: true });
    return [...docs].sort((a, b) => order.compare(a.title, b.title) || a.id.localeCompare(b.id));
  }, [docs]);
  const visible = React.useMemo(
    () => ordered.slice(0, limit).map((doc) => ({ doc, text: readDocument(doc, view) })),
    [ordered, limit, view],
  );
  const labels = { after: t("Revised text"), result: t("Reviewed text"), notes: t("Logic notes") };
  const heading = (doc: ReviewRecord) => doc.title + " · v" + doc.version;
  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="flex flex-wrap items-center gap-1 border-b bg-muted/20 px-2 py-1.5">
        <span className="mr-1 text-xs text-muted-foreground">
          {t("Documents")} · {ordered.length}
        </span>
        {(["after", "result", "notes"] as const).map((id) => (
          <Button
            key={id}
            size="xs"
            data-testid={"review-book-" + id}
            variant={view === id ? "secondary" : "ghost"}
            aria-pressed={view === id}
            onClick={() => setView(id)}
          >
            {id === "notes" ? <NotebookPen /> : <BookOpen />}
            {labels[id]}
          </Button>
        ))}
        <Button
          className="ml-auto"
          size="icon-xs"
          variant="ghost"
          disabled={!ordered.length}
          title={t("Export text")}
          data-testid="review-book-export"
          aria-label={t("Export text")}
          onClick={() =>
            download(
              "collection." + view,
              ordered.map((doc) => heading(doc) + "\n\n" + readDocument(doc, view)).join("\n\n────────\n\n"),
            )
          }
        >
          <Download />
        </Button>
      </div>
      <div key={view} className="min-h-0 flex-1 divide-y overflow-auto" data-testid="review-book-text">
        {view === "result" && (
          <p className="px-4 py-2 text-xs text-muted-foreground">{t("Pending changes keep the original text")}</p>
        )}
        {visible.map(({ doc, text }) => (
          <article key={doc.id} className="[content-visibility:auto]">
            <div className="sticky top-0 flex min-w-0 items-center gap-2 border-b bg-popover px-4 py-2">
              <h3 className="min-w-0 flex-1 truncate text-sm font-medium" title={heading(doc)}>
                {heading(doc)}
              </h3>
              <Button data-testid="review-book-open" size="xs" variant="outline" onClick={() => open(doc)}>
                <ArrowUpRight />
                {t("Compare")}
              </Button>
            </div>
            <pre className="whitespace-pre-wrap p-4 font-mono text-xs leading-6 [overflow-wrap:anywhere]">{text}</pre>
          </article>
        ))}
        {limit < ordered.length && (
          <div className="p-3">
            <Button variant="outline" size="sm" onClick={() => setLimit((n) => n + 12)}>
              {t("Load more")}
            </Button>
          </div>
        )}
      </div>
    </div>
  );
}
