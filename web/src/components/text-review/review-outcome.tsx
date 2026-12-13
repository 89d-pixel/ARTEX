"use client";

import * as React from "react";
import { ArrowUpRight, CheckCheck, Download } from "lucide-react";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { Button } from "@/components/ui/button";
import { t, intlLocale } from "@/i18n";
import { citedLine, outcomeStatus, type OutcomeField, type ReviewRecord } from "./review-store";

export function outcomeLabel(doc: ReviewRecord, dirty = false) {
  const states = {
    unanswered: t("Unanswered"),
    partial: t("Partially answered"),
    blocked: t("Blocked"),
    conflict: t("Conflicting information"),
    ready: t("Awaiting review"),
    reviewed: t("Reviewed"),
  };
  return states[outcomeStatus(doc, dirty)];
}
const fields = () => ({
  question: t("Original question"),
  answer: t("Current answer"),
  sourceLine: t("Original line number"),
  unresolved: t("Open questions"),
  blocker: t("Reason for delay"),
  conflict: t("Conflicting information"),
});
const date = (value?: number) => (value ? new Date(value).toLocaleString(intlLocale) : t("Unknown"));
export function OutcomePanel({
  doc,
  dirty,
  busy,
  pendingChanges = 0,
  edit,
  review,
  jump,
  download,
}: {
  doc: ReviewRecord;
  dirty: boolean;
  busy: boolean;
  pendingChanges?: number;
  edit: (name: OutcomeField, value: string) => void;
  review: () => void;
  jump: (line: number) => void;
  download: (name: string, text: string) => void;
}) {
  const labels = fields();
  const status = outcomeStatus(doc, dirty);
  const citation = React.useMemo(() => citedLine(doc), [doc.sourceLine, doc.before]);
  const sealed = busy || doc.locked;
  const saved = doc.version > 0 && !dirty && !busy;
  const report = () => {
    if (!saved) return;
    const lines = [
      doc.title + " · v" + doc.version,
      doc.id,
      outcomeLabel(doc),
      t("Last saved") + ": " + date(doc.updatedAt),
      t("Last answer change") + ": " + date(doc.answerAt),
    ];
    for (const k of Object.keys(labels) as OutcomeField[])
      lines.push(labels[k] + ": " + (doc[k]?.trim() || t("Unknown")));
    if (citation.trim()) lines.push(t("Original text") + " · L" + doc.sourceLine + ": " + citation);
    if (doc.restoredFrom) lines.push(t("Restored from v{version}", { version: doc.restoredFrom }));
    download(doc.title + ".v" + doc.version + ".review", lines.join("\n\n"));
  };
  function field(k: Exclude<OutcomeField, "sourceLine">) {
    return (
      <label key={k} className="grid min-w-0 gap-1.5 text-xs font-medium">
        {labels[k]}
        <Textarea
          data-testid={"review-" + k}
          className="min-h-16 resize-y text-sm font-normal [field-sizing:fixed]"
          readOnly={sealed}
          value={doc[k] ?? ""}
          onChange={(e) => edit(k, e.target.value)}
        />
      </label>
    );
  }
  return (
    <section data-testid="review-outcome-panel" className="min-h-0 flex-1 overflow-y-auto">
      <div className="flex flex-wrap items-center gap-2 border-b bg-muted/20 px-3 py-2">
        <strong
          data-testid="review-outcome-state"
          data-state={status}
          className={
            status === "reviewed"
              ? "text-xs text-emerald-700 dark:text-emerald-400"
              : status === "conflict" || status === "blocked"
                ? "text-xs text-amber-700 dark:text-amber-400"
                : "text-xs"
          }
        >
          {outcomeLabel(doc, dirty)}
          {pendingChanges > 0 ? " · " + t("{count} pending", { count: pendingChanges }) : ""}
        </strong>
        <div className="ml-auto flex flex-wrap gap-1.5">
          <Button
            size="xs"
            data-testid="review-confirm-answer"
            disabled={!saved || sealed || status !== "ready" || pendingChanges > 0}
            onClick={review}
          >
            <CheckCheck />
            {t("Review answer")}
          </Button>
          <Button size="xs" variant="outline" data-testid="review-export-answer" disabled={!saved} onClick={report}>
            <Download />
            {t("Export review")}
          </Button>
        </div>
      </div>
      <div className="space-y-4 p-3">
        <div className="flex flex-wrap gap-x-6 gap-y-1 text-xs text-muted-foreground">
          <span>
            {t("Last saved")} · {date(doc.updatedAt)}
          </span>
          <span>
            {t("Last answer change")} · {date(doc.answerAt)}
          </span>
          {doc.restoredFrom && <span>{t("Restored from v{version}", { version: doc.restoredFrom })}</span>}
        </div>
        <div className="grid gap-3 lg:grid-cols-2">
          {field("question")}
          {field("answer")}
        </div>
        <div className="flex flex-wrap items-end gap-2">
          <label className="grid gap-1.5 text-xs font-medium">
            {labels.sourceLine}
            <Input
              inputMode="numeric"
              data-testid="review-source-line"
              className="h-8 w-28"
              value={doc.sourceLine ?? ""}
              readOnly={sealed}
              onChange={(e) => edit("sourceLine", e.target.value)}
            />
          </label>
          <Button
            size="sm"
            variant="outline"
            data-testid="review-open-source"
            disabled={!citation.trim()}
            onClick={() => jump(Number(doc.sourceLine))}
          >
            <ArrowUpRight />
            {t("Original text")}
          </Button>
        </div>
        {doc.sourceLine && (
          <blockquote className="whitespace-pre-wrap border-l-2 pl-3 text-xs text-muted-foreground [overflow-wrap:anywhere]">
            {citation.trim() ? citation : t("No text on this line")}
          </blockquote>
        )}
        <div className="grid gap-3 border-t pt-3 lg:grid-cols-3">
          {field("unresolved")}
          {field("blocker")}
          {field("conflict")}
        </div>
      </div>
    </section>
  );
}
