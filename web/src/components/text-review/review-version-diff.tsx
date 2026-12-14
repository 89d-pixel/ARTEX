"use client";

import { useMemo, useState } from "react";

import { ArrowRight, ChevronDown, FileDiff } from "lucide-react";

import { t } from "@/i18n";

import { compareLines, composeReview, type ReviewChunk } from "./line-review";
import { outcomeLabel } from "./review-outcome";
import { type OutcomeField, outcomeFields, outcomeStatus, type ReviewRecord } from "./review-store";

type Versions = { current: ReviewRecord; previous: ReviewRecord };

const labels = {
  title: t("Title"),
  before: t("Original text"),
  after: t("Revised text"),
  note: t("Logic notes"),
  question: t("Original question"),
  answer: t("Current answer"),
  sourceLine: t("Original line number"),
  unresolved: t("Open questions"),
  blocker: t("Reason for delay"),
  conflict: t("Conflicting information"),
} satisfies Record<OutcomeField | "title" | "before" | "after" | "note", string>;

function changedKeys(a: Record<string, string>, b: Record<string, string>) {
  return [...new Set([...Object.keys(a), ...Object.keys(b)])].filter((key) => a[key] !== b[key]);
}

function reviewedText(doc: ReviewRecord) {
  return composeReview(compareLines(doc.before, doc.after), doc.decisions);
}

// A fallback chunk can contain the whole document. Only materialize visible rows.
function* changedLines(chunks: ReviewChunk[]) {
  for (const chunk of chunks) {
    if (!chunk.changed) continue;
    for (const side of ["before", "after"] as const) {
      const text = chunk[side];
      let line = side === "before" ? chunk.oldLine : chunk.newLine;
      for (let start = 0; start < text.length; ) {
        const end = text.indexOf("\n", start);
        const value = text.slice(start, end < 0 ? text.length : end);
        yield { side, line, value: end < 0 ? value : `${value.replace(/\r$/, "␍")}↵` };
        if (end < 0) break;
        start = end + 1;
        line++;
      }
    }
  }
}

function ReviewedLines({ current, previous }: Versions) {
  const [limit, setLimit] = useState(200);
  const chunks = useMemo(() => compareLines(reviewedText(previous), reviewedText(current)), [previous, current]);
  const rows = [];
  for (const { side, line, value } of changedLines(chunks)) {
    if (rows.length === limit) {
      rows.push(
        <button
          key="more"
          type="button"
          className="flex items-center gap-1 px-2 py-1 underline"
          onClick={() => setLimit(limit + 200)}
        >
          <ChevronDown className="size-3.5" aria-hidden />
          {t("Load more")}
        </button>,
      );
      break;
    }
    const removed = side === "before";
    rows.push(
      <div
        key={`${side}-${line}`}
        className={
          removed
            ? "bg-red-500/10 text-red-800 dark:text-red-300"
            : "bg-emerald-500/10 text-emerald-800 dark:text-emerald-300"
        }
      >
        <div className="flex gap-2 px-2 font-mono leading-5">
          <span className="shrink-0 select-none tabular-nums">
            {removed ? "−" : "+"}
            {line}
          </span>
          <span className="min-w-0 whitespace-pre-wrap">{value}</span>
        </div>
      </div>,
    );
  }
  return rows.length ? <div className="max-h-80 overflow-auto">{rows}</div> : <p>{t("No differences")}</p>;
}

function ReviewedDiff(props: Versions) {
  const [open, setOpen] = useState(false);
  return (
    <details onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary className="cursor-pointer py-1 font-medium">
        {t("Reviewed text")} · {t("Changes only")}
      </summary>
      {open && <ReviewedLines {...props} />}
    </details>
  );
}

function decision(value?: "accept" | "reject") {
  if (!value) return t("Pending");
  return value === "accept" ? t("Accept") : t("Reject");
}

export function ReviewVersionDiff({ current, previous }: { current: ReviewRecord; previous?: ReviewRecord }) {
  if (!previous || previous.version < 1 || previous.id !== current.id || previous.version + 1 !== current.version) {
    return <p className="mt-2 text-muted-foreground text-xs">{t("No previous version to compare")}</p>;
  }

  const fields = (["title", "before", "after", "note", ...outcomeFields] as const)
    .filter((key) => (previous[key] ?? "") !== (current[key] ?? ""))
    .map((key) => labels[key]);
  const sections = changedKeys(previous.sections ?? {}, current.sections ?? {});
  if (sections.length) fields.push(`${t("Section notes")} (${sections.length})`);
  const decisions = changedKeys(previous.decisions, current.decisions);
  const statusChanged = outcomeStatus(previous) !== outcomeStatus(current);
  const lockChanged = previous.locked !== current.locked;
  const compareText = previous.before !== current.before || previous.after !== current.after || decisions.length > 0;

  return (
    <div className="mt-2 min-w-0 space-y-1 border-y py-2 text-xs leading-5 [overflow-wrap:anywhere]">
      <div className="flex items-center gap-1.5 font-medium">
        <FileDiff className="size-3.5 shrink-0" aria-hidden />
        {t("Changes since v{version}", { version: previous.version })}
      </div>
      {!fields.length && !decisions.length && !statusChanged && !lockChanged && <p>{t("No differences")}</p>}
      {fields.length > 0 && <p className="text-muted-foreground">{fields.join(" · ")}</p>}
      {decisions.length > 0 && (
        <details>
          <summary className="cursor-pointer">
            {t("Review decisions")} ({decisions.length})
          </summary>
          <ul className="max-h-40 overflow-auto">
            {decisions.map((id) => (
              <li key={id} className="flex flex-wrap items-center gap-x-1.5">
                <code className="text-muted-foreground">{id}</code>
                {decision(previous.decisions[id])}
                <ArrowRight aria-hidden className="size-3" />
                {decision(current.decisions[id])}
              </li>
            ))}
          </ul>
        </details>
      )}
      {statusChanged && (
        <p className="flex flex-wrap items-center gap-x-1.5">
          {outcomeLabel(previous)} <ArrowRight aria-hidden className="size-3" /> {outcomeLabel(current)}
        </p>
      )}
      {lockChanged && <p>{current.locked ? t("Locked") : t("Unlocked")}</p>}
      {compareText && <ReviewedDiff key={`${current.id}-${current.version}`} current={current} previous={previous} />}
    </div>
  );
}
