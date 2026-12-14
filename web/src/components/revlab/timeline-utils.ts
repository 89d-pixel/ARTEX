import type { RevlabTimelineEvent } from "./types";

export type TimelineEvent = RevlabTimelineEvent;

export const MAX_TIMELINE_WINDOW = 500;
export const MAX_BACKFILL_RETRY_DELAY_MS = 15_000;

export interface TimelineGapFetchResult<T extends Pick<TimelineEvent, "seq"> = TimelineEvent> {
  events: T[];
  reachedSeq: number;
  complete: boolean;
  gapDetectedAt: number | null;
  hitMaxPages: boolean;
  error: string | null;
}

export interface TimelineSelectionResolution<T extends Pick<TimelineEvent, "seq"> = TimelineEvent> {
  event: T | null;
  index: number;
  evicted: boolean;
}

/**
 * Merges a single timeline event into an ascending seq-ordered bounded window.
 * Preserves reference identity on duplicates or events older than a full window.
 */
export function mergeTimelineEvent<T extends Pick<TimelineEvent, "seq"> = TimelineEvent>(
  prev: T[],
  ev: T,
  maxWindow = MAX_TIMELINE_WINDOW,
): T[] {
  const limit = Math.max(1, maxWindow);
  const len = prev.length;
  if (len === 0) {
    return [ev];
  }
  const last = prev[len - 1];
  if (ev.seq > last.seq) {
    return len >= limit ? [...prev.slice(len - limit + 1), ev] : [...prev, ev];
  }
  if (ev.seq === last.seq) {
    return prev;
  }
  if (len >= limit && ev.seq < prev[0].seq) {
    return prev;
  }
  if (prev.some((item) => item.seq === ev.seq)) {
    return prev;
  }
  const inserted = [...prev, ev].sort((a, b) => a.seq - b.seq);
  return inserted.length > limit ? inserted.slice(inserted.length - limit) : inserted;
}

/**
 * Merges a batch of timeline events into an ascending seq-ordered bounded window,
 * deduplicating by seq and keeping the most recent `maxWindow` events.
 */
export function mergeTimelineBatch<T extends Pick<TimelineEvent, "seq"> = TimelineEvent>(
  prev: T[],
  batch: readonly T[],
  maxWindow = MAX_TIMELINE_WINDOW,
): T[] {
  if (batch.length === 0) {
    return prev;
  }
  const limit = Math.max(1, maxWindow);
  const bySeq = new Map<number, T>();
  for (const item of prev) {
    bySeq.set(item.seq, item);
  }
  let added = false;
  const minPrevSeq = prev.length >= limit ? prev[0].seq : -Infinity;
  for (const ev of batch) {
    if (typeof ev?.seq !== "number") continue;
    if (bySeq.has(ev.seq)) continue;
    if (prev.length >= limit && ev.seq < minPrevSeq) continue;
    bySeq.set(ev.seq, ev);
    added = true;
  }
  if (!added) {
    return prev;
  }
  const sorted = Array.from(bySeq.values()).sort((a, b) => a.seq - b.seq);
  return sorted.length > limit ? sorted.slice(sorted.length - limit) : sorted;
}

/**
 * Computes the seq after which backfill should start when an incoming SSE event
 * skips over one or more sequence numbers (including from an initial 0 cursor:
 * 0 -> 1 is directly contiguous, whereas 0 -> 10 must backfill 1..9 first).
 */
export function computeBackfillStartSeq(lastConfirmedSeq: number, incomingSeq: number): number | null {
  if (lastConfirmedSeq >= 0 && incomingSeq > lastConfirmedSeq + 1) {
    return lastConfirmedSeq;
  }
  return null;
}

/**
 * Computes bounded exponential backoff delay (ms) for timeline gap recovery retries:
 * attempt 0 -> 1000ms, 1 -> 2000ms, 2 -> 4000ms, 3 -> 8000ms, 4+ -> 15000ms.
 */
export function computeBackfillRetryDelayMs(attempt: number): number {
  const safeAttempt = Number.isFinite(attempt) ? Math.max(0, Math.floor(attempt)) : 0;
  const raw = 1000 * 2 ** Math.min(safeAttempt, 10);
  return Math.min(MAX_BACKFILL_RETRY_DELAY_MS, raw);
}

export interface BackfillRetryScheduler {
  schedule(attempt: number, onRetry: () => void): number | null;
  cancel(): void;
  isPending(): boolean;
  getAttempts(): number;
}

/**
 * Pure, testable timer controller for bounded exponential backfill retries.
 * Accepts injectable schedule/clear functions so unit tests can drive retries
 * deterministically with fake clocks while UI wires window.setTimeout/clearTimeout.
 */
export function createBackfillRetryScheduler<THandle = ReturnType<typeof setTimeout>>(
  scheduleFn: (fn: () => void, delayMs: number) => THandle = (fn, delayMs) =>
    setTimeout(fn, delayMs) as unknown as THandle,
  clearFn: (handle: THandle) => void = (handle) =>
    clearTimeout(handle as unknown as ReturnType<typeof setTimeout>),
): BackfillRetryScheduler {
  let timerHandle: THandle | null = null;
  let attempts = 0;

  return {
    schedule(attempt: number, onRetry: () => void): number | null {
      if (timerHandle !== null) {
        return null;
      }
      const safeAttempt = Number.isFinite(attempt) ? Math.max(0, Math.floor(attempt)) : 0;
      const delayMs = computeBackfillRetryDelayMs(safeAttempt);
      attempts = safeAttempt + 1;
      timerHandle = scheduleFn(() => {
        timerHandle = null;
        onRetry();
      }, delayMs);
      return delayMs;
    },
    cancel(): void {
      if (timerHandle !== null) {
        clearFn(timerHandle);
        timerHandle = null;
      }
      attempts = 0;
    },
    isPending(): boolean {
      return timerHandle !== null;
    },
    getAttempts(): number {
      return attempts;
    },
  };
}

/**
 * Paginates timeline gap recovery across arbitrarily large gaps (> pageSize)
 * with strictly contiguous cursor advancement. Never skips over a missing seq,
 * preserves already-confirmed contiguous prefix events on page fetch errors,
 * and signals `hitMaxPages` when pagination caps before `targetSeq - 1`.
 */
export async function fetchPaginatedTimelineGap<T extends Pick<TimelineEvent, "seq"> = TimelineEvent>(
  fetchPage: (sinceSeq: number, limit: number) => Promise<T[]>,
  startAfterSeq: number,
  targetSeq: number,
  pageSize = 200,
  maxPages = 25,
): Promise<TimelineGapFetchResult<T>> {
  const safePageSize = Math.max(1, pageSize);
  const safeMaxPages = Math.max(1, maxPages);
  let confirmedSeq = startAfterSeq;
  const confirmedEvents: T[] = [];
  let gapDetectedAt: number | null = null;
  let error: string | null = null;
  let stoppedEarly = false;
  let pagesFetched = 0;

  for (let pageIndex = 0; pageIndex < safeMaxPages && confirmedSeq < targetSeq - 1; pageIndex++) {
    let page: T[];
    try {
      page = await fetchPage(confirmedSeq, safePageSize);
    } catch (err) {
      error = err instanceof Error ? err.message : String(err);
      break;
    }
    pagesFetched += 1;

    if (!Array.isArray(page) || page.length === 0) {
      stoppedEarly = true;
      break;
    }

    const bySeq = new Map<number, T>();
    for (const ev of page) {
      if (!ev || typeof ev.seq !== "number") continue;
      if (ev.seq <= confirmedSeq) continue;
      if (!bySeq.has(ev.seq)) {
        bySeq.set(ev.seq, ev);
      }
    }

    const sorted = Array.from(bySeq.values()).sort((a, b) => a.seq - b.seq);
    if (sorted.length === 0) {
      stoppedEarly = true;
      break;
    }

    let progressed = false;
    for (const ev of sorted) {
      if (ev.seq === confirmedSeq + 1) {
        confirmedSeq = ev.seq;
        confirmedEvents.push(ev);
        progressed = true;
        if (confirmedSeq >= targetSeq - 1) {
          break;
        }
      } else if (ev.seq > confirmedSeq + 1) {
        gapDetectedAt = confirmedSeq + 1;
        break;
      }
    }

    if (gapDetectedAt !== null || !progressed) {
      break;
    }
  }

  const hitMaxPages =
    !stoppedEarly &&
    gapDetectedAt === null &&
    error === null &&
    confirmedSeq < targetSeq - 1 &&
    pagesFetched >= safeMaxPages;

  const complete = confirmedSeq >= targetSeq - 1 && gapDetectedAt === null && error === null;

  return {
    events: confirmedEvents,
    reachedSeq: confirmedSeq,
    complete,
    gapDetectedAt,
    hitMaxPages,
    error,
  };
}

/**
 * Resolves the currently selected timeline event strictly by its immutable `seq`
 * rather than fragile array index so bounded-window eviction never causes drift.
 */
export function resolveSelectedTimelineEvent<T extends Pick<TimelineEvent, "seq"> = TimelineEvent>(
  events: readonly T[],
  selectedSeq: number | null,
): TimelineSelectionResolution<T> {
  if (selectedSeq === null) {
    return { event: null, index: -1, evicted: false };
  }
  const index = events.findIndex((ev) => ev.seq === selectedSeq);
  if (index >= 0) {
    return { event: events[index], index, evicted: false };
  }
  return { event: null, index: -1, evicted: true };
}
