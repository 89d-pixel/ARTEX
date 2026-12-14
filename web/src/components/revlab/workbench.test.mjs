import {
  buildLiveMemoryReadBody,
  buildResearchEntryReviewBody,
  buildVersionInheritanceApplyBody,
  createInheritancePreviewGuard,
  extractEntryInheritance,
  graphPanelCoverage,
  normalizeDetectedTechniques,
  normalizeReplayLinkedNode,
  resolveGraphCoverage,
  summarizeInheritanceApplyResult,
  summarizeLedgerEvidence,
} from "./contract-utils.ts";
import { resolveActivityTabNavigation, shouldShowGapTrigger } from "./layout-utils.ts";
import {
  createRegressionGuard,
  isRegressionResultCurrent,
  matchesDeliveryLedger,
  resolveRegressionBaselineLabel,
  shouldApplyFreezeSelection,
  shouldClearSelectionOnBaselineLoadError,
} from "./report-utils.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("formal report requires server confirmation and an exact scoped ledger snapshot", () => {
  const entry = { id: "e", target_id: "t", line_id: "l", version: 3 };
  const line = { id: "l", target_id: "t", project_id: "p", entries: [entry] };
  const research = { target_id: "t", lines: [line] };
  const quality = {
    target_id: "t",
    project_id: "p",
    delivery_ready: true,
    assessment: { clean_verified: true },
    research_entries: [entry],
  };
  const valid = (changes) => matchesDeliveryLedger("t", "p", research, { ...quality, ...changes });
  assert.equal(valid({}), true);
  for (const change of [
    { delivery_ready: undefined },
    { delivery_ready: false },
    { project_id: "other" },
    { target_id: "other" },
    { assessment: {} },
    { research_entries: [] },
    { research_entries: [entry, entry] },
    { research_entries: [{ ...entry, version: 4 }] },
    { research_entries: [{ ...entry, line_id: "other" }] },
    { research_entries: [entry, { ...entry, id: "new" }] },
  ])
    assert.equal(valid(change), false);
  assert.equal(matchesDeliveryLedger("t", "p", null, quality), false);
  assert.equal(
    matchesDeliveryLedger("t", "p", { ...research, lines: [{ ...line, project_id: "other" }] }, quality),
    false,
  );
});

import {
  computeBackfillRetryDelayMs,
  computeBackfillStartSeq,
  createBackfillRetryScheduler,
  fetchPaginatedTimelineGap,
  MAX_BACKFILL_RETRY_DELAY_MS,
  MAX_TIMELINE_WINDOW,
  mergeTimelineBatch,
  mergeTimelineEvent,
  resolveSelectedTimelineEvent,
} from "./timeline-utils.ts";

test("mergeTimelineEvent, mergeTimelineBatch, and resolveSelectedTimelineEvent preserve bounded 500-event window and zero-drift selection", () => {
  assert.equal(MAX_TIMELINE_WINDOW, 500);

  let events = [];
  for (let seq = 1; seq <= 520; seq++) {
    events = mergeTimelineEvent(events, { seq, kind: "graph_delta", title: `ev-${seq}` });
  }
  assert.equal(events.length, 500);
  assert.equal(events[0].seq, 21);
  assert.equal(events[499].seq, 520);

  // Duplicate seq is a reference-preserving no-op
  const dup = mergeTimelineEvent(events, { seq: 520, kind: "graph_delta" });
  assert.equal(dup, events);

  // Event older than full window is ignored cleanly
  const tooOld = mergeTimelineEvent(events, { seq: 5, kind: "graph_delta" });
  assert.equal(tooOld, events);

  // Gap jump detection (including zero-cursor contiguous confirmation)
  assert.equal(computeBackfillStartSeq(520, 521), null);
  assert.equal(computeBackfillStartSeq(0, 1), null);
  assert.equal(computeBackfillStartSeq(0, 10), 0);
  assert.equal(computeBackfillStartSeq(520, 525), 520);

  // Out-of-order batch restores contiguous ascending order and deduplicates
  const jumped = mergeTimelineEvent(events, { seq: 525, kind: "struct_updated" });
  const restored = mergeTimelineBatch(jumped, [
    { seq: 523, kind: "graph_delta" },
    { seq: 521, kind: "graph_delta" },
    { seq: 524, kind: "graph_delta" },
    { seq: 522, kind: "graph_delta" },
    { seq: 525, kind: "struct_updated" },
  ]);
  assert.equal(restored.length, 500);
  assert.deepEqual(
    restored.slice(-6).map((e) => e.seq),
    [520, 521, 522, 523, 524, 525],
  );

  // Selection locked to seq=250 across 100 newer evictions (zero index drift)
  let replayWindow = [];
  for (let seq = 1; seq <= 500; seq++) {
    replayWindow = mergeTimelineEvent(replayWindow, { seq, kind: "trace_hit", title: `ev-${seq}` });
  }
  assert.deepEqual(resolveSelectedTimelineEvent(replayWindow, null), {
    event: null,
    index: -1,
    evicted: false,
  });

  const beforeEviction = resolveSelectedTimelineEvent(replayWindow, 250);
  assert.equal(beforeEviction.evicted, false);
  assert.equal(beforeEviction.index, 249);
  assert.equal(beforeEviction.event?.seq, 250);

  const incomingBatch = Array.from({ length: 100 }, (_, i) => ({
    seq: 501 + i,
    kind: "trace_hit",
    title: `ev-${501 + i}`,
  }));
  replayWindow = mergeTimelineBatch(replayWindow, incomingBatch);
  assert.equal(replayWindow[0].seq, 101);
  assert.equal(replayWindow[499].seq, 600);

  const afterEviction = resolveSelectedTimelineEvent(replayWindow, 250);
  assert.equal(afterEviction.evicted, false);
  assert.equal(afterEviction.index, 149);
  assert.equal(afterEviction.event?.seq, 250);
  assert.equal(afterEviction.event?.title, "ev-250");

  assert.deepEqual(resolveSelectedTimelineEvent(replayWindow, 5), {
    event: null,
    index: -1,
    evicted: true,
  });
});

test("P1-01: fetchPaginatedTimelineGap halts strictly before a non-empty hole page and never confirms seq past the hole", async () => {
  // Hole at seq=102: page returns [101, 103, 104] (and unordered/duplicate input too)
  let fetchCount = 0;
  const result = await fetchPaginatedTimelineGap(
    async (sinceSeq) => {
      fetchCount += 1;
      assert.equal(sinceSeq, 100);
      return [
        { seq: 104, kind: "graph_delta" },
        { seq: 101, kind: "graph_delta" },
        { seq: 103, kind: "graph_delta" },
        { seq: 101, kind: "graph_delta" },
      ];
    },
    100,
    105,
    200,
  );

  assert.equal(fetchCount, 1);
  assert.equal(result.reachedSeq, 101);
  assert.equal(result.complete, false);
  assert.equal(result.gapDetectedAt, 102);
  assert.equal(result.hitMaxPages, false);
  assert.equal(result.error, null);
  assert.deepEqual(
    result.events.map((e) => e.seq),
    [101],
  );

  // Confirm bounded exponential retry delay schedule for background catch-up
  assert.equal(computeBackfillRetryDelayMs(0), 1000);
  assert.equal(computeBackfillRetryDelayMs(1), 2000);
  assert.equal(computeBackfillRetryDelayMs(2), 4000);
  assert.equal(computeBackfillRetryDelayMs(3), 8000);
  assert.equal(computeBackfillRetryDelayMs(4), MAX_BACKFILL_RETRY_DELAY_MS);
  assert.equal(computeBackfillRetryDelayMs(20), MAX_BACKFILL_RETRY_DELAY_MS);
  assert.equal(computeBackfillRetryDelayMs(-5), 1000);
});

test("P1-01: fetchPaginatedTimelineGap preserves confirmed contiguous prefix when a later page throws", async () => {
  const calls = [];
  const result = await fetchPaginatedTimelineGap(
    async (sinceSeq, limit) => {
      calls.push({ sinceSeq, limit });
      if (sinceSeq === 100) {
        return [
          { seq: 101, kind: "graph_delta" },
          { seq: 102, kind: "graph_delta" },
          { seq: 103, kind: "graph_delta" },
        ];
      }
      throw new Error("network timeout");
    },
    100,
    110,
    3,
  );

  assert.deepEqual(calls, [
    { sinceSeq: 100, limit: 3 },
    { sinceSeq: 103, limit: 3 },
  ]);
  assert.equal(result.reachedSeq, 103);
  assert.equal(result.complete, false);
  assert.equal(result.gapDetectedAt, null);
  assert.equal(result.hitMaxPages, false);
  assert.equal(result.error, "network timeout");
  assert.deepEqual(
    result.events.map((e) => e.seq),
    [101, 102, 103],
  );
});

test("P1-01: fetchPaginatedTimelineGap signals hitMaxPages on a 600-event gap and resumes cleanly to completion", async () => {
  // Missing events: seq 1..600 (between confirmed 0 and incoming 601)
  const serverEvents = Array.from({ length: 600 }, (_, i) => ({
    seq: 1 + i,
    kind: "graph_delta",
  }));

  const calls = [];
  const fetchPage = async (sinceSeq, limit) => {
    calls.push({ sinceSeq, limit });
    return serverEvents.filter((ev) => ev.seq > sinceSeq).slice(0, limit);
  };

  // Pass 1: pageSize=100, maxPages=3 -> confirms 1..300 and flags hitMaxPages=true
  const pass1 = await fetchPaginatedTimelineGap(fetchPage, 0, 601, 100, 3);
  assert.equal(pass1.reachedSeq, 300);
  assert.equal(pass1.hitMaxPages, true);
  assert.equal(pass1.complete, false);
  assert.equal(pass1.gapDetectedAt, null);
  assert.equal(pass1.error, null);
  assert.equal(pass1.events.length, 300);
  assert.equal(pass1.events[0].seq, 1);
  assert.equal(pass1.events[299].seq, 300);

  // Pass 2: resume from pass1.reachedSeq (300) -> confirms 301..600 and completes
  const pass2 = await fetchPaginatedTimelineGap(fetchPage, pass1.reachedSeq, 601, 100, 3);
  assert.equal(pass2.reachedSeq, 600);
  assert.equal(pass2.hitMaxPages, false);
  assert.equal(pass2.complete, true);
  assert.equal(pass2.gapDetectedAt, null);
  assert.equal(pass2.error, null);
  assert.equal(pass2.events.length, 300);
  assert.equal(pass2.events[0].seq, 301);
  assert.equal(pass2.events[299].seq, 600);

  assert.deepEqual(calls, [
    { sinceSeq: 0, limit: 100 },
    { sinceSeq: 100, limit: 100 },
    { sinceSeq: 200, limit: 100 },
    { sinceSeq: 300, limit: 100 },
    { sinceSeq: 400, limit: 100 },
    { sinceSeq: 500, limit: 100 },
  ]);

  // Stall / non-advancing upstream terminates safely without infinite loop
  let stallCalls = 0;
  const stalled = await fetchPaginatedTimelineGap(
    async () => {
      stallCalls += 1;
      return [{ seq: 100, kind: "graph_delta" }];
    },
    100,
    105,
    200,
  );
  assert.equal(stallCalls, 1);
  assert.equal(stalled.complete, false);
  assert.equal(stalled.hitMaxPages, false);
  assert.equal(stalled.reachedSeq, 100);
  assert.equal(stalled.events.length, 0);
});

test("R4-02: zero-cursor gap (0 -> 10) enforces strict contiguous backfill and retry scheduler drives deterministic catch-up + clean cancel", async () => {
  // 0 -> 1 is directly contiguous; 0 -> 10 MUST trigger backfill starting from 0
  assert.equal(computeBackfillStartSeq(0, 1), null);
  assert.equal(computeBackfillStartSeq(0, 10), 0);

  // Missing seq=1 refuses to confirm 2..9 or incoming 10
  const missingFirst = await fetchPaginatedTimelineGap(
    async (sinceSeq) => {
      assert.equal(sinceSeq, 0);
      return [2, 3, 4, 5, 6, 7, 8, 9].map((seq) => ({ seq, kind: "graph_delta" }));
    },
    0,
    10,
    200,
  );
  assert.equal(missingFirst.complete, false);
  assert.equal(missingFirst.reachedSeq, 0);
  assert.equal(missingFirst.gapDetectedAt, 1);
  assert.deepEqual(missingFirst.events, []);

  // Missing seq=5 confirms ONLY contiguous prefix 1..4 and refuses to confirm 10
  const missingMiddle = await fetchPaginatedTimelineGap(
    async (sinceSeq) => {
      assert.equal(sinceSeq, 0);
      return [1, 2, 3, 4, 6, 7, 8, 9].map((seq) => ({ seq, kind: "graph_delta" }));
    },
    0,
    10,
    200,
  );
  assert.equal(missingMiddle.complete, false);
  assert.equal(missingMiddle.reachedSeq, 4);
  assert.equal(missingMiddle.gapDetectedAt, 5);
  assert.deepEqual(
    missingMiddle.events.map((e) => e.seq),
    [1, 2, 3, 4],
  );

  // Deterministic fake clock driving createBackfillRetryScheduler
  let nextHandleId = 1;
  const scheduled = new Map();
  const clearedHandles = [];
  const scheduler = createBackfillRetryScheduler(
    (fn, delayMs) => {
      const id = nextHandleId++;
      scheduled.set(id, { id, fn, delayMs });
      return id;
    },
    (id) => {
      clearedHandles.push(id);
      scheduled.delete(id);
    },
  );

  assert.equal(scheduler.isPending(), false);
  assert.equal(scheduler.getAttempts(), 0);

  // Simulate incomplete recovery -> exponential retries -> final catch-up -> clean cancellation
  let confirmedSeq = 4;
  const targetSeq = 10;
  let retryExecutions = 0;
  const recordedDelays = [];

  const runAttempt = () => {
    retryExecutions += 1;
    if (retryExecutions === 1) {
      // Still missing seq=5 -> reschedule with attempt=1 (2000ms)
      const d = scheduler.schedule(scheduler.getAttempts(), runAttempt);
      recordedDelays.push(d);
    } else if (retryExecutions === 2) {
      // Still transient failure -> reschedule with attempt=2 (4000ms)
      const d = scheduler.schedule(scheduler.getAttempts(), runAttempt);
      recordedDelays.push(d);
    } else {
      // seq 5..9 arrived -> catch-up completes and confirms 10
      confirmedSeq = targetSeq;
      scheduler.cancel();
    }
  };

  // Initial schedule (attempt 0 -> 1000ms)
  const firstDelay = scheduler.schedule(0, runAttempt);
  recordedDelays.push(firstDelay);
  assert.equal(firstDelay, 1000);
  assert.equal(scheduler.isPending(), true);
  assert.equal(scheduler.getAttempts(), 1);

  // Duplicate schedule while already pending is a no-op
  assert.equal(scheduler.schedule(1, runAttempt), null);
  assert.equal(scheduled.size, 1);

  // Fire timer #1 (1000ms) -> triggers retry #1 and schedules timer #2 (2000ms)
  const t1 = Array.from(scheduled.values())[0];
  scheduled.delete(t1.id);
  t1.fn();
  assert.equal(retryExecutions, 1);
  assert.equal(confirmedSeq, 4);
  assert.equal(scheduler.isPending(), true);
  assert.equal(scheduler.getAttempts(), 2);

  // Fire timer #2 (2000ms) -> triggers retry #2 and schedules timer #3 (4000ms)
  const t2 = Array.from(scheduled.values())[0];
  assert.equal(t2.delayMs, 2000);
  scheduled.delete(t2.id);
  t2.fn();
  assert.equal(retryExecutions, 2);
  assert.equal(scheduler.isPending(), true);
  assert.equal(scheduler.getAttempts(), 3);

  // Fire timer #3 (4000ms) -> catch-up succeeds and cancels cleanly
  const t3 = Array.from(scheduled.values())[0];
  assert.equal(t3.delayMs, 4000);
  scheduled.delete(t3.id);
  t3.fn();
  assert.equal(retryExecutions, 3);
  assert.equal(confirmedSeq, 10);
  assert.equal(scheduler.isPending(), false);
  assert.equal(scheduler.getAttempts(), 0);
  assert.deepEqual(recordedDelays, [1000, 2000, 4000]);

  // Verify cancel() clears a live pending timer cleanly (unmount / target switch)
  let firedAfterCancel = false;
  const dAfter = scheduler.schedule(0, () => {
    firedAfterCancel = true;
  });
  assert.equal(dAfter, 1000);
  assert.equal(scheduler.isPending(), true);
  const liveHandle = Array.from(scheduled.keys())[0];
  scheduler.cancel();
  assert.equal(scheduler.isPending(), false);
  assert.equal(scheduler.getAttempts(), 0);
  assert.equal(scheduled.size, 0);
  assert.deepEqual(clearedHandles, [liveHandle]);
  assert.equal(firedAfterCancel, false);
});

test("P2-02: regression generation guard and freeze selection guard reject stale async overwrites", () => {
  const guard = createRegressionGuard("tgt-1", "base-A", "tgt-1");

  // 1. Launch regression against Baseline A, then switch dropdown to Baseline B before A resolves
  const reqA = guard.next("tgt-1", "base-A", "tgt-1");
  assert.equal(guard.isCurrent(reqA), true);
  assert.equal(isRegressionResultCurrent(reqA.reqSeq, guard.currentSeq(), "tgt-1", "tgt-1", "base-A", "base-A"), true);

  guard.invalidate("tgt-1", "base-B", "tgt-1");
  assert.equal(guard.isCurrent(reqA), false);
  assert.equal(isRegressionResultCurrent(reqA.reqSeq, guard.currentSeq(), "tgt-1", "tgt-1", "base-A", "base-B"), false);

  // 2. Cross-target mismatch rejects stale response even with matching seq
  const reqCross = guard.next("tgt-2", "base-X", "tgt-1");
  assert.equal(guard.isCurrent(reqCross), true);
  assert.equal(
    isRegressionResultCurrent(
      reqCross.reqSeq,
      guard.currentSeq(),
      "tgt-2",
      "tgt-2",
      "base-X",
      "base-X",
      "tgt-1",
      "tgt-2",
    ),
    false,
  );

  // 3. Freeze selection guard: only allows auto-selecting newly frozen baseline if nothing changed while in flight
  assert.equal(shouldApplyFreezeSelection("tgt-1", "tgt-1", "tgt-1", "tgt-1", 4, 4), true);

  // User manually selected another baseline while freeze was in flight (selectionSeq incremented 4 -> 5)
  assert.equal(shouldApplyFreezeSelection("tgt-1", "tgt-1", "tgt-1", "tgt-1", 4, 5), false);

  // User switched baseline source target while freeze was in flight
  assert.equal(shouldApplyFreezeSelection("tgt-1", "tgt-1", "tgt-1", "tgt-2", 4, 4), false);

  // User switched active project target while freeze was in flight
  assert.equal(shouldApplyFreezeSelection("tgt-1", "tgt-2", "tgt-1", "tgt-1", 4, 4), false);

  // 3b. R4-03: Failed follow-up baseline refresh NEVER clears or overwrites a newer user selection
  // Scenario: freeze starts at selectionSeq=4 on tgt-1; user picks another baseline (selectionSeq=5);
  // follow-up listBaselines refresh throws -> error guard MUST return false so selection stays intact.
  let activeSelection = "base-B";
  const freezeReqSelSeq = 4;
  const currentSelSeq = 5;
  assert.equal(shouldApplyFreezeSelection("tgt-1", "tgt-1", "tgt-1", "tgt-1", freezeReqSelSeq, currentSelSeq), false);
  assert.equal(
    shouldClearSelectionOnBaselineLoadError("tgt-1", "tgt-1", "tgt-1", "tgt-1", freezeReqSelSeq, currentSelSeq, false),
    false,
  );
  assert.equal(
    shouldClearSelectionOnBaselineLoadError("tgt-1", "tgt-1", "tgt-1", "tgt-1", freezeReqSelSeq, currentSelSeq, true),
    false,
  );
  // Even if selectionSeq did not change, a post-freeze refresh with preserveSelectionOnError=true never clobbers selection
  assert.equal(shouldClearSelectionOnBaselineLoadError("tgt-1", "tgt-1", "tgt-1", "tgt-1", 4, 4, true), false);
  // Only an unpreserved initial/target-switch load where target, baselineSource, and selectionSeq all still match may clear
  assert.equal(shouldClearSelectionOnBaselineLoadError("tgt-1", "tgt-1", "tgt-1", "tgt-1", 4, 4, false), true);
  if (
    shouldClearSelectionOnBaselineLoadError("tgt-1", "tgt-1", "tgt-1", "tgt-1", freezeReqSelSeq, currentSelSeq, true)
  ) {
    activeSelection = "";
  }
  assert.equal(activeSelection, "base-B");

  // 4. Label resolution strictly binds to result's own baseline (never live dropdown!)
  const baselines = [
    { id: "base-A", label: "v1.0-alpha" },
    { id: "base-B", label: "v2.0-beta" },
  ];
  assert.equal(
    resolveRegressionBaselineLabel({ baseline_id: "base-A", baseline_label: "v1.0-frozen" }, baselines),
    "v1.0-frozen",
  );
  assert.equal(resolveRegressionBaselineLabel({ baseline_id: "base-A", baseline_label: "" }, baselines), "v1.0-alpha");
  assert.equal(resolveRegressionBaselineLabel({ baseline_id: "base-deleted" }, baselines), "base-deleted");
  assert.equal(resolveRegressionBaselineLabel(null, baselines), "");
});

test("P1-03: resolveActivityTabNavigation guarantees visible view reachability across narrow (<1200px) and wide viewports", () => {
  // Reading preset: Struct Inspector split pane is hidden < 1200px -> switches to focus
  assert.deepEqual(resolveActivityTabNavigation("reading", "structs", 1024), {
    nextSubTab: "structs",
    nextPreset: "focus",
    openBottomDrawer: false,
    openNarrowResearchSheet: false,
  });

  // Reading preset on wide desktop (>= 1200px): Struct Inspector split pane is visible -> stays in reading
  assert.deepEqual(resolveActivityTabNavigation("reading", "structs", 1440), {
    nextSubTab: "structs",
    nextPreset: "reading",
    openBottomDrawer: false,
    openNarrowResearchSheet: false,
  });

  // Observation preset + Timeline: keeps observation AND expands bottom Timeline drawer
  assert.deepEqual(resolveActivityTabNavigation("observation", "timeline", 1440), {
    nextSubTab: "timeline",
    nextPreset: "observation",
    openBottomDrawer: true,
    openNarrowResearchSheet: false,
  });
  assert.deepEqual(resolveActivityTabNavigation("observation", "timeline", 1024), {
    nextSubTab: "timeline",
    nextPreset: "observation",
    openBottomDrawer: true,
    openNarrowResearchSheet: false,
  });

  // Observation preset + Screen on narrow (< 1200px) switches to focus; stays in observation on >= 1200px
  assert.deepEqual(resolveActivityTabNavigation("observation", "screen", 1024), {
    nextSubTab: "screen",
    nextPreset: "focus",
    openBottomDrawer: false,
    openNarrowResearchSheet: false,
  });
  assert.deepEqual(resolveActivityTabNavigation("observation", "screen", 1440), {
    nextSubTab: "screen",
    nextPreset: "observation",
    openBottomDrawer: false,
    openNarrowResearchSheet: false,
  });

  // Research preset + Research: opens narrow sheet below 1200px, no redundant sheet on wide desktop
  assert.deepEqual(resolveActivityTabNavigation("research", "research", 1024), {
    nextSubTab: "research",
    nextPreset: "research",
    openBottomDrawer: false,
    openNarrowResearchSheet: true,
  });
  assert.deepEqual(resolveActivityTabNavigation("research", "research", 1440), {
    nextSubTab: "research",
    nextPreset: "research",
    openBottomDrawer: false,
    openNarrowResearchSheet: false,
  });

  // Compare preset + Report / Locator: switches to focus on narrow (<1280px), stays compare on >=1280px
  assert.deepEqual(resolveActivityTabNavigation("compare", "locator", 1024), {
    nextSubTab: "locator",
    nextPreset: "focus",
    openBottomDrawer: false,
    openNarrowResearchSheet: false,
  });
  assert.deepEqual(resolveActivityTabNavigation("compare", "report", 1440), {
    nextSubTab: "report",
    nextPreset: "compare",
    openBottomDrawer: false,
    openNarrowResearchSheet: false,
  });

  // Clicking a sub-tab outside the active split preset always switches cleanly to focus
  assert.deepEqual(resolveActivityTabNavigation("reading", "report", 1440), {
    nextSubTab: "report",
    nextPreset: "focus",
    openBottomDrawer: false,
    openNarrowResearchSheet: false,
  });
});

test("V05: shouldShowGapTrigger hides Gap Popover trigger at 0 gaps and shows single trigger for positive gaps", () => {
  assert.equal(shouldShowGapTrigger(0), false);
  assert.equal(shouldShowGapTrigger(-1), false);
  assert.equal(shouldShowGapTrigger(Number.NaN), false);
  assert.equal(shouldShowGapTrigger(1), true);
  assert.equal(shouldShowGapTrigger(12), true);
});

test("P0-01: buildVersionInheritanceApplyBody serializes ONLY backend-declared fields and strips unknown keys", () => {
  const dirtyInput = {
    from_target_id: " tgt-v1 ",
    to_target_id: " tgt-v2 ",
    item_ids: [" item-1 ", "item-2", "item-1", ""],
    target_line_id: " line-42 ",
    idempotency_key: " idem-001 ",
    // Legacy unknown fields that previously caused Go DisallowUnknownFields HTTP 400:
    symbol_ids: ["sym-1"],
    entry_ids: ["ent-1"],
    include_needs_confirm: true,
    items: [{ id: "item-1", item_kind: "research_entry", bucket: "reusable" }],
  };

  const body = buildVersionInheritanceApplyBody(dirtyInput);
  assert.deepEqual(Object.keys(body).sort(), [
    "from_target_id",
    "idempotency_key",
    "item_ids",
    "target_line_id",
    "to_target_id",
  ]);
  assert.deepEqual(body, {
    from_target_id: "tgt-v1",
    to_target_id: "tgt-v2",
    item_ids: ["item-1", "item-2"],
    target_line_id: "line-42",
    idempotency_key: "idem-001",
  });
  assert.equal("symbol_ids" in body, false);
  assert.equal("entry_ids" in body, false);
  assert.equal("include_needs_confirm" in body, false);
  assert.equal("items" in body, false);

  // Optional fields are omitted when empty/unset
  const minimal = buildVersionInheritanceApplyBody({
    from_target_id: "tgt-v1",
    to_target_id: "tgt-v2",
    item_ids: ["item-1"],
    target_line_id: "   ",
    idempotency_key: "",
  });
  assert.deepEqual(Object.keys(minimal).sort(), ["from_target_id", "item_ids", "to_target_id"]);
});

test("Ledger: invalid explicit versions cannot become unconditional requests", () => {
  for (const expected_version of [0, -1, 1.1, NaN, Infinity, 2 ** 53, null, "1"]) {
    assert.throws(() => buildResearchEntryReviewBody({ expected_version }), /expected_version/);
  }
  assert.equal(Object.hasOwn(buildResearchEntryReviewBody({ ledger_status: "draft" }), "expected_version"), false);
});

test("Ledger: reviewed checkpoints and unresolved conflicts follow status, not kind alone", () => {
  const reviewed = { kind: "checkpoint", ledger_status: "reviewed" };
  assert.equal(summarizeLedgerEvidence([]).verified, false);
  for (const ledger_status of [undefined, "draft", "stale", "evidenced", "conflicted", "unknown"]) {
    assert.equal(summarizeLedgerEvidence([{ kind: "checkpoint", ledger_status }]).verified, false);
  }
  assert.deepEqual(summarizeLedgerEvidence([reviewed, { kind: "conflict", ledger_status: "reviewed" }]), {
    checkpointCount: 1,
    conflictCount: 0,
    verified: true,
  });
  for (const kind of ["checkpoint", "fact", "conflict"]) {
    assert.deepEqual(summarizeLedgerEvidence([reviewed, { kind, ledger_status: "conflicted", status: "reviewed" }]), {
      checkpointCount: 1,
      conflictCount: 1,
      verified: false,
    });
  }
  assert.equal(summarizeLedgerEvidence([reviewed, { kind: "conflict" }]).verified, false);
});

test("Graph: refresh errors suppress both stale sources until recovery, including a valid empty graph", () => {
  const previous = { total_nodes: 36, dynamic_verified_count: 13 };
  assert.equal(graphPanelCoverage(false, null, previous).state, "ready");
  assert.deepEqual(graphPanelCoverage(false, "failed", previous, previous), { state: "error", coverage: undefined });
  assert.deepEqual(graphPanelCoverage(true, null, previous), { state: "loading", coverage: undefined });
  assert.deepEqual(graphPanelCoverage(false, null, { total_nodes: 0, dynamic_verified_count: 0 }), {
    state: "ready",
    coverage: { total: 0, verified: 0 },
  });
});

test("Contract: buildResearchEntryReviewBody strips reviewed_by and forwards expected_version + evidence refs", () => {
  const dirtyReview = {
    status: "reviewed",
    ledger_status: "reviewed",
    reviewed_by: "spoofed-client-user",
    review_note: "Verified against Frida trace",
    expected_version: 3,
    supporting_refs: ["node:a", "node:b"],
    contradicting_refs: [],
    applicable_target_id: "tgt-v2",
  };

  const body = buildResearchEntryReviewBody(dirtyReview);
  assert.equal("reviewed_by" in body, false);
  assert.deepEqual(body, {
    ledger_status: "reviewed",
    status: "reviewed",
    review_note: "Verified against Frida trace",
    expected_version: 3,
    supporting_refs: ["node:a", "node:b"],
    contradicting_refs: [],
    applicable_target_id: "tgt-v2",
  });
});

test("Contract: buildLiveMemoryReadBody strips unused process/follow_pointers and preserves valid fields", () => {
  const dirtyMemReq = {
    address: "libnative.so+0x1200",
    size: 128,
    host_id: "host-1",
    device_id: "dev-1",
    package_name: "com.demo.app",
    process_name: "com.demo.app",
    process: "legacy-unused-process",
    follow_pointers: true,
    ptr_size: 8,
    pointer_size: 8,
    deref_offsets: [0, 16, -4],
    struct_id: "struct-1",
  };

  const body = buildLiveMemoryReadBody(dirtyMemReq);
  assert.equal("process" in body, false);
  assert.equal("follow_pointers" in body, false);
  assert.deepEqual(body, {
    address: "libnative.so+0x1200",
    size: 128,
    host_id: "host-1",
    device_id: "dev-1",
    package_name: "com.demo.app",
    process_name: "com.demo.app",
    pointer_size: 8,
    ptr_size: 8,
    deref_offsets: [0, 16],
    struct_id: "struct-1",
  });
});

test("P2-03: inheritance preview guard binds (projectId, fromTargetId, toTargetId, seq) and apply summary never fabricates success", () => {
  const guard = createInheritancePreviewGuard("bp-1", "tgt-v1", "tgt-v2");
  const tok1 = guard.next("bp-1", "tgt-v1", "tgt-v2");
  assert.equal(guard.isCurrent(tok1), true);

  // Switching business project immediately invalidates in-flight preview
  guard.invalidate("bp-2", "tgt-v1", "tgt-v2");
  assert.equal(guard.isCurrent(tok1), false);

  const tok2 = guard.next("bp-2", "tgt-v1", "tgt-v2");
  assert.equal(guard.isCurrent(tok2), true);

  // Switching destination target invalidates previous response
  guard.invalidate("bp-2", "tgt-v1", "tgt-v3");
  assert.equal(guard.isCurrent(tok2), false);

  // Missing counts + empty results MUST NOT fall back to "all succeeded"
  const missingCounts = summarizeInheritanceApplyResult({});
  assert.equal(missingCounts.countsUnknown, true);
  assert.equal(missingCounts.appliedCount, null);
  assert.equal(missingCounts.skippedCount, null);
  assert.equal(missingCounts.failedCount, null);

  // Per-item results accurately report applied / skipped / failed counts and reasons
  const detailed = summarizeInheritanceApplyResult({
    results: [
      { item_id: "i-1", status: "applied", target_node_id: "n-1" },
      { item_id: "i-2", status: "skipped", reason: "target node already has a human-reviewed symbol mapping" },
      { item_id: "i-3", status: "failed", reason: "write conflict" },
    ],
  });
  assert.equal(detailed.countsUnknown, false);
  assert.equal(detailed.appliedCount, 1);
  assert.equal(detailed.skippedCount, 1);
  assert.equal(detailed.failedCount, 1);
  assert.equal(detailed.results.length, 3);
});

test("P1-01 & P2-05: replay DTO normalization handles structured/string techniques, meta.inherited_from_*, linked_nodes, and unified dynamic counts", () => {
  // Structured + string fallback techniques strictly separate detected vs suspected
  const techniques = normalizeDetectedTechniques([
    { id: "ollvm", label: "OLLVM", group: "obfuscation", status: "detected", evidence_node_count: 7 },
    { id: "frida_detect", label: "Anti-Frida", group: "anti_hook", status: "suspected", evidence_node_count: 2 },
    "LegacyStringHint",
  ]);
  assert.equal(techniques.length, 3);
  assert.equal(techniques[0].status, "detected");
  assert.equal(techniques[1].status, "suspected");
  assert.equal(techniques[2].status, "suspected");
  assert.equal(techniques[2].label, "LegacyStringHint");

  // Inheritance provenance extracted cleanly from entry.meta.inherited_from_*
  const inh = extractEntryInheritance({
    id: "rent-2",
    target_id: "tgt-v2",
    line_id: "line-1",
    kind: "fact",
    title: "AES key schedule",
    body: "",
    source: "",
    created_at: "",
    updated_at: "",
    meta: {
      inherited_from_target: "tgt-v1",
      inherited_from_entry: "rent-1",
      inherited_from_node: "native:0x1000",
      inheritance_score: 0.91,
      inheritance_bucket: "reusable",
    },
  });
  assert.deepEqual(inh, {
    from_target_id: "tgt-v1",
    from_target_label: undefined,
    from_entry_id: "rent-1",
    from_node_id: "native:0x1000",
    bucket: "reusable",
    match_score: 0.91,
    match_reasons: undefined,
    inherited_at: undefined,
  });

  // Canonical linked_nodes DTO normalization
  const node = normalizeReplayLinkedNode({
    id: "n-1",
    name: "sub_1234",
    semantic_name: "signRequest",
    layer: "native",
    lang: "native",
    addr: "0x1234",
    dynamic_hits: 9,
  });
  assert.deepEqual(node, {
    id: "n-1",
    displayName: "signRequest",
    name: "sub_1234",
    semantic_name: "signRequest",
    layer: "native",
    lang: "native",
    addr: "0x1234",
    dynamic_hits: 9,
  });
});

test("Coverage counts distinct verified nodes from one complete snapshot, not events or partial lists", () => {
  const graph = { total_nodes: 200, dynamic_nodes: 12, dynamic_verified_count: 59 };
  const topic = { total_nodes: 200, dynamic_verified_nodes: 59 };
  const expected = { total: 200, verified: 59 };
  assert.deepEqual(resolveGraphCoverage(graph, topic), expected);
  assert.deepEqual(resolveGraphCoverage({ total_nodes: 100, dynamic_nodes: 12 }, topic), expected);
  assert.deepEqual(resolveGraphCoverage(topic), expected);
  assert.deepEqual(resolveGraphCoverage({ total_nodes: 0, dynamic_verified_count: 0 }), { total: 0, verified: 0 });
  assert.equal(resolveGraphCoverage({ total_nodes: 200 }, { dynamic_verified_count: 59 }), undefined);
  assert.equal(resolveGraphCoverage({ total_nodes: 200, dynamic_nodes: 12 }), undefined);
  assert.equal(resolveGraphCoverage(null, undefined), undefined);
  for (const invalid of [-1, 201, 0.5, Number.NaN, Infinity, "12"]) {
    assert.equal(resolveGraphCoverage({ ...graph, dynamic_verified_count: invalid }), undefined);
  }
});
