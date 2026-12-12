"use client";

import * as React from "react";

import {
  ActivityIcon,
  ArrowUpRightIcon,
  BookOpenIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
  RadioIcon,
  ShieldIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { t } from "@/i18n";

import {
  getRevlabCapabilities,
  getTargetPolicy,
  getTargetTimeline,
  listRevlabPlaybooks,
  openTargetEventsStream,
  updateTargetPolicy,
} from "./api";
import {
  type BackfillRetryScheduler,
  MAX_TIMELINE_WINDOW,
  computeBackfillStartSeq,
  createBackfillRetryScheduler,
  fetchPaginatedTimelineGap,
  mergeTimelineBatch,
  mergeTimelineEvent,
  resolveSelectedTimelineEvent,
} from "./timeline-utils";
import type {
  RevlabCapabilitiesResponse,
  RevlabPlaybook,
  RevlabTarget,
  RevlabTargetPolicy,
  RevlabTimelineEvent,
  RevlabTopicLens,
} from "./types";

export { mergeTimelineEvent };

export interface UnifiedTimelinePanelProps {
  target: RevlabTarget;
  compact?: boolean;
  onJumpNode?: (nodeId: string) => void;
  onApplyPlaybook?: (pb: RevlabPlaybook) => void;
}

export type UnifiedTimelineProps = UnifiedTimelinePanelProps;

export function UnifiedTimelinePanel({
  target,
  compact = false,
  onJumpNode,
  onApplyPlaybook,
}: UnifiedTimelinePanelProps) {
  const [events, setEvents] = React.useState<RevlabTimelineEvent[]>([]);
  const [selectedSeq, setSelectedSeq] = React.useState<number | null>(null);
  const [sseConnected, setSseConnected] = React.useState(false);
  const [kindFilter, setKindFilter] = React.useState("all");
  const [auxTab, setAuxTab] = React.useState<"playbooks" | "policy">("playbooks");
  const [playbooks, setPlaybooks] = React.useState<RevlabPlaybook[]>([]);
  const [caps, setCaps] = React.useState<RevlabCapabilitiesResponse | null>(null);
  const [policy, setPolicy] = React.useState<RevlabTargetPolicy | null>(null);
  const [savingPolicy, setSavingPolicy] = React.useState(false);

  const mountedRef = React.useRef(true);
  const activeTargetIdRef = React.useRef(target.id);
  activeTargetIdRef.current = target.id;
  const lastConfirmedSeqRef = React.useRef<number>(0);
  const backfillChainRef = React.useRef<Promise<void>>(Promise.resolve());
  const pendingRecoveryTargetSeqRef = React.useRef<number>(0);
  const pendingEventsRef = React.useRef<Map<number, RevlabTimelineEvent>>(new Map());
  const retrySchedulerRef = React.useRef<BackfillRetryScheduler | null>(null);

  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      retrySchedulerRef.current?.cancel();
    };
  }, []);

  React.useEffect(() => {
    let active = true;
    const currentTargetId = target.id;
    let stream: ReturnType<typeof openTargetEventsStream> | null = null;

    retrySchedulerRef.current?.cancel();
    const retryScheduler = createBackfillRetryScheduler<number>(
      (fn, delayMs) => window.setTimeout(fn, delayMs),
      (id) => window.clearTimeout(id),
    );
    retrySchedulerRef.current = retryScheduler;

    lastConfirmedSeqRef.current = 0;
    pendingRecoveryTargetSeqRef.current = 0;
    pendingEventsRef.current.clear();
    backfillChainRef.current = Promise.resolve();
    setEvents([]);
    setSelectedSeq(null);
    setSseConnected(false);

    const isStale = () => !active || !mountedRef.current || activeTargetIdRef.current !== currentTargetId;

    const bufferPendingEvent = (ev: RevlabTimelineEvent) => {
      const map = pendingEventsRef.current;
      map.set(ev.seq, ev);
      if (map.size > MAX_TIMELINE_WINDOW) {
        const sortedSeqs = Array.from(map.keys()).sort((a, b) => a - b);
        const overflow = map.size - MAX_TIMELINE_WINDOW;
        for (let i = 0; i < overflow; i++) {
          map.delete(sortedSeqs[i]);
        }
      }
    };

    const drainContiguousPending = () => {
      const map = pendingEventsRef.current;
      const toMerge: RevlabTimelineEvent[] = [];
      let nextSeq = lastConfirmedSeqRef.current + 1;
      while (map.has(nextSeq)) {
        const ev = map.get(nextSeq)!;
        map.delete(nextSeq);
        toMerge.push(ev);
        lastConfirmedSeqRef.current = nextSeq;
        nextSeq += 1;
      }
      for (const seq of map.keys()) {
        if (seq <= lastConfirmedSeqRef.current) {
          map.delete(seq);
        }
      }
      if (toMerge.length > 0) {
        setEvents((prev) => mergeTimelineBatch(prev, toMerge, MAX_TIMELINE_WINDOW));
      }
    };

    const scheduleRetry = (resetBackoff: boolean) => {
      if (isStale()) return;
      if (pendingRecoveryTargetSeqRef.current <= lastConfirmedSeqRef.current) {
        retryScheduler.cancel();
        pendingRecoveryTargetSeqRef.current = 0;
        return;
      }
      if (retryScheduler.isPending()) return;
      const attempt = resetBackoff ? 0 : retryScheduler.getAttempts();
      retryScheduler.schedule(attempt, () => {
        if (isStale()) return;
        if (pendingRecoveryTargetSeqRef.current > lastConfirmedSeqRef.current) {
          enqueueGapBackfill(pendingRecoveryTargetSeqRef.current);
        }
      });
    };

    const enqueueGapBackfill = (targetHighWaterSeq: number) => {
      if (targetHighWaterSeq > pendingRecoveryTargetSeqRef.current) {
        pendingRecoveryTargetSeqRef.current = targetHighWaterSeq;
      }
      backfillChainRef.current = backfillChainRef.current
        .then(async () => {
          if (isStale()) return;
          const targetSeq = pendingRecoveryTargetSeqRef.current;
          if (targetSeq <= lastConfirmedSeqRef.current) {
            retryScheduler.cancel();
            pendingRecoveryTargetSeqRef.current = 0;
            return;
          }

          const startSeq = lastConfirmedSeqRef.current;
          if (startSeq < targetSeq - 1) {
            const gapResult = await fetchPaginatedTimelineGap(
              async (sinceSeq, limit) => {
                if (isStale()) return [];
                const page = await getTargetTimeline(currentTargetId, { since_seq: sinceSeq, limit });
                return page.events ?? [];
              },
              startSeq,
              targetSeq,
              200,
            );
            if (isStale()) return;

            // Merge ONLY strictly contiguous confirmed events and advance cursor ONLY to reachedSeq.
            if (gapResult.events.length > 0) {
              setEvents((prev) => mergeTimelineBatch(prev, gapResult.events, MAX_TIMELINE_WINDOW));
            }
            if (gapResult.reachedSeq > lastConfirmedSeqRef.current) {
              lastConfirmedSeqRef.current = gapResult.reachedSeq;
            }

            // ONLY apply deferred incoming SSE event(s) once gap recovery reached targetSeq - 1 completely.
            if (gapResult.complete && gapResult.reachedSeq >= targetSeq - 1) {
              drainContiguousPending();
            } else {
              // Prune any buffered events already covered by the confirmed prefix.
              for (const seq of pendingEventsRef.current.keys()) {
                if (seq <= lastConfirmedSeqRef.current) {
                  pendingEventsRef.current.delete(seq);
                }
              }
            }

            if (lastConfirmedSeqRef.current >= pendingRecoveryTargetSeqRef.current) {
              retryScheduler.cancel();
              pendingRecoveryTargetSeqRef.current = 0;
            } else {
              // Incomplete recovery (hole, hitMaxPages, error, or newer SSE high-water mark):
              // schedule background catch-up retry even if no new SSE events ever arrive.
              scheduleRetry(gapResult.hitMaxPages && gapResult.reachedSeq > startSeq);
            }
          } else {
            drainContiguousPending();
            if (lastConfirmedSeqRef.current >= pendingRecoveryTargetSeqRef.current) {
              retryScheduler.cancel();
              pendingRecoveryTargetSeqRef.current = 0;
            } else {
              scheduleRetry(false);
            }
          }
        })
        .catch(() => {
          if (!isStale() && pendingRecoveryTargetSeqRef.current > lastConfirmedSeqRef.current) {
            scheduleRetry(false);
          }
        });
    };

    const init = async () => {
      try {
        const tlPromise = getTargetTimeline(currentTargetId, { limit: 200 });
        const auxPromises = compact
          ? Promise.resolve<[RevlabPlaybook[], RevlabCapabilitiesResponse | null, RevlabTargetPolicy | null]>([
              [],
              null,
              null,
            ])
          : Promise.all([
              listRevlabPlaybooks().catch(() => []),
              getRevlabCapabilities().catch(() => null),
              getTargetPolicy(currentTargetId).catch(() => null),
            ]);

        const [tl, [pbs, capRes, pol]] = await Promise.all([tlPromise, auxPromises]);
        if (isStale()) return;

        const mergedInitial = mergeTimelineBatch([], tl.events ?? [], MAX_TIMELINE_WINDOW);
        const latestInitialSeq = mergedInitial.length > 0 ? mergedInitial[mergedInitial.length - 1].seq : 0;
        lastConfirmedSeqRef.current = Math.max(tl.latest_seq ?? 0, latestInitialSeq);

        setEvents(mergedInitial);
        setSelectedSeq(mergedInitial.length > 0 ? mergedInitial[mergedInitial.length - 1].seq : null);
        if (!compact) {
          setPlaybooks(pbs);
          setCaps(capRes);
          setPolicy(pol);
        }

        stream = openTargetEventsStream(currentTargetId, lastConfirmedSeqRef.current);
        stream.onopen = () => {
          if (!isStale()) setSseConnected(true);
        };
        stream.onmessage = (msg: MessageEvent) => {
          if (isStale()) return;
          try {
            const parsed = JSON.parse(String(msg.data)) as RevlabTimelineEvent;
            if (!parsed || typeof parsed.seq !== "number") return;
            if (parsed.seq <= lastConfirmedSeqRef.current) return;

            const gapStart = computeBackfillStartSeq(lastConfirmedSeqRef.current, parsed.seq);
            if (gapStart !== null || pendingRecoveryTargetSeqRef.current > lastConfirmedSeqRef.current) {
              // Defer merging until contiguous gap recovery confirms everything up to parsed.seq - 1.
              bufferPendingEvent(parsed);
              retryScheduler.cancel();
              enqueueGapBackfill(parsed.seq);
            } else {
              lastConfirmedSeqRef.current = parsed.seq;
              setEvents((prev) => mergeTimelineEvent(prev, parsed, MAX_TIMELINE_WINDOW));
            }
          } catch {
            /* ignore heartbeat */
          }
        };
        stream.onerror = () => {
          if (!isStale()) setSseConnected(false);
        };
      } catch {
        /* ignore */
      }
    };
    void init();
    return () => {
      active = false;
      retryScheduler.cancel();
      pendingRecoveryTargetSeqRef.current = 0;
      pendingEventsRef.current.clear();
      stream?.close();
    };
  }, [target.id, compact]);

  const filtered = React.useMemo(
    () => (kindFilter === "all" ? events : events.filter((e) => e.kind === kindFilter)),
    [events, kindFilter],
  );

  const windowSelection = React.useMemo(
    () => resolveSelectedTimelineEvent(events, selectedSeq),
    [events, selectedSeq],
  );
  const filteredSelection = React.useMemo(
    () => resolveSelectedTimelineEvent(filtered, selectedSeq),
    [filtered, selectedSeq],
  );

  const selectedEvent = filteredSelection.event;
  const activeIdx = filteredSelection.index;

  const selectByIndex = (idx: number) => {
    const ev = filtered[idx];
    if (!ev) return;
    setSelectedSeq(ev.seq);
    if (ev.node_id && onJumpNode) onJumpNode(ev.node_id);
  };

  const stepCursor = (delta: number) => {
    if (filtered.length === 0) return;
    const baseIdx = activeIdx >= 0 ? activeIdx : delta > 0 ? -1 : filtered.length;
    const nextIdx = Math.max(0, Math.min(filtered.length - 1, baseIdx + delta));
    selectByIndex(nextIdx);
  };

  const handlePolicySave = async (patch: Partial<RevlabTargetPolicy>) => {
    setSavingPolicy(true);
    try {
      const updated = await updateTargetPolicy(target.id, { ...policy, ...patch });
      setPolicy(updated);
      toast.success(t("Updated target security & egress policy"));
    } catch (e) {
      toast.error(e instanceof Error ? e.message : t("Failed to save policy"));
    } finally {
      setSavingPolicy(false);
    }
  };

  const kinds = React.useMemo(() => Array.from(new Set(events.map((e) => e.kind))), [events]);

  return (
    <div className={compact ? "min-w-0 space-y-2 text-xs" : "min-w-0 space-y-4 text-xs"}>
      {/* Unified Sequenced Timeline + Replay Scrubber */}
      <div className={`min-w-0 rounded-lg border border-border/70 bg-card ${compact ? "space-y-2 p-2.5" : "space-y-3 p-3"}`}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex min-w-0 items-center gap-2 font-medium text-sm">
            <ActivityIcon className="size-4 shrink-0 text-primary" />
            <span className="truncate">{t("Unified Sequenced Timeline (R13)")}</span>
            <Badge variant={sseConnected ? "secondary" : "outline"} className="shrink-0 gap-1 text-[10px]">
              <RadioIcon className={`size-3 ${sseConnected ? "text-emerald-500" : "text-muted-foreground"}`} />
              {sseConnected ? t("Live SSE") : t("Snapshot")}
            </Badge>
            {windowSelection.evicted && selectedSeq !== null && (
              <Badge variant="outline" className="shrink-0 font-mono text-[10px] text-amber-600 dark:text-amber-300">
                #{selectedSeq}
              </Badge>
            )}
          </div>
          <div className="flex shrink-0 items-center gap-1.5">
            <select
              aria-label={t("Filter timeline events by kind")}
              value={kindFilter}
              onChange={(e) => {
                const nextKind = e.target.value;
                setKindFilter(nextKind);
                const nextFiltered = nextKind === "all" ? events : events.filter((ev) => ev.kind === nextKind);
                if (nextFiltered.length > 0 && !nextFiltered.some((ev) => ev.seq === selectedSeq)) {
                  setSelectedSeq(nextFiltered[nextFiltered.length - 1].seq);
                }
              }}
              className="h-7 rounded-md border border-input bg-background px-2 text-xs"
            >
              <option value="all">{t("All events")}</option>
              {kinds.map((k) => (
                <option key={k} value={k}>
                  {k}
                </option>
              ))}
            </select>
            <Button
              size="icon"
              variant="outline"
              className="size-7"
              aria-label={t("Previous timeline event")}
              onClick={() => stepCursor(-1)}
              disabled={filtered.length === 0}
            >
              <ChevronLeftIcon className="size-3.5" />
            </Button>
            <Button
              size="icon"
              variant="outline"
              className="size-7"
              aria-label={t("Next timeline event")}
              onClick={() => stepCursor(1)}
              disabled={filtered.length === 0}
            >
              <ChevronRightIcon className="size-3.5" />
            </Button>
          </div>
        </div>

        {filtered.length > 0 && (
          <div className="flex min-w-0 items-center gap-2">
            <span className="shrink-0 font-mono text-[10px] text-muted-foreground tabular-nums">
              #{selectedEvent?.seq ?? selectedSeq ?? 0} ({activeIdx >= 0 ? activeIdx + 1 : 0}/{filtered.length})
            </span>
            <input
              type="range"
              aria-label={t("Timeline replay cursor")}
              min={0}
              max={Math.max(0, filtered.length - 1)}
              value={activeIdx >= 0 ? activeIdx : Math.max(0, filtered.length - 1)}
              onChange={(e) => selectByIndex(Number(e.target.value))}
              className="min-w-0 flex-1 accent-primary"
            />
          </div>
        )}

        <div className={`${compact ? "max-h-44" : "max-h-64"} min-w-0 space-y-1 overflow-y-auto`}>
          {filtered.length === 0 ? (
            <div className="py-5 text-center text-muted-foreground">{t("No timeline events recorded yet")}</div>
          ) : (
            filtered.map((ev) => {
              const isSelected = selectedSeq === ev.seq;
              return (
                <div
                  key={ev.seq}
                  className={`flex min-w-0 items-center justify-between gap-2 rounded border px-2.5 py-1.5 transition-colors ${
                    isSelected ? "border-primary bg-primary/5" : "border-border/50 hover:bg-muted/30"
                  }`}
                >
                  <button
                    type="button"
                    onClick={() => setSelectedSeq(ev.seq)}
                    className="min-w-0 flex-1 text-left"
                  >
                    <div className="flex min-w-0 items-center gap-1.5">
                      <Badge variant="outline" className="shrink-0 font-mono text-[10px]">
                        #{ev.seq}
                      </Badge>
                      <Badge variant="secondary" className="shrink-0 text-[10px]">
                        {ev.kind}
                      </Badge>
                      <span className="min-w-0 truncate font-medium text-foreground">
                        {ev.summary || ev.title || ev.kind}
                      </span>
                    </div>
                    {ev.node_id && (
                      <div className="mt-0.5 truncate font-mono text-[10px] text-muted-foreground">{ev.node_id}</div>
                    )}
                  </button>
                  {ev.node_id && onJumpNode && (
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-6 shrink-0 gap-1 px-1.5 text-[10px]"
                      onClick={() => {
                        setSelectedSeq(ev.seq);
                        onJumpNode(ev.node_id!);
                      }}
                    >
                      <ArrowUpRightIcon className="size-3" />
                      {t("Graph")}
                    </Button>
                  )}
                </div>
              );
            })
          )}
        </div>
      </div>

      {/* Full mode only: Playbooks / Policy & Capability Matrix in clean tabbed container */}
      {!compact && (
        <div className="min-w-0 space-y-3 rounded-lg border border-border/70 bg-card p-3">
          <div className="flex flex-wrap items-center gap-1.5 border-b border-border/60 pb-2">
            <Button
              size="sm"
              variant={auxTab === "playbooks" ? "default" : "outline"}
              className="h-7 gap-1.5 text-xs"
              onClick={() => setAuxTab("playbooks")}
            >
              <BookOpenIcon className="size-3.5" />
              {t("Commercial Playbook Templates")}
            </Button>
            <Button
              size="sm"
              variant={auxTab === "policy" ? "default" : "outline"}
              className="h-7 gap-1.5 text-xs"
              onClick={() => setAuxTab("policy")}
            >
              <ShieldIcon className="size-3.5" />
              {t("Security Boundary & Capability Matrix")}
            </Button>
          </div>

          {auxTab === "playbooks" ? (
            <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
              {playbooks.map((pb) => (
                <div key={pb.id} className="min-w-0 space-y-1 rounded border border-border/60 bg-muted/20 p-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="min-w-0 truncate font-medium text-foreground">{pb.title}</span>
                    <Badge variant="outline" className="shrink-0 text-[10px]">
                      {pb.recommended_lens as RevlabTopicLens}
                    </Badge>
                  </div>
                  <div className="text-[11px] text-muted-foreground">{pb.summary}</div>
                  {onApplyPlaybook && (
                    <Button
                      size="sm"
                      variant="outline"
                      className="mt-1 h-7 text-[11px]"
                      onClick={() => onApplyPlaybook(pb)}
                    >
                      {t("Apply Playbook")}
                    </Button>
                  )}
                </div>
              ))}
            </div>
          ) : (
            <div className="min-w-0 space-y-3">
              {policy && (
                <div className="grid grid-cols-1 gap-2 rounded border border-border/60 bg-muted/20 p-2.5 sm:grid-cols-2">
                  <label className="min-w-0 space-y-1">
                    <span className="block text-[11px] text-muted-foreground">{t("Authorization Mode")}</span>
                    <select
                      disabled={savingPolicy}
                      value={policy.auth_mode}
                      onChange={(e) => handlePolicySave({ auth_mode: e.target.value as RevlabTargetPolicy["auth_mode"] })}
                      className="h-8 w-full min-w-0 rounded-md border border-input bg-background px-2 text-xs"
                    >
                      <option value="read_only">{t("Read-Only Analysis (Default)")}</option>
                      <option value="authorized_test">{t("Authorized Self-Owned Test")}</option>
                    </select>
                  </label>
                  <label className="min-w-0 space-y-1">
                    <span className="block text-[11px] text-muted-foreground">{t("Model Egress & Redaction")}</span>
                    <select
                      disabled={savingPolicy}
                      value={policy.egress_mode}
                      onChange={(e) => handlePolicySave({ egress_mode: e.target.value as RevlabTargetPolicy["egress_mode"] })}
                      className="h-8 w-full min-w-0 rounded-md border border-input bg-background px-2 text-xs"
                    >
                      <option value="redacted_only">{t("Redacted Only (Recommended)")}</option>
                      <option value="local_only">{t("Local Models Only")}</option>
                      <option value="allow_external">{t("Allow External Models")}</option>
                    </select>
                  </label>
                </div>
              )}

              <div className="overflow-x-auto rounded border border-border/60">
                <table className="w-full text-left text-[11px]">
                  <thead className="bg-muted/40 text-muted-foreground">
                    <tr>
                      <th className="px-2 py-1.5">{t("Platform")}</th>
                      <th className="px-2 py-1.5">{t("Format")}</th>
                      <th className="px-2 py-1.5">{t("Capability")}</th>
                      <th className="px-2 py-1.5">{t("Status")}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border/50">
                    {(caps?.matrix ?? []).map((row, idx) => (
                      <tr key={idx}>
                        <td className="px-2 py-1 font-medium">{row.platform}</td>
                        <td className="px-2 py-1 font-mono">{row.format}</td>
                        <td className="px-2 py-1">{row.capability}</td>
                        <td className="px-2 py-1">
                          <Badge
                            variant={
                              row.status === "verified" || row.status === "available"
                                ? "secondary"
                                : row.status === "preview_only"
                                  ? "outline"
                                  : "destructive"
                            }
                            className="text-[10px]"
                          >
                            {row.status}
                          </Badge>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
