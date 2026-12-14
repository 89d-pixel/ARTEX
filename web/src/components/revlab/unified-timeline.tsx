"use client";

import * as React from "react";

import {
  ActivityIcon,
  AlertTriangleIcon,
  ArrowUpRightIcon,
  BookOpenIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
  ClockIcon,
  RadioIcon,
  RefreshCwIcon,
  ShieldIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { intlLocale, t } from "@/i18n";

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
  RevlabCapabilityRow,
  RevlabPlaybook,
  RevlabTarget,
  RevlabTargetPolicy,
  RevlabTimelineEvent,
  RevlabTopicLens,
} from "./types";

type CapabilityRowView = RevlabCapabilityRow & {
  arches?: string[];
  tool?: string;
  host_id?: string;
};

type TimelineLoadPhase = "idle" | "loading" | "loaded" | "error";

export { mergeTimelineEvent };

export interface UnifiedTimelinePanelProps {
  target: RevlabTarget;
  compact?: boolean;
  onJumpNode?: (nodeId: string) => void;
  onApplyPlaybook?: (pb: RevlabPlaybook) => void;
  focusSeqRequest?: { seq: number; requestSeq: number } | null;
  refreshVersion?: number;
}

export type UnifiedTimelineProps = UnifiedTimelinePanelProps;

function humanizeEventKind(raw: string): string {
  const cleaned = raw.trim().replace(/[_-]+/g, " ");
  if (!cleaned) return t("Event");
  return cleaned
    .split(/\s+/)
    .map((part) => (part.length <= 3 ? part.toUpperCase() : part[0].toUpperCase() + part.slice(1)))
    .join(" ");
}

function isFailedEventKind(kind: string): boolean {
  const k = kind.toLowerCase();
  return k === "verification_failed" || k.endsWith("_failed") || k.endsWith("_error");
}

function timelineKindLabel(kind: string): string {
  switch (kind) {
    case "graph_delta":
      return t("Call graph delta");
    case "static_analysis":
      return t("Static analysis");
    case "dynamic_trace":
      return t("Dynamic trace");
    case "verification":
      return t("Controlled verification");
    case "verification_created":
      return t("Verification created");
    case "verification_approved":
      return t("Verification approved");
    case "verification_rejected":
      return t("Verification rejected");
    case "verification_completed":
      return t("Verification completed");
    case "verification_failed":
      return t("Verification failed");
    case "research":
    case "research_entry":
      return t("Research note");
    case "struct_update":
    case "struct_updated":
      return t("Struct update");
    case "struct_deleted":
      return t("Struct deleted");
    case "baseline_freeze":
    case "baseline_frozen":
      return t("Baseline frozen");
    case "regression_diff":
      return t("Regression diff");
    case "task_event":
      return t("AI task");
    case "action_diff":
      return t("Action diff");
    case "packet_backtrace":
      return t("Packet backtrace");
    case "watchpoint":
      return t("Memory watchpoint");
    case "runtime_dump":
      return t("Runtime dump");
    case "adapter_import":
      return t("Engine metadata import");
    case "bridge_sync":
      return t("External bridge sync");
    case "policy_updated":
      return t("Policy updated");
    default:
      return humanizeEventKind(kind);
  }
}

function rowMatchesTargetPlatform(row: CapabilityRowView, target: RevlabTarget): boolean {
  const rp = String(row.platform ?? "").toLowerCase();
  const rf = String(row.format ?? "").toLowerCase();
  const tp = String(target.platform ?? "").toLowerCase();
  const tk = String(target.kind ?? "").toLowerCase();
  if (rp && tp && (rp === tp || rp.includes(tp) || tp.includes(rp))) return true;
  if (rf && tk && (rf === tk || rf.includes(tk) || tk.includes(rf))) return true;
  if ((tk === "pe" || tk === "dll") && (rp === "windows" || rf.includes("pe"))) return true;
  if ((tk === "apk" || tk === "aab" || tk === "dex") && rp === "android") return true;
  if (tk === "ipa" && rp === "ios") return true;
  if ((tk === "macho" || tk === "dylib") && (rp === "macos" || rp === "darwin" || rf.includes("mach"))) return true;
  if ((tk === "elf" || tk === "shared_object") && (rp === "linux" || rf.includes("elf"))) return true;
  return false;
}

function capabilityStatusLabel(status: string): string {
  switch (status) {
    case "verified":
      return t("Verified");
    case "available":
      return t("Available");
    case "preview_only":
      return t("Preview only");
    case "unavailable":
      return t("Unavailable");
    default:
      return status;
  }
}

function capabilityNameLabel(cap: string): string {
  switch (cap) {
    case "static_analysis":
      return t("Static analysis");
    case "device_inventory":
      return t("Device inventory");
    case "frida_attach":
      return t("Frida attach");
    case "frida_spawn":
      return t("Frida spawn");
    case "unicorn_emulation":
      return t("Unicorn emulation");
    default:
      return cap;
  }
}

function lensLabel(lens: RevlabTopicLens | string): string {
  switch (lens) {
    case "feature-trace":
      return t("Feature trace");
    case "decision-flow":
      return t("Decision flow");
    case "protection-map":
      return t("Protection map");
    case "security-audit":
      return t("Security audit");
    default:
      return String(lens);
  }
}

function localizePlaybookStepTitle(stepId: string, fallback: string): string {
  switch (stepId) {
    case "static-skeleton":
      return t("Extract Static Call-Graph Skeleton");
    case "action-diff":
      return t("Capture Baseline vs Triggered Action Diff");
    case "packet-backtrace":
      return t("Correlate Outbound Packet Call Stack");
    case "struct-decode":
      return t("Recover Payload Struct & Export C/Python");
    case "adapter-import":
      return t("Import Engine Metadata (Unity IL2CPP / Unreal SDK)");
    case "watchpoint":
      return t("Map Cooldown / Damage State Watchpoints");
    case "policy-auth":
      return t("Confirm Authorized Test Policy");
    case "dual-side-verify":
      return t("Execute Approved Dual-Side Authority Verification");
    case "protection-lens":
      return t("Project Protection-Map Topic Lens");
    case "gap-review":
      return t("Inspect Packed & Reflection Gap Anchors");
    case "dump-ingest":
      return t("Re-Ingest Unpacked Runtime Dump");
    case "exec-report":
      return t("Export Executive Hardening Summary");
    case "bridge-sync":
      return t("Sync Existing Symbols via IDA/Ghidra/JADX Bridge");
    case "boundary-emul":
      return t("Run Offline Boundary Emulation on Critical Parsers");
    case "freeze-baseline":
      return t("Freeze Version Baseline Snapshot");
    case "regression-diff":
      return t("Run Cross-Version Regression & Stale-Evidence Check");
    default:
      return fallback;
  }
}

function localizePlaybook(pb: RevlabPlaybook): {
  title: string;
  summary: string;
  stepTitles: string[];
} {
  let title = pb.title;
  let summary = pb.summary;
  switch (pb.id) {
    case "feature-implementation":
      title = t("Feature Implementation & Protocol Recovery");
      summary = t(
        "Trace a target user feature from UI entry through Java/Native bridges to network serialization and recover structured request/response schemas.",
      );
      break;
    case "game-skill-audit":
    case "game-logic-audit":
      title = t("Game Skill & ServerRPC Authority Audit");
      summary = t(
        "Import Unity IL2CPP or Unreal SDK metadata, surface ServerRPC boundaries, and verify server-side authority on authorized test builds.",
      );
      break;
    case "self-protection-map":
    case "anti-tamper-map":
      title = t("Self-Protection & Anti-Tamper Coverage Map");
      summary = t(
        "Map anti-debug, anti-hook, packer/VM, and integrity checks across early startup and runtime phases to evaluate defensive coverage.",
      );
      break;
    case "legacy-takeover":
      title = t("Legacy Binary Takeover & Regression Baseline");
      summary = t(
        "Establish a reproducible symbol knowledge base, sync reviewed renames with IDA/Ghidra/JADX, and track cross-version regressions.",
      );
      break;
    case "license-gate-audit":
      title = t("License & Entitlement Decision Audit");
      summary = t(
        "Trace entitlement checks, signature verifiers, and server/local decision branches to assess authorization boundaries.",
      );
      break;
    default:
      break;
  }

  const stepTitles = (pb.steps ?? []).map((step) => {
    if (typeof step === "string") return step;
    return localizePlaybookStepTitle(step.id, step.title);
  });

  return { title, summary, stepTitles };
}

function formatEventTimestamp(iso?: string): string {
  if (!iso) return "";
  const ts = Date.parse(iso);
  if (Number.isNaN(ts)) return iso;
  try {
    return new Date(ts).toLocaleString(intlLocale, {
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
      hourCycle: "h23",
    });
  } catch {
    return iso;
  }
}

function errMsg(reason: unknown, fallback: string): string {
  if (reason instanceof Error && reason.message.trim()) return reason.message;
  if (typeof reason === "string" && reason.trim()) return reason;
  return fallback;
}

export function UnifiedTimelinePanel({
  target,
  compact = false,
  onJumpNode,
  onApplyPlaybook,
  focusSeqRequest = null,
  refreshVersion = 0,
}: UnifiedTimelinePanelProps) {
  const [events, setEvents] = React.useState<RevlabTimelineEvent[]>([]);
  const [pinnedHistoricalEvent, setPinnedHistoricalEvent] = React.useState<RevlabTimelineEvent | null>(null);
  const [selectedSeq, setSelectedSeq] = React.useState<number | null>(null);
  const [highlightedSeq, setHighlightedSeq] = React.useState<number | null>(null);
  const [sseConnected, setSseConnected] = React.useState(false);
  const [sseError, setSseError] = React.useState<string | null>(null);
  const [loadPhase, setLoadPhase] = React.useState<TimelineLoadPhase>("idle");
  const loadingInitial = loadPhase === "loading";
  const [initialLoadError, setInitialLoadError] = React.useState<string | null>(null);
  const [kindFilter, setKindFilter] = React.useState("all");
  const [auxTab, setAuxTab] = React.useState<"playbooks" | "policy">("playbooks");
  const [playbooks, setPlaybooks] = React.useState<RevlabPlaybook[]>([]);
  const [playbooksError, setPlaybooksError] = React.useState<string | null>(null);
  const [caps, setCaps] = React.useState<RevlabCapabilitiesResponse | null>(null);
  const [capabilitiesError, setCapabilitiesError] = React.useState<string | null>(null);
  const [policy, setPolicy] = React.useState<RevlabTargetPolicy | null>(null);
  const [policyError, setPolicyError] = React.useState<string | null>(null);
  const [savingPolicy, setSavingPolicy] = React.useState(false);
  const [reloadNonce, setReloadNonce] = React.useState(0);

  const mountedRef = React.useRef(true);
  const activeTargetIdRef = React.useRef(target.id);
  activeTargetIdRef.current = target.id;
  const eventsRef = React.useRef(events);
  eventsRef.current = events;
  const kindFilterRef = React.useRef(kindFilter);
  kindFilterRef.current = kindFilter;
  const focusSeqRequestRef = React.useRef(focusSeqRequest);
  focusSeqRequestRef.current = focusSeqRequest;
  const prevTargetIdRef = React.useRef<string>("");
  const lastConfirmedSeqRef = React.useRef<number>(0);
  const backfillChainRef = React.useRef<Promise<void>>(Promise.resolve());
  const pendingRecoveryTargetSeqRef = React.useRef<number>(0);
  const pendingEventsRef = React.useRef<Map<number, RevlabTimelineEvent>>(new Map());
  const retrySchedulerRef = React.useRef<BackfillRetryScheduler | null>(null);
  const listContainerRef = React.useRef<HTMLDivElement>(null);
  const handledFocusRequestSeqRef = React.useRef<number>(0);
  const inFlightHistoricalFocusSeqRef = React.useRef<number>(0);
  const highlightTimerRef = React.useRef<ReturnType<typeof setTimeout> | null>(null);

  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      retrySchedulerRef.current?.cancel();
      if (highlightTimerRef.current) clearTimeout(highlightTimerRef.current);
    };
  }, []);

  const scrollSeqIntoView = React.useCallback((seq: number) => {
    requestAnimationFrame(() => {
      const container = listContainerRef.current;
      if (!container) return;
      const row = container.querySelector<HTMLElement>(`[data-timeline-seq="${seq}"]`);
      row?.scrollIntoView({ behavior: "smooth", block: "center" });
    });
  }, []);

  React.useEffect(() => {
    let active = true;
    const currentTargetId = target.id;
    const isTargetSwitch = prevTargetIdRef.current !== currentTargetId;
    prevTargetIdRef.current = currentTargetId;
    let stream: ReturnType<typeof openTargetEventsStream> | null = null;

    retrySchedulerRef.current?.cancel();
    const retryScheduler = createBackfillRetryScheduler<number>(
      (fn, delayMs) => window.setTimeout(fn, delayMs),
      (id) => window.clearTimeout(id),
    );
    retrySchedulerRef.current = retryScheduler;

    pendingRecoveryTargetSeqRef.current = 0;
    pendingEventsRef.current.clear();
    backfillChainRef.current = Promise.resolve();
    inFlightHistoricalFocusSeqRef.current = 0;
    setSseConnected(false);
    setSseError(null);
    setLoadPhase("loading");

    if (isTargetSwitch) {
      lastConfirmedSeqRef.current = 0;
      setEvents([]);
      setPinnedHistoricalEvent(null);
      setSelectedSeq(null);
      setHighlightedSeq(null);
      setInitialLoadError(null);
      setPlaybooks([]);
      setPlaybooksError(null);
      setCaps(null);
      setCapabilitiesError(null);
      setPolicy(null);
      setPolicyError(null);
    }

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

            if (gapResult.events.length > 0) {
              setEvents((prev) => mergeTimelineBatch(prev, gapResult.events, MAX_TIMELINE_WINDOW));
            }
            if (gapResult.reachedSeq > lastConfirmedSeqRef.current) {
              lastConfirmedSeqRef.current = gapResult.reachedSeq;
            }

            if (gapResult.complete && gapResult.reachedSeq >= targetSeq - 1) {
              drainContiguousPending();
            } else {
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

    const connectStream = () => {
      if (isStale()) return;
      stream = openTargetEventsStream(currentTargetId, lastConfirmedSeqRef.current);
      stream.onopen = () => {
        if (!isStale()) {
          setSseConnected(true);
          setSseError(null);
        }
      };
      stream.onmessage = (msg: MessageEvent) => {
        if (isStale()) return;
        try {
          const parsed = JSON.parse(String(msg.data)) as RevlabTimelineEvent;
          if (!parsed || typeof parsed.seq !== "number") return;
          if (parsed.seq <= lastConfirmedSeqRef.current) return;

          const gapStart = computeBackfillStartSeq(lastConfirmedSeqRef.current, parsed.seq);
          if (gapStart !== null || pendingRecoveryTargetSeqRef.current > lastConfirmedSeqRef.current) {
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
        if (!isStale()) {
          setSseConnected(false);
          setSseError(t("Live stream interrupted — retrying"));
        }
      };
    };

    const init = async () => {
      const tlPromise = getTargetTimeline(currentTargetId, { limit: 200 });
      const auxPromises = compact
        ? Promise.resolve<
            [
              PromiseSettledResult<RevlabPlaybook[]>,
              PromiseSettledResult<RevlabCapabilitiesResponse>,
              PromiseSettledResult<RevlabTargetPolicy>,
            ]
          >([
            { status: "fulfilled", value: [] },
            { status: "fulfilled", value: { hosts: [], matrix: [] } },
            {
              status: "fulfilled",
              value: {
                target_id: currentTargetId,
                auth_mode: "read_only",
                egress_mode: "redacted_only",
                require_approval: true,
              },
            },
          ])
        : Promise.allSettled([
            listRevlabPlaybooks(currentTargetId),
            getRevlabCapabilities(),
            getTargetPolicy(currentTargetId),
          ]);

      const [tlRes, auxResults] = await Promise.all([
        tlPromise.then(
          (value) => ({ status: "fulfilled" as const, value }),
          (reason) => ({ status: "rejected" as const, reason }),
        ),
        auxPromises,
      ]);

      if (isStale()) return;

      if (tlRes.status === "fulfilled") {
        const tl = tlRes.value;
        const mergedInitial = mergeTimelineBatch([], tl.events ?? [], MAX_TIMELINE_WINDOW);
        const latestInitialSeq = mergedInitial.length > 0 ? mergedInitial[mergedInitial.length - 1].seq : 0;
        lastConfirmedSeqRef.current = Math.max(tl.latest_seq ?? 0, latestInitialSeq);

        setInitialLoadError(null);
        setEvents(mergedInitial);
        const hasPendingFocus = Boolean(
          focusSeqRequestRef.current && focusSeqRequestRef.current.requestSeq !== handledFocusRequestSeqRef.current,
        );
        setSelectedSeq((prev) => {
          if (hasPendingFocus) return prev;
          if (prev !== null && mergedInitial.some((ev) => ev.seq === prev)) return prev;
          return mergedInitial.length > 0 ? mergedInitial[mergedInitial.length - 1].seq : null;
        });
        setLoadPhase("loaded");
      } else {
        setInitialLoadError(errMsg(tlRes.reason, t("Failed to load timeline events")));
        setLoadPhase("error");
      }

      if (!compact) {
        const [pbRes, capRes, polRes] = auxResults;
        if (pbRes.status === "fulfilled") {
          setPlaybooks(pbRes.value);
          setPlaybooksError(null);
        } else {
          setPlaybooksError(errMsg(pbRes.reason, t("Failed to load playbook catalog")));
        }

        if (capRes.status === "fulfilled") {
          setCaps(capRes.value);
          setCapabilitiesError(null);
        } else {
          setCapabilitiesError(errMsg(capRes.reason, t("Failed to load capability matrix")));
        }

        if (polRes.status === "fulfilled") {
          setPolicy(polRes.value);
          setPolicyError(null);
        } else {
          setPolicyError(errMsg(polRes.reason, t("Failed to load target policy")));
        }
      }

      connectStream();
    };

    void init();
    return () => {
      active = false;
      retryScheduler.cancel();
      pendingRecoveryTargetSeqRef.current = 0;
      pendingEventsRef.current.clear();
      stream?.close();
    };
  }, [target.id, compact, refreshVersion, reloadNonce]);

  const filtered = React.useMemo(
    () => (kindFilter === "all" ? events : events.filter((e) => e.kind === kindFilter)),
    [events, kindFilter],
  );

  // P0-06, P1-03, P1-04 & P1-2: Handle cross-panel focusSeqRequest only after loadPhase === "loaded",
  // and attempt a targeted historical fetch (from_seq) decoupled from live SSE events updates.
  React.useEffect(() => {
    if (!focusSeqRequest || focusSeqRequest.requestSeq === handledFocusRequestSeqRef.current) return;
    if (loadPhase !== "loaded") return;

    const applyFocus = (ev: RevlabTimelineEvent, keepPinned: boolean) => {
      handledFocusRequestSeqRef.current = focusSeqRequest.requestSeq;
      if (kindFilterRef.current !== "all" && ev.kind !== kindFilterRef.current) {
        setKindFilter("all");
      }
      setPinnedHistoricalEvent(keepPinned ? ev : null);
      setSelectedSeq(ev.seq);
      setHighlightedSeq(ev.seq);
      if (highlightTimerRef.current) clearTimeout(highlightTimerRef.current);
      highlightTimerRef.current = setTimeout(() => {
        setHighlightedSeq(null);
      }, 3000);
      scrollSeqIntoView(ev.seq);
    };

    const targetEv = eventsRef.current.find((e) => e.seq === focusSeqRequest.seq);
    if (targetEv) {
      applyFocus(targetEv, false);
      return;
    }

    if (inFlightHistoricalFocusSeqRef.current === focusSeqRequest.requestSeq) return;
    inFlightHistoricalFocusSeqRef.current = focusSeqRequest.requestSeq;
    const reqTargetId = target.id;
    const reqSeq = focusSeqRequest.seq;
    const reqId = focusSeqRequest.requestSeq;
    const ac = new AbortController();

    void (async () => {
      try {
        const res = await getTargetTimeline(reqTargetId, {
          from_seq: Math.max(1, reqSeq - 25),
          limit: 60,
          signal: ac.signal,
        });
        if (ac.signal.aborted || !mountedRef.current || activeTargetIdRef.current !== reqTargetId) return;
        const fetched = res.events ?? [];
        const found = fetched.find((e) => e.seq === reqSeq);
        if (found) {
          setEvents((prev) => mergeTimelineBatch(prev, fetched, MAX_TIMELINE_WINDOW));
          applyFocus(found, true);
        } else {
          handledFocusRequestSeqRef.current = reqId;
          toast.warning(
            t("Timeline event #{seq} was not found or is outside the retained history", { seq: reqSeq }),
          );
        }
      } catch {
        if (ac.signal.aborted || !mountedRef.current || activeTargetIdRef.current !== reqTargetId) return;
        handledFocusRequestSeqRef.current = reqId;
        toast.warning(
          t("Timeline event #{seq} was not found or is outside the retained history", { seq: reqSeq }),
        );
      } finally {
        if (inFlightHistoricalFocusSeqRef.current === reqId) {
          inFlightHistoricalFocusSeqRef.current = 0;
        }
      }
    })();

    return () => {
      ac.abort();
      if (inFlightHistoricalFocusSeqRef.current === reqId) {
        inFlightHistoricalFocusSeqRef.current = 0;
      }
    };
  }, [focusSeqRequest, loadPhase, target.id, scrollSeqIntoView]);

  const windowSelection = React.useMemo(
    () => resolveSelectedTimelineEvent(events, selectedSeq),
    [events, selectedSeq],
  );
  const filteredSelection = React.useMemo(
    () => resolveSelectedTimelineEvent(filtered, selectedSeq),
    [filtered, selectedSeq],
  );

  const isPinnedHistoricalActive = Boolean(
    pinnedHistoricalEvent &&
      selectedSeq === pinnedHistoricalEvent.seq &&
      !filteredSelection.event,
  );
  const selectedEvent = filteredSelection.event ?? (isPinnedHistoricalActive ? pinnedHistoricalEvent : null);
  const activeIdx = filteredSelection.index;

  const selectEvent = React.useCallback(
    (ev: RevlabTimelineEvent, opts?: { scroll?: boolean }) => {
      setPinnedHistoricalEvent(null);
      setSelectedSeq(ev.seq);
      if (opts?.scroll) {
        scrollSeqIntoView(ev.seq);
      }
    },
    [scrollSeqIntoView],
  );

  const selectByIndex = (idx: number) => {
    const ev = filtered[idx];
    if (!ev) return;
    selectEvent(ev, { scroll: true });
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
      setPolicyError(null);
      toast.success(t("Updated target security & egress policy"));
    } catch (e) {
      toast.error(e instanceof Error ? e.message : t("Failed to save policy"));
    } finally {
      setSavingPolicy(false);
    }
  };

  const kinds = React.useMemo(() => Array.from(new Set(events.map((e) => e.kind))), [events]);

  const selectedPayloadText = React.useMemo(() => {
    if (!selectedEvent?.payload || Object.keys(selectedEvent.payload).length === 0) return "";
    try {
      return JSON.stringify(selectedEvent.payload, null, 2);
    } catch {
      return "";
    }
  }, [selectedEvent]);

  return (
    <div className={compact ? "min-w-0 space-y-2 text-xs" : "min-w-0 space-y-4 text-xs"}>
      {/* Unified Sequenced Timeline + Replay Scrubber */}
      <div className={`min-w-0 rounded-lg border border-border/70 bg-card ${compact ? "space-y-2 p-2.5" : "space-y-3 p-3"}`}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex min-w-0 items-center gap-2 font-medium text-sm">
            <ActivityIcon className="size-4 shrink-0 text-primary" />
            <span className="truncate">{t("Unified Sequenced Timeline (R13)")}</span>
            <Badge
              variant={sseConnected ? "secondary" : sseError ? "destructive" : "outline"}
              className="shrink-0 gap-1 text-[10px]"
              title={sseError ?? undefined}
            >
              <RadioIcon
                className={`size-3 ${
                  sseConnected ? "text-emerald-500" : sseError ? "text-current" : "text-muted-foreground"
                }`}
              />
              {sseConnected ? t("Live SSE") : sseError ? t("Reconnecting") : t("Snapshot")}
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
                  {timelineKindLabel(k)}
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

        {initialLoadError && (
          <div
            role="alert"
            className="flex min-w-0 items-center justify-between gap-2 rounded-md border border-red-500/40 bg-red-500/5 px-2.5 py-1.5 text-xs text-red-600 dark:text-red-400"
          >
            <span className="flex min-w-0 items-center gap-1.5">
              <AlertTriangleIcon className="size-3.5 shrink-0" />
              <span className="min-w-0 break-words">{initialLoadError}</span>
            </span>
            <Button
              size="sm"
              variant="outline"
              className="h-6 shrink-0 gap-1 px-2 text-[11px]"
              disabled={loadingInitial}
              onClick={() => setReloadNonce((n) => n + 1)}
            >
              <RefreshCwIcon className={loadingInitial ? "size-3 animate-spin" : "size-3"} />
              {t("Retry")}
            </Button>
          </div>
        )}

        {filtered.length > 0 && (
          <div className="flex min-w-0 items-center gap-2">
            <span className="shrink-0 font-mono text-[10px] text-muted-foreground tabular-nums">
              #{selectedEvent?.seq ?? selectedSeq ?? 0}{" "}
              {isPinnedHistoricalActive
                ? `(${t("Historical")})`
                : `(${activeIdx >= 0 ? activeIdx + 1 : 0}/${filtered.length})`}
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

        {/* Selected-event detail summary strip (P1-02) */}
        {selectedEvent && (
          <div className="min-w-0 space-y-1.5 rounded-md border border-primary/30 bg-primary/5 p-2 text-xs">
            <div className="flex min-w-0 flex-wrap items-center justify-between gap-1.5">
              <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                <Badge variant="outline" className="shrink-0 font-mono text-[10px]">
                  #{selectedEvent.seq}
                </Badge>
                {isPinnedHistoricalActive && (
                  <Badge
                    variant="outline"
                    className="shrink-0 border-amber-500/40 bg-amber-500/10 text-[10px] text-amber-700 dark:text-amber-300"
                  >
                    {t("Historical")}
                  </Badge>
                )}
                <Badge
                  variant={isFailedEventKind(selectedEvent.kind) ? "destructive" : "secondary"}
                  className="shrink-0 text-[10px]"
                >
                  {timelineKindLabel(selectedEvent.kind)}
                </Badge>
                {selectedEvent.created_at && (
                  <span className="inline-flex shrink-0 items-center gap-1 font-mono text-[10px] text-muted-foreground">
                    <ClockIcon className="size-2.5" />
                    {formatEventTimestamp(selectedEvent.created_at)}
                  </span>
                )}
              </div>
              {selectedEvent.node_id && onJumpNode && (
                <Button
                  size="sm"
                  variant="outline"
                  className="h-6 shrink-0 gap-1 px-2 text-[10.5px]"
                  onClick={() => onJumpNode(selectedEvent.node_id!)}
                >
                  <ArrowUpRightIcon className="size-3" />
                  {t("Locate graph node")}
                </Button>
              )}
            </div>
            <div className="min-w-0 space-y-0.5">
              {selectedEvent.title && (
                <div className="break-words font-medium text-foreground">{selectedEvent.title}</div>
              )}
              {selectedEvent.summary && selectedEvent.summary !== selectedEvent.title && (
                <div className="break-words text-[11px] text-muted-foreground">{selectedEvent.summary}</div>
              )}
              {selectedEvent.node_id && (
                <div className="truncate font-mono text-[10px] text-muted-foreground" title={selectedEvent.node_id}>
                  {selectedEvent.node_id}
                </div>
              )}
            </div>
            {selectedPayloadText && (
              <pre
                className={`${
                  compact ? "max-h-14" : "max-h-24"
                } max-w-full overflow-auto rounded border border-border/50 bg-background/70 p-1.5 font-mono text-[10px] leading-snug text-muted-foreground`}
              >
                {selectedPayloadText}
              </pre>
            )}
          </div>
        )}

        <div ref={listContainerRef} className={`${compact ? "max-h-44" : "max-h-64"} min-w-0 space-y-1 overflow-y-auto`}>
          {filtered.length === 0 ? (
            !initialLoadError && (
              <div className="py-5 text-center text-muted-foreground">
                {loadingInitial ? t("Loading timeline events…") : t("No timeline events recorded yet")}
              </div>
            )
          ) : (
            filtered.map((ev) => {
              const isSelected = selectedSeq === ev.seq;
              const isHighlighted = highlightedSeq === ev.seq;
              const isFailed = isFailedEventKind(ev.kind);
              const kindText = timelineKindLabel(ev.kind);
              return (
                <div
                  key={ev.seq}
                  data-timeline-seq={ev.seq}
                  className={`flex min-w-0 items-center justify-between gap-2 rounded border px-2.5 py-1.5 transition-all ${
                    isHighlighted
                      ? "border-primary bg-primary/10 ring-2 ring-primary/50"
                      : isSelected
                        ? "border-primary bg-primary/5"
                        : isFailed
                          ? "border-red-500/40 bg-red-500/[0.04] hover:bg-red-500/[0.08]"
                          : "border-border/50 hover:bg-muted/30"
                  }`}
                >
                  <button
                    type="button"
                    onClick={() => selectEvent(ev)}
                    className="min-w-0 flex-1 text-left"
                  >
                    <div className="flex min-w-0 items-center gap-1.5">
                      <Badge variant="outline" className="shrink-0 font-mono text-[10px]">
                        #{ev.seq}
                      </Badge>
                      <Badge variant={isFailed ? "destructive" : "secondary"} className="shrink-0 text-[10px]">
                        {kindText}
                      </Badge>
                      <span className="min-w-0 truncate font-medium text-foreground">
                        {ev.summary || ev.title || kindText}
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
            <div className="min-w-0 space-y-2">
              {playbooksError && (
                <div className="flex min-w-0 items-center justify-between gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 px-2.5 py-1.5 text-[11px] text-amber-700 dark:text-amber-300">
                  <span className="flex min-w-0 items-center gap-1.5">
                    <AlertTriangleIcon className="size-3.5 shrink-0" />
                    <span className="min-w-0 break-words">{playbooksError}</span>
                  </span>
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-6 shrink-0 px-2 text-[10px]"
                    onClick={() => setReloadNonce((n) => n + 1)}
                  >
                    {t("Retry")}
                  </Button>
                </div>
              )}
              <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
                {playbooks.map((pb) => {
                  const loc = localizePlaybook(pb);
                  return (
                    <div key={pb.id} className="min-w-0 space-y-1.5 rounded border border-border/60 bg-muted/20 p-2.5">
                      <div className="flex items-center justify-between gap-2">
                        <span className="min-w-0 truncate font-medium text-foreground">{loc.title}</span>
                        <Badge variant="outline" className="shrink-0 text-[10px]">
                          {lensLabel(pb.recommended_lens)}
                        </Badge>
                      </div>
                      <div className="text-[11px] text-muted-foreground">{loc.summary}</div>
                      {loc.stepTitles.length > 0 && (
                        <div className="flex flex-wrap gap-1 pt-0.5">
                          {loc.stepTitles.map((st, idx) => (
                            <Badge
                              key={`${pb.id}-step-${idx}`}
                              variant="secondary"
                              className="max-w-full truncate text-[10px] font-normal"
                              title={st}
                            >
                              {idx + 1}. {st}
                            </Badge>
                          ))}
                        </div>
                      )}
                      {onApplyPlaybook && (
                        <Button
                          size="sm"
                          variant="outline"
                          className="mt-1 h-7 text-[11px]"
                          onClick={() => onApplyPlaybook({ ...pb, title: loc.title })}
                        >
                          {t("Apply Playbook")}
                        </Button>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          ) : (
            <div className="min-w-0 space-y-3">
              {policyError && (
                <div className="flex min-w-0 items-center justify-between gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 px-2.5 py-1.5 text-[11px] text-amber-700 dark:text-amber-300">
                  <span className="flex min-w-0 items-center gap-1.5">
                    <AlertTriangleIcon className="size-3.5 shrink-0" />
                    <span className="min-w-0 break-words">{policyError}</span>
                  </span>
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-6 shrink-0 px-2 text-[10px]"
                    onClick={() => setReloadNonce((n) => n + 1)}
                  >
                    {t("Retry")}
                  </Button>
                </div>
              )}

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

              {capabilitiesError && (
                <div className="flex min-w-0 items-center justify-between gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 px-2.5 py-1.5 text-[11px] text-amber-700 dark:text-amber-300">
                  <span className="flex min-w-0 items-center gap-1.5">
                    <AlertTriangleIcon className="size-3.5 shrink-0" />
                    <span className="min-w-0 break-words">{capabilitiesError}</span>
                  </span>
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-6 shrink-0 px-2 text-[10px]"
                    onClick={() => setReloadNonce((n) => n + 1)}
                  >
                    {t("Retry")}
                  </Button>
                </div>
              )}

              <div className="overflow-x-auto rounded border border-border/60">
                <table className="w-full text-left text-[11px]">
                  <thead className="bg-muted/40 text-muted-foreground">
                    <tr>
                      <th className="px-2 py-1.5">{t("Platform")}</th>
                      <th className="px-2 py-1.5">{t("Format")}</th>
                      <th className="px-2 py-1.5">{t("Arch")}</th>
                      <th className="px-2 py-1.5">{t("Capability")}</th>
                      <th className="px-2 py-1.5">{t("Available tools")}</th>
                      <th className="px-2 py-1.5">{t("Status")}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border/50">
                    {(() => {
                      const seenKeys = new Map<string, number>();
                      const sortedRows = [...((caps?.matrix ?? []) as CapabilityRowView[])].sort((a, b) => {
                        const ma = rowMatchesTargetPlatform(a, target) ? 1 : 0;
                        const mb = rowMatchesTargetPlatform(b, target) ? 1 : 0;
                        return mb - ma;
                      });
                      return sortedRows.map((row) => {
                        const isMatchedTarget = rowMatchesTargetPlatform(row, target);
                        const archText = (row.arches && row.arches.length > 0 ? row.arches.join("/") : row.arch) || "—";
                        const toolsText =
                          row.tool?.trim() || (row.tools && row.tools.length > 0 ? row.tools.join(", ") : "—");
                        const missingTools = row.missing_tools ?? [];
                        const missingTitle =
                          missingTools.length > 0
                            ? t("Missing tools: {tools}", { tools: missingTools.join(", ") })
                            : row.notes || undefined;
                        const hostScope = row.host_id || (row.host_ids ?? []).join(",");
                        const baseKey = `${row.platform}|${row.format}|${archText}|${row.capability}|${toolsText}|${row.status}|${hostScope}`;
                        const dupIdx = seenKeys.get(baseKey) ?? 0;
                        seenKeys.set(baseKey, dupIdx + 1);
                        const rowKey = dupIdx === 0 ? baseKey : `${baseKey}#${dupIdx}`;
                        return (
                          <tr
                            key={rowKey}
                            title={missingTitle}
                            className={isMatchedTarget ? "bg-indigo-500/[0.04]" : undefined}
                          >
                            <td className="px-2 py-1 font-medium">
                              <span className="inline-flex items-center gap-1">
                                {row.platform}
                                {isMatchedTarget && (
                                  <Badge
                                    variant="outline"
                                    className="h-4 border-indigo-500/40 bg-indigo-500/10 px-1 text-[9.5px] text-indigo-700 dark:text-indigo-300"
                                  >
                                    {t("Current target")}
                                  </Badge>
                                )}
                              </span>
                            </td>
                            <td className="px-2 py-1 font-mono">{row.format}</td>
                            <td className="px-2 py-1 font-mono text-muted-foreground">{archText}</td>
                            <td className="px-2 py-1">{capabilityNameLabel(row.capability)}</td>
                            <td className="px-2 py-1 font-mono text-muted-foreground" title={missingTitle}>
                              {toolsText}
                            </td>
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
                                title={missingTitle}
                              >
                                {capabilityStatusLabel(row.status)}
                              </Badge>
                            </td>
                          </tr>
                        );
                      });
                    })()}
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
