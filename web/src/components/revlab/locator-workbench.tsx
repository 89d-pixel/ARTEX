"use client";

import * as React from "react";

import {
  ArrowUpRightIcon,
  CableIcon,
  CopyIcon,
  CpuIcon,
  CrosshairIcon,
  FileUpIcon,
  NetworkIcon,
  RadarIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { cn, copyText } from "@/lib/utils";

import {
  exportToolBridge,
  importAdapterSymbols,
  importToolBridge,
  ingestRuntimeDump,
  locateActionDiff,
  locatePacketBacktrace,
  locateWatchpointHits,
  runDynamicTrace,
} from "./api";
import { isAndroidTarget } from "./device-meta";
import type {
  RevlabAdapterImportResult,
  RevlabBridgeSyncPreview,
  RevlabDiffCandidate,
  RevlabTarget,
  RevlabToolBridgeBundle,
} from "./types";

export interface LocatorWorkbenchProps {
  target: RevlabTarget;
  onJumpNode?: (nodeId: string) => void;
  onGraphMutated?: () => void;
}

type LocatorMode = "diff" | "packet" | "watchpoint" | "bridge";

const BASE64_CHUNK_SIZE = 32 * 1024;

async function encodeFileToBase64(file: File): Promise<string> {
  if (typeof FileReader !== "undefined") {
    return new Promise<string>((resolve, reject) => {
      const reader = new FileReader();
      reader.onload = () => {
        const result = typeof reader.result === "string" ? reader.result : "";
        const commaIdx = result.indexOf(",");
        resolve(commaIdx >= 0 ? result.slice(commaIdx + 1) : result);
      };
      reader.onerror = () => reject(reader.error ?? new Error("Failed to read dump file"));
      reader.readAsDataURL(file);
    });
  }
  const buf = await file.arrayBuffer();
  const bytes = new Uint8Array(buf);
  const chunks: string[] = [];
  for (let offset = 0; offset < bytes.length; offset += BASE64_CHUNK_SIZE) {
    const slice = bytes.subarray(offset, Math.min(offset + BASE64_CHUNK_SIZE, bytes.length));
    chunks.push(String.fromCharCode(...slice));
  }
  return btoa(chunks.join(""));
}

function buildHitCountMap(hits: Array<{ node_id?: string; hit_count?: number }>): Map<string, number> {
  const counts = new Map<string, number>();
  for (const h of hits) {
    const id = h.node_id?.trim();
    if (!id) continue;
    counts.set(id, (counts.get(id) ?? 0) + Math.max(1, h.hit_count ?? 1));
  }
  return counts;
}

function parseDiffHits(txt: string, recordedCounts?: Map<string, number>): Array<{ dst_id: string; count: number }> {
  const lineCounts = new Map<string, number>();
  for (const raw of txt.split(/\r?\n/)) {
    const id = raw.trim();
    if (!id) continue;
    lineCounts.set(id, (lineCounts.get(id) ?? 0) + 1);
  }
  return Array.from(lineCounts.entries()).map(([dst_id, occurrences]) => ({
    dst_id,
    count: Math.max(1, occurrences > 1 ? occurrences : (recordedCounts?.get(dst_id) ?? 1)),
  }));
}

function defaultDumpFormatForTarget(target: RevlabTarget): string {
  const kind = String(target.kind ?? "").toLowerCase();
  const plat = String(target.platform ?? "").toLowerCase();
  if (kind === "pe" || kind === "dll" || plat === "windows") return "pe";
  if (kind === "ipa" || kind === "macho" || kind === "dylib" || plat === "ios" || plat === "macos") return "macho";
  if (kind === "elf" || kind === "shared_object" || plat === "linux" || plat === "native") return "elf";
  return "dex";
}

function defaultPlaceholdersForTarget(target: RevlabTarget): {
  baselineNode: string;
  triggeredNodes: string;
  dumpLabel: string;
  modulePlaceholder: string;
} {
  const kind = String(target.kind ?? "").toLowerCase();
  const plat = String(target.platform ?? "").toLowerCase();
  if (kind === "pe" || kind === "dll" || plat === "windows") {
    return {
      baselineNode: "pe:target.exe!sub_140001000",
      triggeredNodes: "pe:target.exe!sub_140001000\npe:module.dll!handle_action",
      dumpLabel: "unpacked.exe",
      modulePlaceholder: t("Module (.exe / .dll / .sys)"),
    };
  }
  if (kind === "ipa" || kind === "macho" || kind === "dylib" || plat === "ios" || plat === "macos") {
    return {
      baselineNode: "objc:AppController.onAction",
      triggeredNodes: "objc:AppController.onAction\nnative:AppBinary!handle_action",
      dumpLabel: "decrypted.macho",
      modulePlaceholder: t("Module (.dylib / Mach-O)"),
    };
  }
  if (kind === "elf" || kind === "shared_object" || plat === "linux" || plat === "native") {
    return {
      baselineNode: "native:libtarget.so!dispatch_event",
      triggeredNodes: "native:libtarget.so!dispatch_event\nnative:libtarget.so!handle_action",
      dumpLabel: "dumped.elf",
      modulePlaceholder: t("Module (.so / ELF)"),
    };
  }
  return {
    baselineNode: "java:com.example.App.onClick",
    triggeredNodes: "java:com.example.App.onClick\nnative:libtarget.so!handle_action",
    dumpLabel: "decrypted.dex",
    modulePlaceholder: t("Module (.so / .dex)"),
  };
}

export function LocatorWorkbench({ target, onJumpNode, onGraphMutated }: LocatorWorkbenchProps) {
  const isAndroid = isAndroidTarget(target);
  const placeholders = React.useMemo(() => defaultPlaceholdersForTarget(target), [target]);
  const [mode, setMode] = React.useState<LocatorMode>("diff");
  const [watchSubMode, setWatchSubMode] = React.useState<"watchpoint" | "dump">("watchpoint");
  const [bridgeSubMode, setBridgeSubMode] = React.useState<"bridge" | "adapters">("bridge");
  const [busy, setBusy] = React.useState(false);

  // Action Differential state (strictly blank defaults; syntax examples live in placeholders)
  const [baselineText, setBaselineText] = React.useState("");
  const [triggeredText, setTriggeredText] = React.useState("");
  const [triggeredBlocks, setTriggeredBlocks] = React.useState("");
  const [diffCandidates, setDiffCandidates] = React.useState<RevlabDiffCandidate[]>([]);
  const [recordingPhase, setRecordingPhase] = React.useState<"baseline" | "triggered" | null>(null);

  // Packet Backtrace state
  const [pktId, setPktId] = React.useState("");
  const [pktDirection, setPktDirection] = React.useState<"outbound" | "inbound">("outbound");
  const [pktProtocol, setPktProtocol] = React.useState("tcp");
  const [pktEndpoint, setPktEndpoint] = React.useState("");
  const [pktFrames, setPktFrames] = React.useState("");
  const [packetResult, setPacketResult] = React.useState<{ matched_node_ids: string[]; added_edges: number } | null>(
    null,
  );

  // Watchpoint & Runtime Dump Re-Ingestion state
  const [wpAddr, setWpAddr] = React.useState("");
  const [wpAccess, setWpAccess] = React.useState<"read" | "write" | "exec">("write");
  const [wpSize, setWpSize] = React.useState<number>(4);
  const [wpFunc, setWpFunc] = React.useState("");
  const [wpModule, setWpModule] = React.useState("");
  const [watchpointResult, setWatchpointResult] = React.useState<{
    touched_node_ids: string[];
    added_edges: number;
  } | null>(null);

  const [dumpLabel, setDumpLabel] = React.useState("");
  const [dumpFormat, setDumpFormat] = React.useState(() => defaultDumpFormatForTarget(target));
  const [dumpBase64, setDumpBase64] = React.useState("");
  const [dumpResult, setDumpResult] = React.useState<{
    added_nodes: number;
    added_edges: number;
    conflicts: number;
  } | null>(null);

  // Multi-Engine Adapters & External Tool Bridge state
  const [adapterKind, setAdapterKind] = React.useState<"unity_il2cpp" | "unreal_sdk" | "lua" | "quickjs" | "v8">(
    "unity_il2cpp",
  );
  const [adapterJson, setAdapterJson] = React.useState("");
  const [adapterResult, setAdapterResult] = React.useState<RevlabAdapterImportResult | null>(null);
  const [bridgeTool, setBridgeTool] = React.useState<"ida" | "ghidra" | "jadx">("ida");
  const [bridgeScript, setBridgeScript] = React.useState("");
  const [bridgeBundleText, setBridgeBundleText] = React.useState("");
  const [bridgePreview, setBridgePreview] = React.useState<RevlabBridgeSyncPreview | null>(null);

  // Guard refs preventing cross-target async residue and stale closures during 5s captures
  const activeTargetIdRef = React.useRef(target.id);
  activeTargetIdRef.current = target.id;
  const traceReqSeqRef = React.useRef(0);
  const diffReqSeqRef = React.useRef(0);
  const opReqSeqRef = React.useRef(0);
  const baselineTextRef = React.useRef(baselineText);
  baselineTextRef.current = baselineText;
  const baselineHitCountsRef = React.useRef<Map<string, number>>(new Map());
  const triggeredHitCountsRef = React.useRef<Map<string, number>>(new Map());

  // Reset ALL target-scoped inputs and results cleanly when switching targets (R02 isolation).
  React.useEffect(() => {
    traceReqSeqRef.current += 1;
    diffReqSeqRef.current += 1;
    opReqSeqRef.current += 1;
    baselineTextRef.current = "";
    baselineHitCountsRef.current = new Map();
    triggeredHitCountsRef.current = new Map();
    setBaselineText("");
    setTriggeredText("");
    setTriggeredBlocks("");
    setDiffCandidates([]);
    setRecordingPhase(null);
    setPktId("");
    setPktEndpoint("");
    setPktFrames("");
    setPacketResult(null);
    setWpAddr("");
    setWpFunc("");
    setWpModule("");
    setWatchpointResult(null);
    setDumpLabel("");
    setDumpFormat(defaultDumpFormatForTarget(target));
    setDumpBase64("");
    setDumpResult(null);
    setAdapterJson("");
    setAdapterResult(null);
    setBridgeTool((prev) => (!isAndroidTarget(target) && prev === "jadx" ? "ida" : prev));
    setBridgeScript("");
    setBridgeBundleText("");
    setBridgePreview(null);
    setBusy(false);
  }, [target.id, target.kind, target.platform]);

  const recordDiffPhase = async (phase: "baseline" | "triggered") => {
    const reqTargetId = target.id;
    const reqSeq = ++traceReqSeqRef.current;
    setRecordingPhase(phase);
    try {
      const res = await runDynamicTrace(reqTargetId, { duration_sec: 5, diff_phase: phase });
      if (traceReqSeqRef.current !== reqSeq || activeTargetIdRef.current !== reqTargetId) return;

      const warnParts: string[] = [];
      const skippedCount = Array.isArray(res.skipped_targets) ? res.skipped_targets.length : 0;
      if (skippedCount > 0) {
        warnParts.push(t("Skipped {count} unhookable target(s)", { count: skippedCount }));
      }
      const rawWarnings = Array.isArray(res.warnings)
        ? res.warnings.filter((w): w is string => typeof w === "string" && w.trim() !== "")
        : [];
      if (rawWarnings.length > 0) {
        const preview = rawWarnings.slice(0, 2).join("; ");
        warnParts.push(rawWarnings.length > 2 ? `${preview} (+${rawWarnings.length - 2})` : preview);
      }

      if (!res.ok) {
        toast.error(
          warnParts.length > 0
            ? warnParts.join(" · ")
            : t("Dynamic trace did not complete on {device}; check frida-server and the app on that device.", {
                device: res.device_id || "?",
              }),
        );
        return;
      }

      if (warnParts.length > 0) {
        toast.warning(t("Dynamic trace warnings"), { description: warnParts.join(" · ") });
      }

      const recordedCounts = buildHitCountMap(res.hits ?? []);
      const lines = Array.from(recordedCounts.keys());
      const joined = lines.join("\n");
      if (phase === "baseline") {
        baselineHitCountsRef.current = recordedCounts;
        baselineTextRef.current = joined;
        setBaselineText(joined);
        toast.success(t("Recorded baseline trace ({count} hit nodes)", { count: lines.length }));
      } else {
        triggeredHitCountsRef.current = recordedCounts;
        setTriggeredText(joined);
        toast.success(t("Recorded triggered trace ({count} hit nodes)", { count: lines.length }));
        // Automatically compute T \ B immediately after triggered phase finishes using latest baseline & real hit counts
        const diffSeq = ++diffReqSeqRef.current;
        const diffRes = await locateActionDiff(reqTargetId, {
          baseline: {
            phase: "baseline",
            hits: parseDiffHits(baselineTextRef.current, baselineHitCountsRef.current),
          },
          triggered: {
            phase: "triggered",
            hits: Array.from(recordedCounts.entries()).map(([dst_id, count]) => ({ dst_id, count })),
          },
        });
        if (
          traceReqSeqRef.current !== reqSeq ||
          diffReqSeqRef.current !== diffSeq ||
          activeTargetIdRef.current !== reqTargetId
        ) {
          return;
        }
        setDiffCandidates(diffRes.candidates ?? []);
      }
      onGraphMutated?.();
    } catch (e) {
      if (traceReqSeqRef.current === reqSeq && activeTargetIdRef.current === reqTargetId) {
        toast.error(e instanceof Error ? e.message : t("Guided trace recording failed"));
      }
    } finally {
      if (traceReqSeqRef.current === reqSeq && activeTargetIdRef.current === reqTargetId) {
        setRecordingPhase(null);
      }
    }
  };

  const runDiff = async () => {
    const reqTargetId = target.id;
    const reqSeq = ++opReqSeqRef.current;
    const diffSeq = ++diffReqSeqRef.current;
    setBusy(true);
    try {
      const blocks = triggeredBlocks
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await locateActionDiff(reqTargetId, {
        baseline: { phase: "baseline", hits: parseDiffHits(baselineText, baselineHitCountsRef.current) },
        triggered: { phase: "triggered", hits: parseDiffHits(triggeredText, triggeredHitCountsRef.current), blocks },
      });
      if (
        opReqSeqRef.current !== reqSeq ||
        diffReqSeqRef.current !== diffSeq ||
        activeTargetIdRef.current !== reqTargetId
      ) {
        return;
      }
      setDiffCandidates(res.candidates ?? []);
      toast.success(t("Computed {count} differential candidates", { count: res.count }));
    } catch (e) {
      if (
        opReqSeqRef.current === reqSeq &&
        diffReqSeqRef.current === diffSeq &&
        activeTargetIdRef.current === reqTargetId
      ) {
        toast.error(e instanceof Error ? e.message : t("Differential locating failed"));
      }
    } finally {
      if (opReqSeqRef.current === reqSeq && activeTargetIdRef.current === reqTargetId) {
        setBusy(false);
      }
    }
  };

  const runPacketBacktrace = async () => {
    const reqTargetId = target.id;
    const reqSeq = ++opReqSeqRef.current;
    setBusy(true);
    try {
      const frames = pktFrames
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await locatePacketBacktrace(reqTargetId, {
        packet_id: pktId.trim() || "pkt-1",
        direction: pktDirection,
        protocol: pktProtocol,
        endpoint: pktEndpoint.trim(),
        stack_frames: frames,
      });
      if (opReqSeqRef.current !== reqSeq || activeTargetIdRef.current !== reqTargetId) return;
      setPacketResult(res);
      toast.success(
        t("Correlated {nodes} nodes and {edges} edges from packet backtrace", {
          nodes: res.matched_node_ids.length,
          edges: res.added_edges,
        }),
      );
      onGraphMutated?.();
    } catch (e) {
      if (opReqSeqRef.current === reqSeq && activeTargetIdRef.current === reqTargetId) {
        toast.error(e instanceof Error ? e.message : t("Packet backtrace failed"));
      }
    } finally {
      if (opReqSeqRef.current === reqSeq && activeTargetIdRef.current === reqTargetId) {
        setBusy(false);
      }
    }
  };

  const runWatchpoint = async () => {
    const reqTargetId = target.id;
    const reqSeq = ++opReqSeqRef.current;
    setBusy(true);
    try {
      const res = await locateWatchpointHits(reqTargetId, [
        {
          address: wpAddr.trim(),
          access: wpAccess,
          size: wpSize,
          function_name: wpFunc.trim(),
          module: wpModule.trim(),
        },
      ]);
      if (opReqSeqRef.current !== reqSeq || activeTargetIdRef.current !== reqTargetId) return;
      setWatchpointResult(res);
      toast.success(
        t("Mapped watchpoint to {nodes} nodes ({edges} mem_rw edges)", {
          nodes: res.touched_node_ids.length,
          edges: res.added_edges,
        }),
      );
      onGraphMutated?.();
    } catch (e) {
      if (opReqSeqRef.current === reqSeq && activeTargetIdRef.current === reqTargetId) {
        toast.error(e instanceof Error ? e.message : t("Watchpoint mapping failed"));
      }
    } finally {
      if (opReqSeqRef.current === reqSeq && activeTargetIdRef.current === reqTargetId) {
        setBusy(false);
      }
    }
  };

  const runDumpIngest = async () => {
    if (!dumpBase64.trim()) {
      toast.error(t("Provide base64 or select a dump file first"));
      return;
    }
    const reqTargetId = target.id;
    const reqSeq = ++opReqSeqRef.current;
    setBusy(true);
    try {
      const res = await ingestRuntimeDump(reqTargetId, {
        label: dumpLabel.trim() || "runtime-dump",
        format: dumpFormat,
        raw_base64: dumpBase64.trim(),
      });
      if (opReqSeqRef.current !== reqSeq || activeTargetIdRef.current !== reqTargetId) return;
      setDumpResult(res);
      toast.success(
        t("Ingested runtime dump: +{nodes} nodes, +{edges} edges, {conflicts} conflicts", {
          nodes: res.added_nodes,
          edges: res.added_edges,
          conflicts: res.conflicts,
        }),
      );
      onGraphMutated?.();
    } catch (e) {
      if (opReqSeqRef.current === reqSeq && activeTargetIdRef.current === reqTargetId) {
        toast.error(e instanceof Error ? e.message : t("Runtime dump ingestion failed"));
      }
    } finally {
      if (opReqSeqRef.current === reqSeq && activeTargetIdRef.current === reqTargetId) {
        setBusy(false);
      }
    }
  };

  const runAdapterImport = async () => {
    const reqTargetId = target.id;
    const reqSeq = ++opReqSeqRef.current;
    setBusy(true);
    try {
      const parsed = JSON.parse(adapterJson);
      const res = await importAdapterSymbols(reqTargetId, adapterKind, parsed);
      if (opReqSeqRef.current !== reqSeq || activeTargetIdRef.current !== reqTargetId) return;
      setAdapterResult(res);
      toast.success(
        t("Imported {adapter}: +{nodes} nodes, +{edges} edges", {
          adapter: res.adapter,
          nodes: res.nodes_added,
          edges: res.edges_added,
        }),
      );
      onGraphMutated?.();
    } catch (e) {
      if (opReqSeqRef.current === reqSeq && activeTargetIdRef.current === reqTargetId) {
        toast.error(e instanceof Error ? e.message : t("Adapter import failed"));
      }
    } finally {
      if (opReqSeqRef.current === reqSeq && activeTargetIdRef.current === reqTargetId) {
        setBusy(false);
      }
    }
  };

  const runBridgeExport = async () => {
    const reqTargetId = target.id;
    const reqSeq = ++opReqSeqRef.current;
    setBusy(true);
    try {
      const res = await exportToolBridge(reqTargetId, bridgeTool);
      if (opReqSeqRef.current !== reqSeq || activeTargetIdRef.current !== reqTargetId) return;
      setBridgeScript(res.script);
      setBridgeBundleText(JSON.stringify(res.bundle, null, 2));
      toast.success(t("Exported {tool} sync bundle & script", { tool: bridgeTool.toUpperCase() }));
    } catch (e) {
      if (opReqSeqRef.current === reqSeq && activeTargetIdRef.current === reqTargetId) {
        toast.error(e instanceof Error ? e.message : t("Bridge export failed"));
      }
    } finally {
      if (opReqSeqRef.current === reqSeq && activeTargetIdRef.current === reqTargetId) {
        setBusy(false);
      }
    }
  };

  const runBridgeImport = async (apply: boolean) => {
    const reqTargetId = target.id;
    const reqSeq = ++opReqSeqRef.current;
    setBusy(true);
    try {
      const bundle = JSON.parse(bridgeBundleText) as RevlabToolBridgeBundle;
      const res = await importToolBridge(reqTargetId, { bundle, apply, force_overwrite_reviewed: false });
      if (opReqSeqRef.current !== reqSeq || activeTargetIdRef.current !== reqTargetId) return;
      setBridgePreview(res.preview);
      toast.success(
        apply
          ? t("Applied {count} bridge symbols (human-reviewed protected)", { count: res.applied_count })
          : t("Previewed bridge sync: +{add}, ~{upd}, {conf} conflicts", {
              add: res.preview.to_add.length,
              upd: res.preview.to_update.length,
              conf: res.preview.conflicts.length,
            }),
      );
      if (apply) onGraphMutated?.();
    } catch (e) {
      if (opReqSeqRef.current === reqSeq && activeTargetIdRef.current === reqTargetId) {
        toast.error(e instanceof Error ? e.message : t("Bridge import failed"));
      }
    } finally {
      if (opReqSeqRef.current === reqSeq && activeTargetIdRef.current === reqTargetId) {
        setBusy(false);
      }
    }
  };

  const segments: Array<{ id: LocatorMode; label: string; icon: React.ComponentType<{ className?: string }> }> = [
    { id: "diff", label: t("Action & Coverage Diff"), icon: RadarIcon },
    { id: "packet", label: t("Packet-to-Code Backtrace Correlation"), icon: NetworkIcon },
    { id: "watchpoint", label: t("Memory / Hardware Watchpoint Mapping"), icon: FileUpIcon },
    { id: "bridge", label: t("Engine Adapters & Tool Bridge"), icon: CableIcon },
  ];

  return (
    <div className="min-w-0 space-y-3">
      {/* Top Segmented Mode Selector */}
      <div className="flex min-w-0 flex-wrap items-center justify-between gap-2 rounded-xl border bg-muted/20 p-1.5">
        <div className="inline-flex min-w-0 flex-wrap items-center gap-1 rounded-lg bg-muted p-0.5 text-xs">
          {segments.map((seg) => {
            const Icon = seg.icon;
            const active = mode === seg.id;
            return (
              <button
                key={seg.id}
                type="button"
                onClick={() => setMode(seg.id)}
                className={cn(
                  "inline-flex h-7 items-center gap-1.5 rounded-md px-2.5 font-medium transition-colors",
                  active ? "bg-background text-foreground shadow-xs" : "text-muted-foreground hover:text-foreground",
                )}
              >
                <Icon className="size-3.5 shrink-0" />
                <span className="truncate">{seg.label}</span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Mode 1: Action & Coverage Diff — Input | Result */}
      {mode === "diff" && (
        <div className="grid min-w-0 grid-cols-1 gap-4 lg:grid-cols-2">
          <div className="min-w-0 space-y-3 rounded-lg border border-border/70 bg-card p-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-medium">{t("Differential Trace Input (Triggered \\ Baseline)")}</span>
              <div className="flex flex-wrap gap-1.5">
                <Button
                  size="sm"
                  variant="outline"
                  className="h-7 px-2 text-[11px]"
                  disabled={busy || recordingPhase !== null}
                  onClick={() => void recordDiffPhase("baseline")}
                >
                  {recordingPhase === "baseline" ? t("Recording 5s...") : t("1. Record 5s Baseline")}
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  className="h-7 px-2 text-[11px]"
                  disabled={busy || recordingPhase !== null}
                  onClick={() => void recordDiffPhase("triggered")}
                >
                  {recordingPhase === "triggered" ? t("Recording 5s...") : t("2. Record 5s Triggered")}
                </Button>
              </div>
            </div>
            <div className="min-w-0 space-y-1">
              <label className="text-[11px] text-muted-foreground">{t("Baseline hits (one node ID per line)")}</label>
              <Textarea
                rows={3}
                value={baselineText}
                onChange={(e) => setBaselineText(e.target.value)}
                placeholder={placeholders.baselineNode}
                className="w-full min-w-0 font-mono text-xs"
              />
            </div>
            <div className="min-w-0 space-y-1">
              <label className="text-[11px] text-muted-foreground">{t("Triggered hits (one node ID per line)")}</label>
              <Textarea
                rows={4}
                value={triggeredText}
                onChange={(e) => setTriggeredText(e.target.value)}
                placeholder={placeholders.triggeredNodes}
                className="w-full min-w-0 font-mono text-xs"
              />
            </div>
            <div className="min-w-0 space-y-1">
              <label className="text-[11px] text-muted-foreground">
                {t("Triggered basic blocks (optional, comma-separated)")}
              </label>
              <Input
                value={triggeredBlocks}
                onChange={(e) => setTriggeredBlocks(e.target.value)}
                placeholder="0x1a2c, 0x1a40"
                className="h-8 w-full min-w-0 font-mono text-xs"
              />
            </div>
            <Button size="sm" disabled={busy || recordingPhase !== null} onClick={runDiff} className="gap-1.5">
              <CrosshairIcon className="size-3.5" />
              {t("Compute Differential Candidates")}
            </Button>
          </div>

          <div className="min-w-0 space-y-2 rounded-lg border border-border/70 bg-card p-3 text-xs">
            <div className="font-medium">{t("Ranked Exclusive Candidates")}</div>
            {diffCandidates.length === 0 ? (
              <div className="py-6 text-center text-muted-foreground">
                {t("Run a baseline vs. triggered comparison to isolate feature-specific methods.")}
              </div>
            ) : (
              diffCandidates.map((c) => (
                <div
                  key={c.node_id}
                  className="flex min-w-0 flex-wrap items-start justify-between gap-2 rounded border border-border/60 bg-muted/20 p-2"
                >
                  <div className="min-w-0 flex-1 basis-36">
                    <div className="break-all font-mono font-medium">{c.name || c.node_id}</div>
                    <div className="break-words text-[11px] text-muted-foreground">
                      {c.reason} · +{c.triggered_hits} / {c.baseline_hits}
                    </div>
                  </div>
                  <div className="ml-auto flex shrink-0 flex-wrap items-center gap-1.5">
                    <Badge variant="secondary" className="shrink-0">
                      {c.score.toFixed(1)}
                    </Badge>
                    {onJumpNode && (
                      <Button
                        size="sm"
                        variant="outline"
                        className="h-7 shrink-0 gap-1 whitespace-nowrap px-2 text-[11px]"
                        onClick={() => onJumpNode(c.node_id)}
                      >
                        <ArrowUpRightIcon className="size-3 shrink-0" />
                        {t("Locate")}
                      </Button>
                    )}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {/* Mode 2: Packet Backtrace — Input | Result */}
      {mode === "packet" && (
        <div className="grid min-w-0 grid-cols-1 gap-4 lg:grid-cols-2">
          <div className="min-w-0 space-y-2.5 rounded-lg border border-border/70 bg-card p-3 text-xs">
            <div className="font-medium">{t("Packet-to-Code Backtrace Correlation")}</div>
            <div className="grid min-w-0 grid-cols-1 gap-2 sm:grid-cols-2">
              <Input
                value={pktId}
                onChange={(e) => setPktId(e.target.value)}
                placeholder="Packet ID"
                className="h-8 w-full min-w-0 text-xs"
              />
              <Input
                value={pktEndpoint}
                onChange={(e) => setPktEndpoint(e.target.value)}
                placeholder="host:port"
                className="h-8 w-full min-w-0 text-xs"
              />
              <select
                aria-label={t("Direction")}
                value={pktDirection}
                onChange={(e) => setPktDirection(e.target.value as "outbound" | "inbound")}
                className="h-8 w-full min-w-0 rounded-md border border-input bg-background px-2 text-xs"
              >
                <option value="outbound">{t("Outbound (send)")}</option>
                <option value="inbound">{t("Inbound (recv)")}</option>
              </select>
              <select
                aria-label={t("Protocol")}
                value={pktProtocol}
                onChange={(e) => setPktProtocol(e.target.value)}
                className="h-8 w-full min-w-0 rounded-md border border-input bg-background px-2 text-xs"
              >
                <option value="tcp">TCP</option>
                <option value="udp">UDP</option>
                <option value="http">HTTP</option>
                <option value="https">HTTPS / TLS</option>
                <option value="ws">WebSocket</option>
                <option value="quic">QUIC</option>
                <option value="rpc">RPC</option>
              </select>
            </div>
            <Textarea
              rows={5}
              value={pktFrames}
              onChange={(e) => setPktFrames(e.target.value)}
              placeholder={t("Stack frames (caller -> callee, one per line)")}
              className="w-full min-w-0 font-mono text-xs"
            />
            <Button size="sm" disabled={busy} onClick={runPacketBacktrace}>
              {t("Correlate Packet Stack into Call Graph")}
            </Button>
          </div>

          <div className="min-w-0 space-y-2 rounded-lg border border-border/70 bg-card p-3 text-xs">
            <div className="flex items-center justify-between gap-2">
              <span className="font-medium">{t("Packet-to-Code Backtrace Correlation")}</span>
              {packetResult && (
                <Badge variant="secondary" className="font-mono text-[10px]">
                  +{packetResult.added_edges} {t("edges")}
                </Badge>
              )}
            </div>
            {!packetResult ? (
              <div className="py-6 text-center text-muted-foreground">
                {t("Stack frames (caller -> callee, one per line)")}
              </div>
            ) : (
              <div className="min-w-0 space-y-1.5">
                {packetResult.matched_node_ids.map((nid) => (
                  <div
                    key={nid}
                    className="flex min-w-0 flex-wrap items-start justify-between gap-2 rounded border border-border/60 bg-muted/20 px-2.5 py-1.5"
                  >
                    <span className="min-w-0 flex-1 basis-36 break-all font-mono text-[11px]">{nid}</span>
                    {onJumpNode && (
                      <Button
                        size="sm"
                        variant="outline"
                        className="ml-auto h-6 shrink-0 gap-1 whitespace-nowrap px-2 text-[11px]"
                        onClick={() => onJumpNode(nid)}
                      >
                        <ArrowUpRightIcon className="size-3 shrink-0" />
                        {t("Locate")}
                      </Button>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* Mode 3: Memory Watchpoint & Runtime Dump Re-Ingestion — Input | Result */}
      {mode === "watchpoint" && (
        <div className="grid min-w-0 grid-cols-1 gap-4 lg:grid-cols-2">
          <div className="min-w-0 space-y-3 rounded-lg border border-border/70 bg-card p-3 text-xs">
            <div className="inline-flex rounded-lg bg-muted p-0.5 text-[11px]">
              <button
                type="button"
                onClick={() => setWatchSubMode("watchpoint")}
                className={cn(
                  "rounded-md px-2.5 py-1 font-medium transition-colors",
                  watchSubMode === "watchpoint" ? "bg-background text-foreground shadow-xs" : "text-muted-foreground",
                )}
              >
                {t("Memory / Hardware Watchpoint Mapping")}
              </button>
              <button
                type="button"
                onClick={() => setWatchSubMode("dump")}
                className={cn(
                  "rounded-md px-2.5 py-1 font-medium transition-colors",
                  watchSubMode === "dump" ? "bg-background text-foreground shadow-xs" : "text-muted-foreground",
                )}
              >
                {t("Runtime Dump Re-Ingestion")}
              </button>
            </div>

            {watchSubMode === "watchpoint" ? (
              <div className="min-w-0 space-y-2.5">
                <div className="grid min-w-0 grid-cols-1 gap-2 sm:grid-cols-3">
                  <Input
                    value={wpAddr}
                    onChange={(e) => setWpAddr(e.target.value)}
                    placeholder="0x7f001034"
                    className="h-8 w-full min-w-0 font-mono text-xs"
                  />
                  <select
                    aria-label={t("Access mode")}
                    value={wpAccess}
                    onChange={(e) => setWpAccess(e.target.value as "read" | "write" | "exec")}
                    className="h-8 w-full min-w-0 rounded-md border border-input bg-background px-2 text-xs"
                  >
                    <option value="write">write</option>
                    <option value="read">read</option>
                    <option value="exec">exec</option>
                  </select>
                  <select
                    aria-label={t("Watchpoint size")}
                    value={String(wpSize)}
                    onChange={(e) => setWpSize(Number(e.target.value) || 4)}
                    className="h-8 w-full min-w-0 rounded-md border border-input bg-background px-2 font-mono text-xs"
                  >
                    {[1, 2, 4, 8, 16].map((sz) => (
                      <option key={sz} value={String(sz)}>
                        {sz} B
                      </option>
                    ))}
                  </select>
                </div>
                <div className="grid min-w-0 grid-cols-1 gap-2 sm:grid-cols-2">
                  <Input
                    value={wpFunc}
                    onChange={(e) => setWpFunc(e.target.value)}
                    placeholder={t("Function name")}
                    className="h-8 w-full min-w-0 text-xs"
                  />
                  <Input
                    value={wpModule}
                    onChange={(e) => setWpModule(e.target.value)}
                    placeholder={placeholders.modulePlaceholder}
                    className="h-8 w-full min-w-0 text-xs"
                  />
                </div>
                <Button size="sm" disabled={busy} onClick={runWatchpoint}>
                  {t("Map Watchpoint to Owning Node")}
                </Button>
              </div>
            ) : (
              <div className="min-w-0 space-y-2.5">
                <div className="font-medium">
                  {t("Dynamic-to-Static Snapshot Re-Ingestion (Unpacked Binary / Runtime Dump)")}
                </div>
                <div className="grid min-w-0 grid-cols-1 gap-2 sm:grid-cols-3">
                  <Input
                    value={dumpLabel}
                    onChange={(e) => setDumpLabel(e.target.value)}
                    placeholder={placeholders.dumpLabel}
                    className="h-8 w-full min-w-0 text-xs"
                  />
                  <select
                    value={dumpFormat}
                    onChange={(e) => setDumpFormat(e.target.value)}
                    className="h-8 w-full min-w-0 rounded-md border border-input bg-background px-2 text-xs"
                  >
                    <option value="dex">DEX</option>
                    <option value="elf">ELF / SO</option>
                    <option value="pe">PE / DLL</option>
                    <option value="macho">Mach-O</option>
                    <option value="apk">APK / ZIP</option>
                  </select>
                  <Input
                    type="file"
                    className="h-8 w-full min-w-0 text-xs"
                    onChange={async (e) => {
                      const f = e.target.files?.[0];
                      if (!f) return;
                      if (f.size > 32 * 1024 * 1024) {
                        toast.error(t("Runtime dump ingestion failed") + " (> 32 MiB)");
                        return;
                      }
                      const reqTargetId = target.id;
                      setDumpLabel(f.name);
                      try {
                        const encoded = await encodeFileToBase64(f);
                        if (activeTargetIdRef.current !== reqTargetId) return;
                        setDumpBase64(encoded);
                      } catch (err) {
                        if (activeTargetIdRef.current === reqTargetId) {
                          toast.error(err instanceof Error ? err.message : t("Runtime dump ingestion failed"));
                        }
                      }
                    }}
                  />
                </div>
                <Textarea
                  rows={3}
                  value={dumpBase64}
                  onChange={(e) => setDumpBase64(e.target.value)}
                  placeholder={t("Or paste base64 runtime dump bytes...")}
                  className="w-full min-w-0 font-mono text-xs"
                />
                <Button size="sm" disabled={busy} onClick={runDumpIngest}>
                  {t("Rebuild Static Skeleton & Merge into Graph")}
                </Button>
              </div>
            )}
          </div>

          <div className="min-w-0 space-y-2 rounded-lg border border-border/70 bg-card p-3 text-xs">
            <div className="font-medium">
              {watchSubMode === "watchpoint"
                ? t("Memory / Hardware Watchpoint Mapping")
                : t("Runtime Dump Re-Ingestion")}
            </div>
            {watchSubMode === "watchpoint" ? (
              watchpointResult ? (
                <div className="min-w-0 space-y-1.5">
                  <Badge variant="secondary" className="font-mono text-[10px]">
                    +{watchpointResult.added_edges} {t("edges")}
                  </Badge>
                  {watchpointResult.touched_node_ids.map((nid) => (
                    <div
                      key={nid}
                      className="flex min-w-0 flex-wrap items-start justify-between gap-2 rounded border border-border/60 bg-muted/20 px-2.5 py-1.5"
                    >
                      <span className="min-w-0 flex-1 basis-36 break-all font-mono text-[11px]">{nid}</span>
                      {onJumpNode && (
                        <Button
                          size="sm"
                          variant="outline"
                          className="ml-auto h-6 shrink-0 gap-1 whitespace-nowrap px-2 text-[11px]"
                          onClick={() => onJumpNode(nid)}
                        >
                          <ArrowUpRightIcon className="size-3 shrink-0" />
                          {t("Locate")}
                        </Button>
                      )}
                    </div>
                  ))}
                </div>
              ) : (
                <div className="py-6 text-center text-muted-foreground">{t("Map Watchpoint to Owning Node")}</div>
              )
            ) : dumpResult ? (
              <div className="rounded border border-border/60 bg-muted/20 p-2.5 font-mono text-[11px]">
                +{dumpResult.added_nodes} {t("nodes")} · +{dumpResult.added_edges} {t("edges")} ·{" "}
                {dumpResult.conflicts} conflicts
              </div>
            ) : (
              <div className="py-6 text-center text-muted-foreground">
                {t("Rebuild Static Skeleton & Merge into Graph")}
              </div>
            )}
          </div>
        </div>
      )}

      {/* Mode 4: External Tool Bridge & Engine Adapters — Input | Result */}
      {mode === "bridge" && (
        <div className="grid min-w-0 grid-cols-1 gap-4 lg:grid-cols-2">
          <div className="min-w-0 space-y-3 rounded-lg border border-border/70 bg-card p-3 text-xs">
            <div className="inline-flex rounded-lg bg-muted p-0.5 text-[11px]">
              <button
                type="button"
                onClick={() => setBridgeSubMode("bridge")}
                className={cn(
                  "rounded-md px-2.5 py-1 font-medium transition-colors",
                  bridgeSubMode === "bridge" ? "bg-background text-foreground shadow-xs" : "text-muted-foreground",
                )}
              >
                {isAndroid
                  ? t("External Tool Bridge (IDA / Ghidra / JADX)")
                  : t("External Tool Bridge (IDA / Ghidra)")}
              </button>
              <button
                type="button"
                onClick={() => setBridgeSubMode("adapters")}
                className={cn(
                  "rounded-md px-2.5 py-1 font-medium transition-colors",
                  bridgeSubMode === "adapters" ? "bg-background text-foreground shadow-xs" : "text-muted-foreground",
                )}
              >
                {t("Game & Script Runtime Adapters")}
              </button>
            </div>

            {bridgeSubMode === "bridge" ? (
              <div className="min-w-0 space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-medium">
                    {isAndroid
                      ? t("External Tool Bridge (IDA / Ghidra / JADX)")
                      : t("External Tool Bridge (IDA / Ghidra)")}
                  </span>
                  <select
                    value={bridgeTool}
                    onChange={(e) => setBridgeTool(e.target.value as "ida" | "ghidra" | "jadx")}
                    className="h-7 rounded-md border border-input bg-background px-2 text-xs"
                  >
                    <option value="ida">IDA Pro</option>
                    <option value="ghidra">Ghidra</option>
                    {isAndroid && <option value="jadx">JADX</option>}
                  </select>
                </div>
                <div className="flex flex-wrap gap-1.5">
                  <Button size="sm" variant="outline" className="h-7 text-xs" disabled={busy} onClick={runBridgeExport}>
                    {t("Export Bundle & Script")}
                  </Button>
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-7 text-xs"
                    disabled={busy || !bridgeBundleText.trim()}
                    onClick={() => runBridgeImport(false)}
                  >
                    {t("Preview Import")}
                  </Button>
                  <Button
                    size="sm"
                    className="h-7 text-xs"
                    disabled={busy || !bridgeBundleText.trim()}
                    onClick={() => runBridgeImport(true)}
                  >
                    {t("Apply Safe Import")}
                  </Button>
                </div>
                <Textarea
                  rows={6}
                  value={bridgeBundleText}
                  onChange={(e) => setBridgeBundleText(e.target.value)}
                  placeholder={t("Paste or export ToolBridgeBundle JSON...")}
                  className="w-full min-w-0 font-mono text-[11px]"
                />
              </div>
            ) : (
              <div className="min-w-0 space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="flex items-center gap-1.5 font-medium">
                    <CpuIcon className="size-3.5 text-primary" />
                    {t("Game & Script Runtime Adapters")}
                  </span>
                  <select
                    value={adapterKind}
                    onChange={(e) => setAdapterKind(e.target.value as typeof adapterKind)}
                    className="h-7 max-w-full rounded-md border border-input bg-background px-2 text-xs"
                  >
                    <option value="unity_il2cpp">Unity IL2CPP (script.json)</option>
                    <option value="unreal_sdk">Unreal SDK (UObject / ServerRPC)</option>
                    <option value="lua">Lua VM Symbols</option>
                    <option value="quickjs">QuickJS Symbols</option>
                    <option value="v8">V8 Symbols</option>
                  </select>
                </div>
                <Textarea
                  rows={6}
                  value={adapterJson}
                  onChange={(e) => setAdapterJson(e.target.value)}
                  placeholder={'{\n  "ScriptMethod": [\n    { "Address": 4660, "Name": "Namespace.Class$$Method", "Signature": "bool Method(int arg)" }\n  ]\n}'}
                  className="w-full min-w-0 font-mono text-[11px]"
                />
                <Button size="sm" disabled={busy} onClick={runAdapterImport}>
                  {t("Import Runtime Metadata into Call Graph")}
                </Button>
              </div>
            )}
          </div>

          {/* Right Result Column for Bridge / Adapters */}
          <div className="min-w-0 space-y-2.5 rounded-lg border border-border/70 bg-card p-3 text-xs">
            <div className="flex items-center justify-between gap-2">
              <span className="font-medium">
                {bridgeSubMode === "bridge"
                  ? isAndroid
                    ? t("External Tool Bridge (IDA / Ghidra / JADX)")
                    : t("External Tool Bridge (IDA / Ghidra)")
                  : t("Game & Script Runtime Adapters")}
              </span>
              {bridgeSubMode === "bridge" && bridgeScript && (
                <Button
                  size="sm"
                  variant="ghost"
                  className="h-7 gap-1 text-xs"
                  onClick={async () => {
                    const ok = await copyText(bridgeScript);
                    if (ok) {
                      toast.success(t("Copied sync script"));
                    } else {
                      toast.error(t("Clipboard access was blocked"));
                    }
                  }}
                >
                  <CopyIcon className="size-3" />
                  {t("Copy Script")}
                </Button>
              )}
            </div>

            {bridgeSubMode === "bridge" ? (
              <div className="min-w-0 space-y-2">
                {bridgePreview && (
                  <div className="rounded border border-border/60 bg-muted/20 p-2 text-[11px]">
                    +{bridgePreview.to_add.length} add · ~{bridgePreview.to_update.length} update ·{" "}
                    <strong>{bridgePreview.conflicts.length}</strong> conflicts (reviewed protected)
                  </div>
                )}
                {bridgeScript ? (
                  <pre className="max-h-56 max-w-full overflow-auto rounded bg-muted/40 p-2.5 font-mono text-[10.5px]">
                    {bridgeScript}
                  </pre>
                ) : (
                  <div className="py-6 text-center text-muted-foreground">
                    {t("Paste or export ToolBridgeBundle JSON...")}
                  </div>
                )}
              </div>
            ) : adapterResult ? (
              <div className="rounded border border-border/60 bg-muted/20 p-2.5 text-[11px]">
                <div>
                  +{adapterResult.nodes_added} {t("nodes")} · +{adapterResult.edges_added} {t("edges")} ·{" "}
                  {adapterResult.symbols_imported} {t("symbols")}
                </div>
                {adapterResult.rpc_findings && adapterResult.rpc_findings.length > 0 && (
                  <div className="mt-1 break-words text-amber-600 dark:text-amber-300">
                    ServerRPC: {adapterResult.rpc_findings.join(", ")}
                  </div>
                )}
              </div>
            ) : (
              <div className="py-6 text-center text-muted-foreground">
                {t("Import Runtime Metadata into Call Graph")}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
