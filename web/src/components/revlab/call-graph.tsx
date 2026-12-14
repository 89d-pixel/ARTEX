"use client";
"use no memo";

import * as React from "react";

import {
  Background,
  BackgroundVariant,
  BaseEdge,
  Controls,
  EdgeLabelRenderer,
  type EdgeProps,
  getBezierPath,
  Handle,
  MarkerType,
  MiniMap,
  type NodeProps,
  Panel,
  Position,
  ReactFlow,
  ReactFlowProvider,
  type Edge as RFEdge,
  type Node as RFNode,
  useEdgesState,
  useNodesState,
  useReactFlow,
} from "@xyflow/react";

import { summarizeDetails } from "./detail-availability";
import { useRuntimeSession } from "./runtime-session-context";
import { presentTrace, rawNodeIdentity, type TracePresentation, traceHasBody } from "./trace-presentation";
import "@xyflow/react/dist/style.css";

import type { Graph as G6Graph, GraphOptions as G6GraphOptions } from "@antv/g6";
import {
  ActivityIcon,
  AlertTriangleIcon,
  ArrowLeftRightIcon,
  ArrowRightIcon,
  BoxesIcon,
  CheckCircle2Icon,
  CheckIcon,
  ChevronDownIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
  CircuitBoardIcon,
  CodeIcon,
  Columns3Icon,
  CopyIcon,
  CpuIcon,
  CrosshairIcon,
  DownloadIcon,
  ExternalLinkIcon,
  EyeOffIcon,
  FileDownIcon,
  FileTextIcon,
  FingerprintIcon,
  FlagIcon,
  GitBranchIcon,
  GitForkIcon,
  GlobeIcon,
  HardDriveIcon,
  KeyRoundIcon,
  LayersIcon,
  Loader2Icon,
  LockIcon,
  MapIcon,
  Maximize2Icon,
  MemoryStickIcon,
  Minimize2Icon,
  MoreHorizontalIcon,
  NetworkIcon,
  PaletteIcon,
  QuoteIcon,
  RadioIcon,
  RefreshCwIcon,
  RouteIcon,
  ScanSearchIcon,
  SearchIcon,
  ShareIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  SirenIcon,
  SlidersHorizontalIcon,
  SparklesIcon,
  SyringeIcon,
  WaypointsIcon,
  WebhookIcon,
  XIcon,
  ZapIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { intlLocale, locale, t } from "@/i18n";
import { cn, copyText } from "@/lib/utils";

import {
  analyzeStaticCallGraph,
  findCallGraphPaths,
  getCallGraph,
  getCallGraphReport,
  getTargetTimeline,
  getTopicCallGraph,
  isMissingRouteError,
  openTargetEventsStream,
  runDynamicTrace,
} from "./api";
import { graphPanelCoverage, isNodeDynamicallyVerified, normalizeDetectedTechniques } from "./contract-utils";
import { isAndroidTarget, isMobileTarget, targetLabel } from "./device-meta";
import { FlowOutlineRail, FlowPicker } from "./flow-picker";
import { LaunchTaskDialog, type LaunchTaskRequest, requestLaunchTask } from "./launch-task-dialog";
import { shouldShowGapTrigger } from "./layout-utils";
import { NodeAIWorkbench } from "./node-ai-workbench";
import type {
  CallGraphBehavior,
  CallGraphData,
  CallGraphEdge,
  CallGraphEdgeKind,
  CallGraphEvidenceLink,
  CallGraphFeatureFlow,
  CallGraphLang,
  CallGraphLayer,
  CallGraphNode,
  CallGraphPath,
  CallGraphPathMode,
  CallGraphReport,
  CallGraphTraceSample,
  RevlabDevice,
  RevlabDiffOverlay,
  RevlabEvidenceFlags,
  RevlabGapAnchor,
  RevlabProtectionCategorySummary,
  RevlabProtectionPostureSummary,
  RevlabProtectionTechniqueSummary,
  RevlabResearchEntry,
  RevlabResearchLine,
  RevlabSubgraphScopeMeta,
  RevlabTarget,
  RevlabTopicLens,
  RevlabTopicNode,
  RevlabTopicProjection,
} from "./types";

// Cross-layer behavior & feature-flow graph. Static edges come from jadx / IDA /
// Ghidra xrefs and the seconds-scale static skeleton; dynamic edges and hit counts
// from Frida / Unidbg traces replayed onto the same method ids; semantic names,
// layers, behaviors and feature flows from AI agents (revlab_callgraph_upsert).
//
// Three views over the same data:
// - lanes: entry → app → bridge → native → sink columns, the default whenever the
//   graph carries layers — it answers "how does a tap become a syscall" at a glance;
// - flow: depth-layered React Flow, for graphs nobody has classified yet;
// - g6: canvas renderer for thousands of nodes where DOM nodes would stall the page.

// Above this many visible methods the DOM renderer becomes sluggish; default to G6.
const LARGE_GRAPH_NODES = 300;
// Live sync re-fetches the whole graph (nodes, edges, flows), not just hit counts:
// an AI task writes new methods and feature flows while the operator watches.
const LIVE_REFRESH_MS = 5_000;
// Default on: an operator who opens a project wants to see the agent's writes
// arrive. Only an explicit "off" is remembered.
const LIVE_STORAGE_KEY = "revlab:cg_live";
const AI_UPDATE_BANNER_MS = 6_000;

function readStoredLive(): boolean {
  try {
    return window.localStorage.getItem(LIVE_STORAGE_KEY) !== "false";
  } catch {
    return true;
  }
}

function storeLive(on: boolean) {
  try {
    window.localStorage.setItem(LIVE_STORAGE_KEY, on ? "true" : "false");
  } catch {
    /* storage blocked: the toggle still works for this session */
  }
}

interface GraphGrowth {
  nodes: number;
  edges: number;
  flows: number;
}

function graphGrowth(prev: CallGraphData | null, next: CallGraphData): GraphGrowth | null {
  if (!prev || prev.target_id !== next.target_id) return null;
  const growth = {
    nodes: next.nodes.length - prev.nodes.length,
    edges: next.edges.length - prev.edges.length,
    flows: (next.flows?.length ?? 0) - (prev.flows?.length ?? 0),
  };
  return growth.nodes > 0 || growth.edges > 0 || growth.flows > 0 ? growth : null;
}

function growthText(g: GraphGrowth): string {
  const parts: string[] = [];
  if (g.flows > 0) parts.push(t("+{n} feature flows", { n: g.flows }));
  if (g.nodes > 0) parts.push(t("+{n} nodes", { n: g.nodes }));
  if (g.edges > 0) parts.push(t("+{n} edges", { n: g.edges }));
  return t("AI updated the graph: {changes}", { changes: parts.join(" · ") });
}

function clockTime(ms: number): string {
  const d = new Date(ms);
  return [d.getHours(), d.getMinutes(), d.getSeconds()].map((x) => String(x).padStart(2, "0")).join(":");
}

const NODE_W = 244;
const COL_W = 320;
const ROW_H = 104;
const CLUSTER_ROW_H = 110;

// Swimlane geometry. Lanes wrap into sub-columns past LANE_MAX_ROWS so a lane with
// 200 app methods stays a wide block instead of a 20k-pixel-tall strip.
const LANE_PAD = 18;
const LANE_HEADER = 58;
const LANE_GAP = 44;
const LANE_ROW_H = 100;
const LANE_MAX_ROWS = 14;
const LANE_COL_GAP = 22;

const PATH_MAX_DEPTH = 12;

// ---------------------------------------------------------------------------
// Visual vocabularies: language, behavior, layer, edge kind
// ---------------------------------------------------------------------------

type LangMeta = { label: string; short: string; hex: string; chip: string };

const LANG_META: Record<string, LangMeta> = {
  java: {
    label: "Java",
    short: "J",
    hex: "#ea580c",
    chip: "bg-orange-500/15 text-orange-700 dark:text-orange-300 border-orange-500/30",
  },
  kotlin: {
    label: "Kotlin",
    short: "Kt",
    hex: "#8b5cf6",
    chip: "bg-violet-500/15 text-violet-700 dark:text-violet-300 border-violet-500/30",
  },
  native: {
    label: "Native",
    short: "C",
    hex: "#e11d48",
    chip: "bg-rose-500/15 text-rose-700 dark:text-rose-300 border-rose-500/30",
  },
  objc: {
    label: "ObjC",
    short: "OC",
    hex: "#0284c7",
    chip: "bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-500/30",
  },
  swift: {
    label: "Swift",
    short: "Sw",
    hex: "#d97706",
    chip: "bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30",
  },
  pe_native: {
    label: "PE",
    short: "PE",
    hex: "#0d9488",
    chip: "bg-teal-500/15 text-teal-700 dark:text-teal-300 border-teal-500/30",
  },
  dart: {
    label: "Dart",
    short: "Dt",
    hex: "#06b6d4",
    chip: "bg-cyan-500/15 text-cyan-700 dark:text-cyan-300 border-cyan-500/30",
  },
  csharp: {
    label: "C#",
    short: "C#",
    hex: "#7c3aed",
    chip: "bg-purple-500/15 text-purple-700 dark:text-purple-300 border-purple-500/30",
  },
  js: {
    label: "JS",
    short: "JS",
    hex: "#ca8a04",
    chip: "bg-yellow-500/15 text-yellow-700 dark:text-yellow-300 border-yellow-500/30",
  },
  lua: {
    label: "Lua",
    short: "Lu",
    hex: "#2563eb",
    chip: "bg-blue-500/15 text-blue-700 dark:text-blue-300 border-blue-500/30",
  },
  rust: {
    label: "Rust",
    short: "Rs",
    hex: "#c2410c",
    chip: "bg-orange-600/15 text-orange-700 dark:text-orange-300 border-orange-600/30",
  },
  go: {
    label: "Go",
    short: "Go",
    hex: "#0891b2",
    chip: "bg-cyan-600/15 text-cyan-700 dark:text-cyan-300 border-cyan-600/30",
  },
  smali: {
    label: "Smali",
    short: "Sm",
    hex: "#65a30d",
    chip: "bg-lime-500/15 text-lime-700 dark:text-lime-300 border-lime-500/30",
  },
  asm: {
    label: "ASM",
    short: "As",
    hex: "#475569",
    chip: "bg-slate-500/15 text-slate-700 dark:text-slate-300 border-slate-500/30",
  },
};

const DYNAMIC_PALETTE: Array<{ hex: string; chip: string }> = [
  { hex: "#2563eb", chip: "bg-blue-500/15 text-blue-700 dark:text-blue-300 border-blue-500/30" },
  { hex: "#0891b2", chip: "bg-cyan-500/15 text-cyan-700 dark:text-cyan-300 border-cyan-500/30" },
  { hex: "#059669", chip: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30" },
  { hex: "#7c3aed", chip: "bg-violet-500/15 text-violet-700 dark:text-violet-300 border-violet-500/30" },
  { hex: "#d97706", chip: "bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30" },
  { hex: "#db2777", chip: "bg-pink-500/15 text-pink-700 dark:text-pink-300 border-pink-500/30" },
  { hex: "#4f46e5", chip: "bg-indigo-500/15 text-indigo-700 dark:text-indigo-300 border-indigo-500/30" },
  { hex: "#0d9488", chip: "bg-teal-500/15 text-teal-700 dark:text-teal-300 border-teal-500/30" },
];

function stableHash(s: string): number {
  let h = 2166136261;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return Math.abs(h);
}

function humanizeToken(raw: string): string {
  const cleaned = raw.trim().replace(/[_-]+/g, " ");
  if (!cleaned) return "Code";
  return cleaned
    .split(/\s+/)
    .map((part) => (part.length <= 3 ? part.toUpperCase() : part[0].toUpperCase() + part.slice(1)))
    .join(" ");
}

function langMeta(lang: CallGraphLang | string | undefined): LangMeta {
  const raw = (lang ?? "").trim();
  if (!raw) {
    return {
      label: "Code",
      short: "CD",
      hex: "#64748b",
      chip: "bg-slate-500/15 text-slate-700 dark:text-slate-300 border-slate-500/30",
    };
  }
  const key = raw.toLowerCase();
  const known = LANG_META[key];
  if (known) return known;
  const pal = DYNAMIC_PALETTE[stableHash(key) % DYNAMIC_PALETTE.length];
  const label = humanizeToken(raw);
  const short =
    raw
      .replace(/[^a-zA-Z0-9#+]/g, "")
      .slice(0, 2)
      .toUpperCase() || label.slice(0, 2).toUpperCase();
  return { label, short, hex: pal.hex, chip: pal.chip };
}

type Icon = React.ComponentType<{ className?: string }>;

type BehaviorMeta = { label: string; hex: string; chip: string; icon: Icon };

// Labels are resolved lazily: t() reads the locale at call time and module
// constants would freeze whatever was active when the chunk loaded.
const BEHAVIOR_STYLE: Record<string, Omit<BehaviorMeta, "label"> & { key: string }> = {
  memory: {
    key: "Memory",
    hex: "#0891b2",
    chip: "bg-cyan-500/15 text-cyan-700 dark:text-cyan-300 border-cyan-500/30",
    icon: MemoryStickIcon,
  },
  process: {
    key: "Process injection",
    hex: "#dc2626",
    chip: "bg-red-500/15 text-red-700 dark:text-red-300 border-red-500/30",
    icon: SyringeIcon,
  },
  hook: {
    key: "Hook",
    hex: "#c026d3",
    chip: "bg-fuchsia-500/15 text-fuchsia-700 dark:text-fuchsia-300 border-fuchsia-500/30",
    icon: WebhookIcon,
  },
  network: {
    key: "Network",
    hex: "#2563eb",
    chip: "bg-blue-500/15 text-blue-700 dark:text-blue-300 border-blue-500/30",
    icon: GlobeIcon,
  },
  crypto: {
    key: "Crypto",
    hex: "#d97706",
    chip: "bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30",
    icon: KeyRoundIcon,
  },
  storage: {
    key: "Storage",
    hex: "#059669",
    chip: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30",
    icon: HardDriveIcon,
  },
  ipc: {
    key: "IPC",
    hex: "#4f46e5",
    chip: "bg-indigo-500/15 text-indigo-700 dark:text-indigo-300 border-indigo-500/30",
    icon: ArrowLeftRightIcon,
  },
  device: {
    key: "Device privacy",
    hex: "#db2777",
    chip: "bg-pink-500/15 text-pink-700 dark:text-pink-300 border-pink-500/30",
    icon: FingerprintIcon,
  },
  ui_render: {
    key: "Rendering",
    hex: "#65a30d",
    chip: "bg-lime-500/15 text-lime-700 dark:text-lime-300 border-lime-500/30",
    icon: PaletteIcon,
  },
  kernel_driver: {
    key: "Kernel / driver",
    hex: "#475569",
    chip: "bg-slate-500/15 text-slate-700 dark:text-slate-300 border-slate-500/30",
    icon: CircuitBoardIcon,
  },
};

function behaviorLabel(b: CallGraphBehavior): string {
  switch (b) {
    case "memory":
      return t("Memory");
    case "process":
      return t("Process injection");
    case "hook":
      return t("Hook");
    case "network":
      return t("Network");
    case "crypto":
      return t("Crypto");
    case "storage":
      return t("Storage");
    case "ipc":
      return t("IPC");
    case "device":
      return t("Device privacy");
    case "ui_render":
      return t("Rendering");
    case "kernel_driver":
      return t("Kernel / driver");
    default:
      return humanizeToken(String(b));
  }
}

function behaviorMeta(b: string | undefined): BehaviorMeta | undefined {
  const raw = b?.trim();
  if (!raw) return undefined;
  const key = raw.toLowerCase();
  if (key in BEHAVIOR_STYLE) {
    const s = BEHAVIOR_STYLE[key];
    return { label: behaviorLabel(key as CallGraphBehavior), hex: s.hex, chip: s.chip, icon: s.icon };
  }
  const pal = DYNAMIC_PALETTE[stableHash(`beh:${key}`) % DYNAMIC_PALETTE.length];
  return {
    label: humanizeToken(raw),
    hex: pal.hex,
    chip: pal.chip,
    icon: SparklesIcon,
  };
}

const LAYER_ORDER: CallGraphLayer[] = ["entry", "app", "bridge", "native", "sink"];

type LayerMeta = { label: string; hint: string; hex: string; tint: string; icon: Icon };

function layerMeta(l: CallGraphLayer): LayerMeta {
  switch (l) {
    case "entry":
      return {
        label: t("Entry trigger"),
        hint: "entry",
        hex: "#2563eb",
        tint: "bg-blue-500/[0.035] dark:bg-blue-400/[0.05]",
        icon: FlagIcon,
      };
    case "app":
      return {
        label: t("App logic"),
        hint: "app",
        hex: "#ea580c",
        tint: "bg-orange-500/[0.03] dark:bg-orange-400/[0.045]",
        icon: LayersIcon,
      };
    case "bridge":
      return {
        label: t("Cross-layer bridge"),
        hint: "bridge",
        hex: "#c026d3",
        tint: "bg-fuchsia-500/[0.035] dark:bg-fuchsia-400/[0.05]",
        icon: ArrowLeftRightIcon,
      };
    case "native":
      return {
        label: t("Native core"),
        hint: "native",
        hex: "#e11d48",
        tint: "bg-rose-500/[0.03] dark:bg-rose-400/[0.045]",
        icon: CpuIcon,
      };
    case "sink":
      return {
        label: t("System behavior sink"),
        hint: "sink",
        hex: "#7c3aed",
        tint: "bg-violet-500/[0.04] dark:bg-violet-400/[0.06]",
        icon: SirenIcon,
      };
  }
}

const DEFAULT_SWIMLANES_FOR_LENS: Record<RevlabTopicLens, string[]> = {
  "feature-trace": ["entry", "app", "bridge", "native", "sink"],
  "decision-flow": ["entry", "input_parse", "guard_check", "decision_core", "outcome_sink"],
  "protection-map": ["entry", "anti_debug", "anti_hook", "packer_vm", "integrity_sink"],
  "security-audit": ["attack_surface", "auth_boundary", "server_rpc", "privilege_native", "high_risk_sink"],
};

const LENS_ACCENT: Record<RevlabTopicLens, { hex: string; ring: string; dot: string; chip: string; g6State: string }> =
  {
    "feature-trace": {
      hex: "#6366f1",
      ring: "",
      dot: "bg-indigo-500",
      chip: "border-indigo-500/35 bg-indigo-500/10 text-indigo-700 dark:text-indigo-300",
      g6State: "",
    },
    "decision-flow": {
      hex: "#7c3aed",
      ring: "border-violet-500 shadow-md shadow-violet-500/15",
      dot: "bg-violet-500",
      chip: "border-violet-500/40 bg-violet-500/12 text-violet-700 dark:text-violet-300",
      g6State: "lens_decision",
    },
    "protection-map": {
      hex: "#f59e0b",
      ring: "border-amber-500 shadow-md shadow-amber-500/15",
      dot: "bg-amber-500",
      chip: "border-amber-500/40 bg-amber-500/12 text-amber-700 dark:text-amber-300",
      g6State: "lens_protection",
    },
    "security-audit": {
      hex: "#0284c7",
      ring: "border-sky-500 shadow-md shadow-sky-500/15",
      dot: "bg-sky-500",
      chip: "border-sky-500/40 bg-sky-500/12 text-sky-700 dark:text-sky-300",
      g6State: "lens_security",
    },
  };

function topicLensLabel(lens: RevlabTopicLens): string {
  switch (lens) {
    case "decision-flow":
      return t("Decision Flow");
    case "protection-map":
      return t("Protection Map");
    case "security-audit":
      return t("Security Audit");
    default:
      return t("Feature Trace");
  }
}

type ProtectionDimMeta = {
  category: string;
  zh: string;
  en: string;
  icon: Icon;
};

const PROTECTION_DIMENSIONS: ProtectionDimMeta[] = [
  { category: "ollvm_obfuscation", zh: "OLLVM 混淆", en: "OLLVM Obfuscation", icon: EyeOffIcon },
  { category: "string_encryption", zh: "字符串加密", en: "String Encryption", icon: KeyRoundIcon },
  { category: "anti_debug", zh: "反调试", en: "Anti-Debug", icon: ShieldAlertIcon },
  { category: "anti_hook", zh: "反 Hook", en: "Anti-Hook", icon: WebhookIcon },
  { category: "commercial_packer", zh: "商业加壳", en: "Commercial Packer", icon: BoxesIcon },
  { category: "integrity_signature", zh: "签名完整性", en: "Signature Integrity", icon: LockIcon },
  { category: "risk_reporting", zh: "风控上报", en: "Risk Reporting", icon: RadioIcon },
];

const PROTECTION_DIM_MAP = new Map<string, ProtectionDimMeta>(PROTECTION_DIMENSIONS.map((d) => [d.category, d]));

function protectionIconFor(groupOrId: string): Icon {
  const direct = PROTECTION_DIM_MAP.get(groupOrId);
  if (direct) return direct.icon;
  const g = groupOrId.toLowerCase();
  if (g.includes("packer") || g.includes("shell") || g.includes("vm") || g.includes("protect")) return BoxesIcon;
  if (g.includes("obf") || g.includes("ollvm") || g.includes("flatten") || g.includes("r8")) return EyeOffIcon;
  if (g.includes("str") || g.includes("crypt") || g.includes("enc")) return KeyRoundIcon;
  if (g.includes("hook") || g.includes("frida")) return WebhookIcon;
  if (g.includes("debug") || g.includes("ptrace")) return ShieldAlertIcon;
  if (g.includes("sign") || g.includes("integrit") || g.includes("tamper")) return LockIcon;
  if (g.includes("risk") || g.includes("report") || g.includes("device")) return RadioIcon;
  return ShieldCheckIcon;
}

function protectionCategoryDisplayLabel(category: string, item?: RevlabProtectionCategorySummary): string {
  const isZh = locale === "zh-CN";
  const meta = PROTECTION_DIM_MAP.get(category);
  if (isZh) {
    return item?.label_zh || meta?.zh || item?.label || category;
  }
  return item?.label || meta?.en || category;
}

type NormalizedProtectionPill = {
  id: string;
  label: string;
  group: string;
  status: "detected" | "suspected";
  evidence_node_count: number;
  dynamic_verified_count: number;
  matched_signals: string[];
  representative_node_ids: string[];
};

function resolveProtectionPills(summary?: RevlabProtectionPostureSummary | null): NormalizedProtectionPill[] {
  if (!summary) return [];
  // Prefer data-driven detected_techniques emitted dynamically for THIS sample.
  if (Array.isArray(summary.detected_techniques)) {
    const normalized = normalizeDetectedTechniques(summary.detected_techniques);
    return normalized.map((tech) => ({
      id: tech.id,
      label: tech.label,
      group: tech.group,
      status: tech.status,
      evidence_node_count: Number(tech.evidence_node_count ?? 0),
      dynamic_verified_count: Number(tech.dynamic_verified_count ?? 0),
      matched_signals: Array.isArray(tech.matched_signals) ? tech.matched_signals : [],
      representative_node_ids: Array.isArray(tech.representative_node_ids) ? tech.representative_node_ids : [],
    }));
  }
  // Backward-compatible fallback for older responses without detected_techniques:
  // ONLY surface actually detected or suspected mechanisms — never clutter with not_found pills.
  const rawList = Array.isArray(summary.categories)
    ? summary.categories
    : Array.isArray(summary.dimensions)
      ? summary.dimensions
      : [];
  const out: NormalizedProtectionPill[] = [];
  const seen = new Set<string>();
  for (const item of rawList) {
    const id = typeof item?.category === "string" ? item.category.trim() : "";
    if (!id || seen.has(id)) continue;
    if (item.status !== "detected" && item.status !== "suspected") continue;
    seen.add(id);
    out.push({
      id,
      label: protectionCategoryDisplayLabel(id, item),
      group: id,
      status: item.status,
      evidence_node_count: Number(item.evidence_node_count ?? 0),
      dynamic_verified_count: Number(item.dynamic_verified_count ?? 0),
      matched_signals: Array.isArray(item.matched_signals) ? item.matched_signals : [],
      representative_node_ids: Array.isArray(item.representative_node_ids) ? item.representative_node_ids : [],
    });
  }
  return out;
}

function normalizeProtectionCategories(
  summary?: RevlabProtectionPostureSummary | null,
): RevlabProtectionCategorySummary[] {
  if (!summary) return [];
  const byCat = new Map<string, RevlabProtectionCategorySummary>();
  if (Array.isArray(summary.detected_techniques)) {
    for (const tech of summary.detected_techniques) {
      const id = typeof tech?.id === "string" ? tech.id.trim() : "";
      if (!id) continue;
      byCat.set(id, {
        category: id,
        label: tech.label || id,
        label_zh: tech.label || id,
        status: tech.status,
        evidence_node_count: Number(tech.evidence_node_count ?? 0),
        dynamic_verified_count: Number(tech.dynamic_verified_count ?? 0),
        matched_signals: Array.isArray(tech.matched_signals) ? tech.matched_signals : [],
        representative_node_ids: Array.isArray(tech.representative_node_ids) ? tech.representative_node_ids : [],
      });
    }
  }
  const rawList = Array.isArray(summary.categories)
    ? summary.categories
    : Array.isArray(summary.dimensions)
      ? summary.dimensions
      : [];
  for (const item of rawList) {
    if (item && typeof item.category === "string" && item.category.trim() && !byCat.has(item.category.trim())) {
      byCat.set(item.category.trim(), item);
    }
  }
  return [...byCat.values()];
}

function protectionStatusLabel(status: RevlabProtectionCategorySummary["status"]): string {
  switch (status) {
    case "detected":
      return t("Detected");
    case "suspected":
      return t("Suspected");
    default:
      return t("Not found");
  }
}

function ProtectionPostureStrip({
  summary,
  activeCategory,
  onToggleCategory,
  compact = false,
}: {
  summary?: RevlabProtectionPostureSummary | null;
  activeCategory: string | null;
  onToggleCategory: (category: string) => void;
  compact?: boolean;
}) {
  const isZh = locale === "zh-CN";
  const items = React.useMemo(() => resolveProtectionPills(summary), [summary]);
  if (items.length === 0) return null;

  return (
    <div
      data-testid="protection-posture-strip"
      className={cn("flex flex-wrap items-center gap-1", compact ? "text-[10.5px]" : "text-[11px]")}
    >
      {items.map((item) => {
        const DimIcon = protectionIconFor(item.group || item.id);
        const label = item.label;
        const isActive = activeCategory === item.id;
        const signals = item.matched_signals;
        const statusText = protectionStatusLabel(item.status);
        const tooltipParts = [
          `${label} · ${statusText}`,
          isZh
            ? `证据节点 ${item.evidence_node_count}（动态验证 ${item.dynamic_verified_count}）`
            : `${item.evidence_node_count} evidence nodes (${item.dynamic_verified_count} dynamic)`,
        ];
        if (signals.length > 0) {
          tooltipParts.push(
            `${isZh ? "命中信号" : "Signals"}: ${signals.slice(0, 6).join(", ")}${signals.length > 6 ? "…" : ""}`,
          );
        }
        const styleClass =
          item.status === "detected"
            ? cn(
                "border-solid border-rose-500/50 bg-rose-500/12 text-rose-800 hover:bg-rose-500/20 dark:text-rose-200",
                isActive && "border-rose-600 bg-rose-500/25 ring-1 ring-rose-500",
              )
            : cn(
                "border-dashed border-amber-500/65 bg-amber-500/10 text-amber-800 hover:bg-amber-500/20 dark:text-amber-200",
                isActive && "border-amber-600 bg-amber-500/25 ring-1 ring-amber-500",
              );

        return (
          <button
            key={item.id}
            type="button"
            aria-pressed={isActive}
            data-protection-category={item.id}
            data-protection-status={item.status}
            title={tooltipParts.join("\n")}
            onClick={() => onToggleCategory(item.id)}
            className={cn(
              "inline-flex h-6 items-center gap-1 rounded-md border px-1.5 font-medium shadow-xs backdrop-blur transition-colors",
              styleClass,
            )}
          >
            <DimIcon className="size-3 shrink-0" />
            <span className="truncate">{label}</span>
            {item.status === "detected" && (
              <span className="inline-flex items-center gap-0.5 rounded bg-rose-500/20 px-1 font-mono text-[9.5px] leading-tight tabular-nums">
                <CheckCircle2Icon className="size-2.5 shrink-0" />
                {statusText}
                {item.evidence_node_count > 0 ? ` ${item.evidence_node_count}` : ""}
              </span>
            )}
            {item.status === "suspected" && (
              <span className="inline-flex items-center gap-0.5 rounded bg-amber-500/20 px-1 font-mono text-[9.5px] leading-tight tabular-nums">
                {statusText}
                {item.evidence_node_count > 0 ? ` ${item.evidence_node_count}` : ""}
              </span>
            )}
          </button>
        );
      })}
    </div>
  );
}

function swimlaneMeta(swimlane: string, lens: RevlabTopicLens, hasJvmNodes = true): LayerMeta {
  if (lens === "decision-flow") {
    switch (swimlane) {
      case "entry":
        return {
          label: t("Decision input"),
          hint: "entry",
          hex: "#2563eb",
          tint: "bg-blue-500/[0.04] dark:bg-blue-400/[0.055]",
          icon: FlagIcon,
        };
      case "input_parse":
        return {
          label: t("Input parsing"),
          hint: "input_parse",
          hex: "#0891b2",
          tint: "bg-cyan-500/[0.035] dark:bg-cyan-400/[0.05]",
          icon: ScanSearchIcon,
        };
      case "guard_check":
        return {
          label: t("Guard checks"),
          hint: "guard_check",
          hex: "#d97706",
          tint: "bg-amber-500/[0.035] dark:bg-amber-400/[0.05]",
          icon: ShieldCheckIcon,
        };
      case "decision_core":
        return {
          label: t("Decision core"),
          hint: "decision_core",
          hex: "#7c3aed",
          tint: "bg-violet-500/[0.045] dark:bg-violet-400/[0.065]",
          icon: GitForkIcon,
        };
      case "outcome_sink":
        return {
          label: t("Decision outcome"),
          hint: "outcome_sink",
          hex: "#059669",
          tint: "bg-emerald-500/[0.04] dark:bg-emerald-400/[0.055]",
          icon: SirenIcon,
        };
    }
  }
  if (lens === "protection-map") {
    switch (swimlane) {
      case "entry":
        return {
          label: t("Boot entry"),
          hint: "entry",
          hex: "#2563eb",
          tint: "bg-blue-500/[0.035] dark:bg-blue-400/[0.05]",
          icon: FlagIcon,
        };
      case "anti_debug":
        return {
          label: t("Anti-debug"),
          hint: "anti_debug",
          hex: "#e11d48",
          tint: "bg-rose-500/[0.04] dark:bg-rose-400/[0.06]",
          icon: ShieldCheckIcon,
        };
      case "anti_hook":
        return {
          label: t("Anti-hook"),
          hint: "anti_hook",
          hex: "#c026d3",
          tint: "bg-fuchsia-500/[0.04] dark:bg-fuchsia-400/[0.055]",
          icon: WebhookIcon,
        };
      case "packer_vm":
        return {
          label: t("Packer & VM"),
          hint: "packer_vm",
          hex: "#d97706",
          tint: "bg-amber-500/[0.04] dark:bg-amber-400/[0.06]",
          icon: BoxesIcon,
        };
      case "integrity_sink":
        return {
          label: t("Integrity & environment"),
          hint: "integrity_sink",
          hex: "#475569",
          tint: "bg-slate-500/[0.04] dark:bg-slate-400/[0.06]",
          icon: CircuitBoardIcon,
        };
    }
  }
  if (lens === "security-audit") {
    switch (swimlane) {
      case "attack_surface":
        return {
          label: t("Attack surface"),
          hint: "attack_surface",
          hex: "#ea580c",
          tint: "bg-orange-500/[0.04] dark:bg-orange-400/[0.055]",
          icon: GlobeIcon,
        };
      case "auth_boundary":
        return {
          label: t("Auth boundary"),
          hint: "auth_boundary",
          hex: "#d97706",
          tint: "bg-amber-500/[0.035] dark:bg-amber-400/[0.05]",
          icon: KeyRoundIcon,
        };
      case "server_rpc":
        return {
          label: t("Server RPC"),
          hint: "server_rpc",
          hex: "#0284c7",
          tint: "bg-sky-500/[0.045] dark:bg-sky-400/[0.065]",
          icon: NetworkIcon,
        };
      case "privilege_native":
        return {
          label: t("Native trust boundary"),
          hint: "privilege_native",
          hex: "#e11d48",
          tint: "bg-rose-500/[0.035] dark:bg-rose-400/[0.05]",
          icon: CpuIcon,
        };
      case "high_risk_sink":
        return {
          label: t("High-risk sink"),
          hint: "high_risk_sink",
          hex: "#dc2626",
          tint: "bg-red-500/[0.04] dark:bg-red-400/[0.06]",
          icon: SirenIcon,
        };
    }
  }
  if ((LAYER_ORDER as string[]).includes(swimlane)) {
    const base = layerMeta(swimlane as CallGraphLayer);
    if (swimlane === "bridge" && !hasJvmNodes) {
      return { ...base, label: t("FFI / cross-layer bridge"), hint: "ffi / bridge" };
    }
    return base;
  }
  return {
    label: swimlane,
    hint: swimlane,
    hex: "#64748b",
    tint: "bg-slate-500/[0.035] dark:bg-slate-400/[0.05]",
    icon: LayersIcon,
  };
}

function gapReasonLabel(reason: string): string {
  switch (reason.trim().toLowerCase()) {
    case "reflection":
      return t("Reflection / dynamic loading");
    case "unobserved":
      return t("Not dynamically observed");
    case "packed":
      return t("Packed / encrypted");
    case "native_boundary":
      return t("Native boundary");
    case "server_boundary":
      return t("Server boundary");
    case "obfuscated":
      return t("Obfuscation masked");
    case "async":
      return t("Async dispatch");
    case "permission":
      return t("Permission restricted");
    case "truncated":
      return t("Exploration truncated");
    default:
      return reason;
  }
}

function formatGapTexts(
  gap: RevlabGapAnchor,
  byId: Map<string, CallGraphNode>,
): { summary: string; action: string; rawTechnical?: string } {
  const anchorNode = gap.anchor_node_id ? byId.get(gap.anchor_node_id) : undefined;
  let source = gap.source_label?.trim() || (anchorNode ? displayName(anchorNode) : gap.anchor_node_id);
  let target = gap.target_label?.trim() || "";
  let key = gap.template_key?.trim() || "";

  if (!key) {
    const raw = gap.summary || "";
    const reflectEdgeMatch = raw.match(/^Reflective dispatch from (.+?) to (.+?) may hide/i);
    if (reflectEdgeMatch) {
      key = "reflection_dispatch";
      if (!gap.source_label) {
        const sn = byId.get(reflectEdgeMatch[1]);
        source = sn ? displayName(sn) : reflectEdgeMatch[1];
      }
      if (!target) {
        const dn = byId.get(reflectEdgeMatch[2]);
        target = dn ? displayName(dn) : reflectEdgeMatch[2];
      }
    } else if (/^Node .+ appears packed or protected/i.test(raw) || gap.reason === "packed") {
      key = "packed_binary";
    } else if (/^Node .+ uses reflective or dynamic symbol resolution/i.test(raw) || gap.reason === "reflection") {
      key = "reflection_node";
    } else if (/^Node .+ crosses an asynchronous thread/i.test(raw) || gap.reason === "async") {
      key = "async_dispatch";
    } else if (/^Observation at .+ was restricted by OS/i.test(raw) || gap.reason === "permission") {
      key = "permission_restricted";
    } else if (/^Subgraph expansion around .+ was truncated/i.test(raw) || gap.reason === "truncated") {
      key = "subgraph_truncated";
    } else if (
      /^Bridge\/boundary node .+ has static edges but zero runtime/i.test(raw) ||
      gap.reason === "unobserved"
    ) {
      key = "unobserved_bridge";
    } else if (gap.reason === "native_boundary") {
      key = "native_boundary";
    } else if (gap.reason === "server_boundary") {
      key = "server_boundary";
    } else if (gap.reason === "obfuscated") {
      key = "obfuscated_node";
    }
  }

  switch (key) {
    case "reflection_dispatch":
      return {
        summary: t("Reflective dispatch from {source} to {target} may hide additional runtime targets.", {
          source: source || gap.anchor_node_id,
          target: target || "?",
        }),
        action: t("Attach Frida reflection/ClassLoader trace or run action-diff capture to enumerate dynamic targets."),
      };
    case "reflection_node":
      return {
        summary: t("Node {source} uses reflective or dynamic symbol resolution.", { source }),
        action: t("Enable Frida dynamic trace or reflection hook to capture resolved callees."),
      };
    case "packed_binary":
      return {
        summary: t("Node {source} appears packed or protected; static disassembly may be incomplete.", { source }),
        action: t("Run spawn-mode dump / memory unpack and ingest the runtime dump to recover static symbols."),
      };
    case "async_dispatch":
      return {
        summary: t("Node {source} crosses an asynchronous thread or queue dispatch boundary.", { source }),
        action: t("Correlate caller and worker via timestamped timeline events or thread-aware packet backtrace."),
      };
    case "permission_restricted":
      return {
        summary: t("Observation at {source} was restricted by OS or sandbox permissions.", { source }),
        action: t("Switch to an authorized test device or run offline Unicorn boundary emulation."),
      };
    case "subgraph_truncated":
      return {
        summary: t("Subgraph expansion around {source} was truncated by safety or depth limits.", { source }),
        action: t("Run targeted decompiler analysis or local subgraph expansion anchored at this node."),
      };
    case "unobserved_bridge":
      return {
        summary: t("Bridge/boundary node {source} has static edges but zero runtime observations.", { source }),
        action: t("Trigger the target feature with Frida attach/spawn or run action-diff capture to verify execution."),
      };
    case "native_boundary":
      return {
        summary: t("Cross-layer transition at {source} enters native code without resolved callees.", { source }),
        action: t("Analyze the target native library with IDA/Ghidra or hook JNI registration at runtime."),
      };
    case "server_boundary":
      return {
        summary: t(
          "Node {source} crosses a client-server trust boundary; server-side validation is not directly visible.",
          { source },
        ),
        action: t("Correlate with :8788 captured traffic and verify server-side authorization behavior."),
      };
    case "obfuscated_node":
      return {
        summary: t("Node {source} is obfuscated; control flow or symbol semantics may be hidden.", { source }),
        action: t("Run deobfuscation or attach dynamic trace to recover concrete control flow and semantic names."),
      };
    default: {
      const rawSummary = gap.summary?.trim() ?? "";
      const rawAction = gap.suggested_action?.trim() ?? "";
      if (locale === "zh-CN" && rawSummary && !hasCJK(rawSummary)) {
        return {
          summary: `节点 ${source || gap.anchor_node_id} 存在分析断点（${gapReasonLabel(gap.reason)}），当前静态/动态证据尚不完整。`,
          action:
            rawAction && hasCJK(rawAction) ? rawAction : "建议结合动态 Hook 追踪或反编译检查该节点上下文以补全调用链。",
          rawTechnical: [rawSummary, rawAction].filter(Boolean).join("\n"),
        };
      }
      return {
        summary: rawSummary,
        action: rawAction,
      };
    }
  }
}

const GENERIC_RESEARCH_TOKENS = new Set([
  "init",
  "main",
  "run",
  "call",
  "get",
  "set",
  "read",
  "write",
  "open",
  "close",
  "load",
  "start",
  "stop",
  "send",
  "recv",
  "java",
  "native",
  "android",
  "entry",
  "sink",
  "app",
  "test",
  "util",
  "utils",
  "base",
  "core",
  "data",
  "info",
  "list",
  "item",
  "node",
  "edge",
  "true",
  "false",
  "null",
  "void",
  "string",
  "object",
  "class",
  "method",
  "function",
  "check",
  "build",
  "create",
  "update",
  "delete",
  "handle",
  "process",
]);

function hasCJK(s: string): boolean {
  return /[\u4e00-\u9fff]/.test(s);
}

function researchCandidatesForNode(n: CallGraphNode): string[] {
  const out = new Set<string>();
  const add = (raw?: string, minAsciiLen = 4) => {
    const v = raw?.trim().toLowerCase();
    if (!v) return;
    if (hasCJK(v)) {
      if (v.length >= 2) out.add(v);
      return;
    }
    if (v.length < minAsciiLen || GENERIC_RESEARCH_TOKENS.has(v)) return;
    out.add(v);
  };

  add(n.id, 4);
  add(n.module_name, 4);
  add(n.semantic_name, 4);
  add(n.address, 5);

  for (const raw of [n.symbol, n.label, n.class_name]) {
    if (!raw) continue;
    const trimmed = raw.trim();
    add(trimmed, 4);
    const parts = trimmed.split(/(?:::|[.!$/])+/).filter(Boolean);
    if (parts.length > 0) {
      const tail = parts[parts.length - 1];
      add(tail, 4);
      if (parts.length >= 2) {
        add(parts[parts.length - 2], 4);
      }
      // Split snake_case / hyphenated tail tokens (e.g. stage1_decrypt -> stage1)
      for (const seg of tail.split(/[_-]+/)) {
        if (seg.length >= 5) add(seg, 5);
      }
    }
  }
  return [...out];
}

function computeResearchMatchedNodeIds(
  nodes: CallGraphNode[],
  activeLine?: RevlabResearchLine,
  activeLineEntries?: RevlabResearchEntry[],
): Set<string> {
  const matched = new Set<string>();
  if (!activeLine || nodes.length === 0) return matched;
  const entries = activeLineEntries ?? activeLine.entries ?? [];
  const corpus = [activeLine.title, activeLine.summary ?? "", ...entries.flatMap((e) => [e.title, e.body, e.source])]
    .filter(Boolean)
    .join("\n")
    .toLowerCase();
  if (!corpus.trim()) return matched;

  for (const n of nodes) {
    const candidates = researchCandidatesForNode(n);
    if (candidates.some((token) => corpus.includes(token))) {
      matched.add(n.id);
    }
  }
  return matched;
}

const EDGE_HEX: Record<CallGraphEdgeKind | "hit", string> = {
  static: "#94a3b8",
  xref: "#94a3b8",
  objc_msg: "#0ea5e9",
  dynamic: "#10b981",
  jni: "#d946ef",
  reflect: "#f59e0b",
  vm_handler: "#a855f7",
  deobf_recovered: "#14b8a6",
  ipc: "#6366f1",
  hook: "#ef4444",
  mem_rw: "#06b6d4",
  syscall: "#f97316",
  network: "#3b82f6",
  data_flow: "#eab308",
  hit: "#10b981",
};

function edgeKindLabel(k: CallGraphEdgeKind): string {
  switch (k) {
    case "static":
      return t("Static");
    case "xref":
      return "xref";
    case "objc_msg":
      return "objc_msg";
    case "dynamic":
      return t("Dynamic hit");
    case "jni":
      return "JNI";
    case "reflect":
      return t("Reflection");
    case "vm_handler":
      return t("VM handler");
    case "deobf_recovered":
      return t("Deobfuscated");
    case "ipc":
      return "IPC";
    case "hook":
      return "Hook";
    case "mem_rw":
      return t("Memory R/W");
    case "syscall":
      return "syscall";
    case "network":
      return t("Network");
    case "data_flow":
      return t("Data flow");
    default:
      return String(k);
  }
}

// Behavior-carrying kinds keep their own color even when hit: "this edge is a
// syscall" matters more than "this edge ran".
const SEMANTIC_KINDS = new Set<CallGraphEdgeKind>(["ipc", "hook", "mem_rw", "syscall", "network", "data_flow"]);

// Highlight colors: feature flows indigo, traced paths amber (also readable on dark).
const HL_HEX = { flow: "#6366f1", path: "#f59e0b" } as const;

type EdgeTone = "static" | "dynamic" | "jni" | "semantic";
type EdgeVisual = { stroke: string; dashed: boolean; width: number; opacity: number; tone: EdgeTone };

function isJniEdge(e: Pick<CallGraphEdge, "kind" | "is_jni">): boolean {
  return e.kind === "jni" || !!e.is_jni;
}

function isHitEdge(e: Pick<CallGraphEdge, "kind" | "hit_count">): boolean {
  return e.hit_count > 0 || e.kind === "dynamic";
}

// Static-only = dashed and faint; anything observed at runtime = solid and
// weighted by log(hits) so a hot path stands out without one loop drowning it.
function edgeVisual(e: Pick<CallGraphEdge, "kind" | "hit_count" | "is_jni">): EdgeVisual {
  const jni = isJniEdge(e);
  const hit = isHitEdge(e);
  const width = hit ? Math.min(5, 1.6 + Math.log2(Math.max(1, e.hit_count) + 1) * 0.6) : 1.2;
  if (jni)
    return { stroke: EDGE_HEX.jni, dashed: !hit, width: Math.max(width, 1.8), opacity: hit ? 0.95 : 0.7, tone: "jni" };
  if (SEMANTIC_KINDS.has(e.kind)) {
    return {
      stroke: EDGE_HEX[e.kind],
      dashed: e.kind === "data_flow",
      width: Math.max(width, 1.7),
      opacity: hit ? 0.95 : 0.8,
      tone: "semantic",
    };
  }
  if (hit) return { stroke: EDGE_HEX.dynamic, dashed: false, width, opacity: 0.9, tone: "dynamic" };
  const recovered = e.kind === "reflect" || e.kind === "vm_handler" || e.kind === "deobf_recovered";
  return {
    stroke: EDGE_HEX[e.kind] ?? EDGE_HEX.static,
    dashed: true,
    width: recovered ? 1.5 : width,
    opacity: recovered ? 0.75 : 0.55,
    tone: "static",
  };
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

function errText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function formatCount(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 10_000) return `${Math.round(n / 1000)}k`;
  if (n >= 1000) return `${(n / 1000).toFixed(1)}k`;
  return String(n);
}

function formatTime(v: string | number | undefined): string {
  if (v === undefined || v === "") return "";
  const ms = typeof v === "number" ? (v < 1e12 ? v * 1000 : v) : Date.parse(v);
  if (Number.isNaN(ms)) return String(v);
  return new Date(ms).toLocaleTimeString(intlLocale, { hour12: false });
}

/** Semantic name when an agent or the static pass named it, else the raw label. */
function displayName(n: CallGraphNode): string {
  return n.semantic_name?.trim() || n.label;
}

/** One-line raw identity: libcore.so!sub_1A2B, com.x.Y.sign, or a bare address. */
function rawSignature(n: CallGraphNode): string {
  return rawNodeIdentity(n);
}

// Package / module bucket used for clustering. Native methods cluster by .so /
// dylib module; JVM methods by package; anything else by symbol prefix.
function packageOf(n: CallGraphNode): string {
  if (n.package_name) return n.package_name;
  if (n.module_name) return n.module_name;
  const cls = n.class_name ?? "";
  if (cls.includes(".")) return cls.slice(0, cls.lastIndexOf("."));
  if (cls) return cls;
  const sym = n.symbol ?? "";
  const sep = sym.includes("::") ? "::" : sym.includes(".") ? "." : "";
  if (sep && sym.lastIndexOf(sep) > 0) return sym.slice(0, sym.lastIndexOf(sep));
  return t("(default)");
}

function matchesSearch(n: CallGraphNode, q: string): boolean {
  if (!q) return true;
  const hay = [
    n.label,
    n.semantic_name,
    n.summary,
    n.symbol,
    n.class_name,
    n.package_name,
    n.module_name,
    n.address,
    n.behavior,
    ...asStringList(n.tags),
  ]
    .filter(Boolean)
    .join(" ");
  return hay.toLowerCase().includes(q);
}

/**
 * Layer for nodes the writer did not classify. Entry and JNI flags are explicit;
 * a behavior-tagged leaf is a sink; native languages sit in the native lane.
 */
/**
 * AI writers persist free-form JSON, so list fields such as static_evidence/tags
 * occasionally arrive as a bare string (seen in live Postgres rows). Calling
 * .filter/.slice on that crashed the node drawer and Mermaid export.
 */
function asStringList(value: unknown): string[] {
  if (Array.isArray(value)) {
    return value.filter((v): v is string => typeof v === "string" && v.trim() !== "");
  }
  if (typeof value === "string" && value.trim() !== "") return [value.trim()];
  return [];
}

// Historical rows and different backend writers use their own layer vocabulary;
// fold them into the 5 lanes so nodes don't silently fall back to "app".
const LAYER_ALIASES: Record<string, CallGraphLayer> = (() => {
  const groups: Record<CallGraphLayer, string[]> = {
    entry: ["entry", "ui", "activity", "launcher", "component", "exported"],
    app: ["app", "business", "logic", "service", "viewmodel", "domain", "java", "kotlin", "dart", "js"],
    bridge: ["bridge", "jni", "ipc", "binder", "ffi", "interop"],
    native: ["native", "so", "elf", "c", "cpp", "asm", "macho", "pe"],
    sink: [
      "sink",
      "crypto",
      "network",
      "storage",
      "file_io",
      "system",
      "anti_analysis",
      "anti_debug",
      "root_detect",
      "kernel",
      "kernel_driver",
      "driver",
      "process",
      "device",
    ],
  };
  const out: Record<string, CallGraphLayer> = {};
  for (const layer of LAYER_ORDER) for (const alias of groups[layer]) out[alias] = layer;
  return out;
})();

function normalizeLayerAlias(raw?: string): CallGraphLayer | undefined {
  if (typeof raw !== "string") return undefined;
  const key = raw
    .trim()
    .toLowerCase()
    .replace(/[\s-]+/g, "_");
  return key ? LAYER_ALIASES[key] : undefined;
}

function inferLayers(data: CallGraphData): Map<string, CallGraphLayer> {
  const outDeg = new Map<string, number>();
  for (const e of data.edges) outDeg.set(e.source, (outDeg.get(e.source) ?? 0) + 1);
  const m = new Map<string, CallGraphLayer>();
  for (const n of data.nodes) {
    let l: CallGraphLayer;
    const aliased = normalizeLayerAlias(n.layer);
    if (aliased) l = aliased;
    else if (n.is_entry) l = "entry";
    else if (n.behavior && !outDeg.get(n.id)) l = "sink";
    else if (n.is_jni_bridge) l = "bridge";
    else if (n.language === "native" || n.language === "pe_native") l = "native";
    else l = "app";
    m.set(n.id, l);
  }
  return m;
}

function edgeKey(source: string, target: string): string {
  return `${source}->${target}`;
}

// ---------------------------------------------------------------------------
// Feature flows
// ---------------------------------------------------------------------------

type FlowStepView = { key: string; title: string; detail?: string; nodeIds: string[] };

function flowSteps(flow: CallGraphFeatureFlow, byId: Map<string, CallGraphNode>): FlowStepView[] {
  if (flow.steps?.length) {
    return flow.steps.map((s, i) => {
      if (typeof s === "string") {
        // Writers sometimes list node ids as steps; resolve those to names.
        const n = byId.get(s);
        return { key: `${i}`, title: n ? displayName(n) : s, nodeIds: n ? [n.id] : [] };
      }
      const ids = [s.node_id, ...(s.node_ids ?? [])].filter((x): x is string => !!x);
      const first = ids.map((id) => byId.get(id)).find(Boolean);
      return {
        key: s.id ?? `${i}`,
        title: s.title || s.label || (first ? displayName(first) : t("Step {n}", { n: i + 1 })),
        detail: s.summary || s.description,
        nodeIds: ids,
      };
    });
  }
  const ids = flow.node_ids?.length
    ? flow.node_ids
    : [flow.entry_node_id, ...(flow.sink_node_ids ?? [])].filter((x): x is string => !!x);
  return ids.map((id, i) => {
    const n = byId.get(id);
    return { key: `${i}-${id}`, title: n ? displayName(n) : id, nodeIds: [id] };
  });
}

function flowNodeIds(flow: CallGraphFeatureFlow): Set<string> {
  const s = new Set<string>(flow.node_ids ?? []);
  if (flow.entry_node_id) s.add(flow.entry_node_id);
  for (const id of flow.sink_node_ids ?? []) s.add(id);
  for (const st of flow.steps ?? []) {
    if (typeof st === "string") s.add(st);
    else {
      if (st.node_id) s.add(st.node_id);
      for (const id of st.node_ids ?? []) s.add(id);
    }
  }
  return s;
}

const FLOW_PALETTE = ["#6366f1", "#0ea5e9", "#10b981", "#f59e0b", "#ef4444", "#a855f7", "#14b8a6", "#ec4899"];

function flowColor(flow: CallGraphFeatureFlow, index: number): string {
  return behaviorMeta(flow.category)?.hex ?? FLOW_PALETTE[index % FLOW_PALETTE.length];
}

// ---------------------------------------------------------------------------
// Highlight model shared by both renderers: a traced path wins over a flow.
// ---------------------------------------------------------------------------

type Highlight = { kind: "flow" | "path"; nodes: Set<string>; edges: Set<string> };

function pathHighlight(paths: CallGraphPath[]): Highlight {
  const nodes = new Set<string>();
  const edges = new Set<string>();
  for (const p of paths) {
    p.node_ids.forEach((id, i) => {
      nodes.add(id);
      if (i > 0) edges.add(edgeKey(p.node_ids[i - 1], id));
    });
    for (const e of p.edges) edges.add(edgeKey(e.source, e.target));
  }
  return { kind: "path", nodes, edges };
}

// Fallback for servers without /paths: BFS shortest paths in the browser. Good
// enough for the payload we have; the server search also sees truncated nodes.
function localPaths(
  data: CallGraphData,
  layerOf: Map<string, CallGraphLayer>,
  mode: CallGraphPathMode,
  from: string | null,
  to: string | null,
  limit: number,
): CallGraphPath[] {
  const out = new Map<string, CallGraphEdge[]>();
  for (const e of data.edges) {
    const a = out.get(e.source);
    if (a) a.push(e);
    else out.set(e.source, [e]);
  }
  const bfs = (src: string) => {
    const parent = new Map<string, CallGraphEdge | null>([[src, null]]);
    const depth = new Map<string, number>([[src, 0]]);
    const queue = [src];
    for (let qi = 0; qi < queue.length; qi++) {
      const u = queue[qi];
      const d = depth.get(u) ?? 0;
      if (d >= PATH_MAX_DEPTH) continue;
      for (const e of out.get(u) ?? []) {
        if (parent.has(e.target)) continue;
        parent.set(e.target, e);
        depth.set(e.target, d + 1);
        queue.push(e.target);
      }
    }
    return parent;
  };
  const unwind = (parent: Map<string, CallGraphEdge | null>, goal: string): CallGraphPath => {
    const edges: CallGraphEdge[] = [];
    let cur = goal;
    for (let e = parent.get(cur); e; e = parent.get(cur)) {
      edges.unshift(e);
      cur = e.source;
    }
    return { node_ids: [cur, ...edges.map((e) => e.target)], edges, length: edges.length };
  };
  if (mode === "pair") {
    if (!from || !to) return [];
    const parent = bfs(from);
    return parent.has(to) && from !== to ? [unwind(parent, to)] : [];
  }
  const result: CallGraphPath[] = [];
  const entries = data.nodes.filter((n) => layerOf.get(n.id) === "entry");
  for (const entry of entries) {
    const parent = bfs(entry.id);
    for (const id of parent.keys()) {
      if (id === entry.id || layerOf.get(id) !== "sink") continue;
      result.push(unwind(parent, id));
      if (result.length >= limit) return result;
    }
  }
  return result;
}

// Fallback for servers without /report: same shape (Markdown + Mermaid) built locally.
function mermaidLabel(s: string): string {
  return s.replace(/["`<>{}|[\]]/g, " ").slice(0, 60);
}

function buildLocalReport(
  data: CallGraphData,
  layerOf: Map<string, CallGraphLayer>,
  flow: CallGraphFeatureFlow | null,
  title: string,
): CallGraphReport {
  const byId = new Map(data.nodes.map((n) => [n.id, n]));
  let scope: CallGraphNode[];
  if (flow) {
    const ids = flowNodeIds(flow);
    scope = data.nodes.filter((n) => ids.has(n.id));
  } else {
    // Whole-graph report: entries, sinks and hottest methods, capped for readability.
    scope = [...data.nodes]
      .sort((a, b) => {
        const rank = (n: CallGraphNode) => (layerOf.get(n.id) === "entry" || layerOf.get(n.id) === "sink" ? 1 : 0);
        return rank(b) - rank(a) || b.hit_count - a.hit_count;
      })
      .slice(0, 60);
  }
  const inScope = new Set(scope.map((n) => n.id));
  const mid = new Map(scope.map((n, i) => [n.id, `n${i}`]));
  const lines: string[] = [];
  lines.push(`# ${title}`, "");
  lines.push(`- target_id: \`${data.target_id}\``);
  lines.push(`- ${t("{n} methods", { n: data.nodes.length })} · ${t("{n} edges", { n: data.edges.length })}`);
  lines.push(`- ${t("{n} feature flows", { n: data.flows?.length ?? 0 })}`, "");
  const flows = flow ? [flow] : (data.flows ?? []);
  if (flows.length) {
    lines.push(`## ${t("Feature flows")}`, "");
    for (const f of flows) {
      lines.push(`### ${f.title}${f.category ? ` (${f.category})` : ""}`, "");
      if (f.summary) lines.push(f.summary, "");
      flowSteps(f, byId).forEach((s, i) => {
        lines.push(`${i + 1}. ${s.title}${s.detail ? ` — ${s.detail}` : ""}`);
      });
      lines.push("");
    }
  }
  lines.push(`## ${t("Call flowchart")}`, "", "```mermaid", "flowchart LR");
  for (const l of LAYER_ORDER) {
    const members = scope.filter((n) => layerOf.get(n.id) === l);
    if (!members.length) continue;
    lines.push(`  subgraph ${l}["${mermaidLabel(layerMeta(l).label)}"]`);
    for (const n of members) lines.push(`    ${mid.get(n.id)}["${mermaidLabel(displayName(n))}"]`);
    lines.push("  end");
  }
  for (const e of data.edges) {
    if (!inScope.has(e.source) || !inScope.has(e.target)) continue;
    lines.push(`  ${mid.get(e.source)} -->|${e.kind}| ${mid.get(e.target)}`);
  }
  lines.push("```", "");
  const sinks = scope.filter((n) => layerOf.get(n.id) === "sink");
  if (sinks.length) {
    lines.push(`## ${t("System behavior sinks")}`, "");
    for (const n of sinks) {
      const b = behaviorMeta(n.behavior);
      lines.push(`- **${displayName(n)}** \`${rawSignature(n)}\`${b ? ` — ${b.label}` : ""}`);
      for (const ev of asStringList(n.static_evidence).slice(0, 5)) lines.push(`  - \`${ev}\``);
    }
    lines.push("");
  }
  return {
    target_id: data.target_id,
    filename: `revlab-callgraph-${data.target_id}${flow ? `-${flow.id}` : ""}.md`,
    markdown: lines.join("\n"),
  };
}

// ---------------------------------------------------------------------------
// Layout: longest-path layering with cycle breaking + barycenter ordering, so
// entry points sit on the left and call depth grows to the right. Call graphs
// are full of recursion and callbacks, so back edges are detected by iterative
// DFS (no recursion: deep chains would blow the JS stack).
// ---------------------------------------------------------------------------

type LayoutEdge = { source: string; target: string };

function pushMap(m: Map<string, string[]>, k: string, v: string) {
  const a = m.get(k);
  if (a) a.push(v);
  else m.set(k, [v]);
}

function layeredLayout(
  ids: string[],
  edges: LayoutEdge[],
  rowHeight: number,
  entryIds: Set<string>,
): Map<string, { x: number; y: number }> {
  const idset = new Set(ids);
  const valid = edges.filter((e) => idset.has(e.source) && idset.has(e.target) && e.source !== e.target);
  const out = new Map<string, string[]>();
  for (const e of valid) pushMap(out, e.source, e.target);

  // Entry points first so their DFS trees define "forward" for the rest.
  const order = [...ids].sort((a, b) => Number(entryIds.has(b)) - Number(entryIds.has(a)));
  const state = new Map<string, 0 | 1 | 2>();
  const back = new Set<string>();
  for (const root of order) {
    if ((state.get(root) ?? 0) !== 0) continue;
    const stack: Array<{ u: string; i: number }> = [{ u: root, i: 0 }];
    state.set(root, 1);
    while (stack.length) {
      const top = stack[stack.length - 1];
      const nbrs = out.get(top.u) ?? [];
      if (top.i >= nbrs.length) {
        state.set(top.u, 2);
        stack.pop();
        continue;
      }
      const v = nbrs[top.i++];
      const s = state.get(v) ?? 0;
      if (s === 1) back.add(`${top.u}->${v}`);
      else if (s === 0) {
        state.set(v, 1);
        stack.push({ u: v, i: 0 });
      }
    }
  }

  const succ = new Map<string, string[]>();
  const indeg = new Map<string, number>(ids.map((id) => [id, 0]));
  for (const e of valid) {
    if (back.has(`${e.source}->${e.target}`)) continue;
    pushMap(succ, e.source, e.target);
    indeg.set(e.target, (indeg.get(e.target) ?? 0) + 1);
  }
  const layer = new Map<string, number>(ids.map((id) => [id, 0]));
  const queue = order.filter((id) => (indeg.get(id) ?? 0) === 0);
  for (let qi = 0; qi < queue.length; qi++) {
    const u = queue[qi];
    for (const v of succ.get(u) ?? []) {
      layer.set(v, Math.max(layer.get(v) ?? 0, (layer.get(u) ?? 0) + 1));
      const d = (indeg.get(v) ?? 0) - 1;
      indeg.set(v, d);
      if (d === 0) queue.push(v);
    }
  }

  const maxLayer = Math.max(0, ...layer.values());
  const columns: string[][] = Array.from({ length: maxLayer + 1 }, () => []);
  for (const id of order) columns[layer.get(id) ?? 0].push(id);

  const colOf = new Map<string, number>();
  columns.forEach((col, c) => {
    for (const id of col) colOf.set(id, c);
  });
  const neighbors = new Map<string, string[]>();
  for (const e of valid) {
    const a = colOf.get(e.source);
    const b = colOf.get(e.target);
    if (a === undefined || b === undefined || Math.abs(a - b) !== 1) continue;
    pushMap(neighbors, e.source, e.target);
    pushMap(neighbors, e.target, e.source);
  }
  const sweep = (dir: 1 | -1) => {
    const start = dir === 1 ? 1 : columns.length - 2;
    const end = dir === 1 ? columns.length : -1;
    for (let c = start; c !== end; c += dir) {
      const refIndex = new Map(columns[c - dir].map((id, i) => [id, i]));
      const scored = columns[c].map((id, i) => {
        const ns = (neighbors.get(id) ?? []).map((n) => refIndex.get(n)).filter((v): v is number => v !== undefined);
        return { id, i, bary: ns.length ? ns.reduce((a, b) => a + b, 0) / ns.length : i };
      });
      scored.sort((a, b) => a.bary - b.bary || a.i - b.i);
      columns[c] = scored.map((s) => s.id);
    }
  };
  for (let iter = 0; iter < 3; iter++) {
    sweep(1);
    sweep(-1);
  }

  const maxCount = Math.max(1, ...columns.map((c) => c.length));
  const mid = ((maxCount - 1) * rowHeight) / 2;
  const pos = new Map<string, { x: number; y: number }>();
  columns.forEach((col, c) => {
    const y0 = mid - ((col.length - 1) * rowHeight) / 2;
    col.forEach((id, i) => {
      pos.set(id, { x: c * COL_W, y: y0 + i * rowHeight });
    });
  });
  return pos;
}

type LaneBox = {
  id: string;
  index: number;
  lens: RevlabTopicLens;
  hasJvmNodes: boolean;
  x: number;
  width: number;
  height: number;
  count: number;
  highlightCount: number;
};

// Swimlanes keep the layered ordering inside each lane (call depth, then
// barycenter) so edges between neighbouring lanes still mostly run straight.
function laneLayout(
  methods: CallGraphNode[],
  edges: LayoutEdge[],
  swimlanes: string[],
  swimlaneOf: Map<string, string>,
  lens: RevlabTopicLens,
  lensHighlightedIds: Set<string>,
  showEmptyLanes = false,
  hasJvmNodes = true,
): { pos: Map<string, { x: number; y: number }>; lanes: LaneBox[] } {
  const orderedLanes = swimlanes.length > 0 ? swimlanes : (LAYER_ORDER as string[]);
  const fallbackLane = orderedLanes[1] ?? orderedLanes[0] ?? "app";
  const ids = methods.map((m) => m.id);
  const firstLane = orderedLanes[0];
  const entries = new Set(methods.filter((m) => (swimlaneOf.get(m.id) ?? fallbackLane) === firstLane).map((m) => m.id));
  const depth = layeredLayout(ids, edges, LANE_ROW_H, entries);
  const groups = new Map<string, string[]>(orderedLanes.map((l) => [l, []]));
  for (const m of methods) {
    const lane = swimlaneOf.get(m.id);
    const target = lane && groups.has(lane) ? lane : fallbackLane;
    groups.get(target)?.push(m.id);
  }
  const nonEmptyLanes = orderedLanes.filter((l) => (groups.get(l)?.length ?? 0) > 0);
  const visibleLanes = showEmptyLanes || nonEmptyLanes.length === 0 ? orderedLanes : nonEmptyLanes;
  const maxRows = Math.max(1, ...visibleLanes.map((l) => Math.min(groups.get(l)?.length ?? 0, LANE_MAX_ROWS)));
  const height = LANE_HEADER + LANE_PAD * 2 + maxRows * LANE_ROW_H - (LANE_ROW_H - 84);
  const pos = new Map<string, { x: number; y: number }>();
  const lanes: LaneBox[] = [];
  let x = 0;
  visibleLanes.forEach((l, idx) => {
    const members = groups.get(l) ?? [];
    members.sort((a, b) => {
      if (lens !== "feature-trace" && lensHighlightedIds.size > 0) {
        const ha = lensHighlightedIds.has(a) ? 1 : 0;
        const hb = lensHighlightedIds.has(b) ? 1 : 0;
        if (ha !== hb) return hb - ha;
      }
      const pa = depth.get(a) ?? { x: 0, y: 0 };
      const pb = depth.get(b) ?? { x: 0, y: 0 };
      return pa.x - pb.x || pa.y - pb.y;
    });
    const cols = Math.max(1, Math.ceil(members.length / LANE_MAX_ROWS));
    const width = LANE_PAD * 2 + cols * NODE_W + (cols - 1) * LANE_COL_GAP;
    let highlightCount = 0;
    members.forEach((id, i) => {
      if (lensHighlightedIds.has(id)) highlightCount++;
      const col = Math.floor(i / LANE_MAX_ROWS);
      const row = i % LANE_MAX_ROWS;
      pos.set(id, { x: x + LANE_PAD + col * (NODE_W + LANE_COL_GAP), y: LANE_HEADER + LANE_PAD + row * LANE_ROW_H });
    });
    lanes.push({ id: l, index: idx + 1, lens, hasJvmNodes, x, width, height, count: members.length, highlightCount });
    x += width + LANE_GAP;
  });
  return { pos, lanes };
}

// ---------------------------------------------------------------------------
// View model: filtering + optional package clustering, shared by both renderers.
// ---------------------------------------------------------------------------

type ClusterInfo = {
  id: string;
  pkg: string;
  size: number;
  hits: number;
  dynamicMembers: number;
  jniMembers: number;
  lensHitCount: number;
  researchHitCount: number;
  diffHitCount: number;
  langs: CallGraphLang[];
};

type ViewEdge = {
  id: string;
  source: string;
  target: string;
  kind: CallGraphEdgeKind;
  hit_count: number;
  is_jni: boolean;
  /** Number of raw edges folded into this one (cluster mode). */
  weight: number;
};

type ViewModel = {
  methods: CallGraphNode[];
  clusters: ClusterInfo[];
  edges: ViewEdge[];
  matched: Set<string>;
};

const clusterId = (pkg: string) => `cluster:${pkg}`;

// Stronger kinds win when several raw edges fold into one cluster edge.
const KIND_RANK: Record<CallGraphEdgeKind, number> = {
  jni: 9,
  hook: 8,
  syscall: 8,
  network: 7,
  mem_rw: 7,
  ipc: 7,
  dynamic: 6,
  data_flow: 5,
  vm_handler: 4,
  deobf_recovered: 4,
  reflect: 3,
  objc_msg: 2,
  static: 1,
  xref: 0,
};

const NOISE_ORIGINS = new Set(["system_lib", "compiler_stub", "third_party_sdk"]);

function isNoiseNode(n: CallGraphNode): boolean {
  const origin = n.origin?.trim().toLowerCase();
  if (!origin || !NOISE_ORIGINS.has(origin)) return false;
  // Preserve boundary sinks, entries, bridges, and nodes carrying explicit behaviors.
  if (n.layer === "sink" || n.is_entry || n.is_jni_bridge || n.behavior?.trim()) return false;
  return true;
}

function buildViewModel(
  data: CallGraphData,
  opts: {
    search: string;
    language: CallGraphLang | "all";
    dynamicOnly: boolean;
    hideNoise?: boolean;
    clustered: boolean;
    expanded: Set<string>;
    /** "Only this flow / path": drop every node outside the highlight. */
    restrictTo?: Set<string>;
    lensHighlightedIds?: Set<string>;
    researchMatchedIds?: Set<string>;
    diffHitIds?: Set<string>;
  },
): ViewModel {
  const q = opts.search.trim().toLowerCase();
  let nodes = data.nodes;
  if (opts.restrictTo) {
    const keep = opts.restrictTo;
    nodes = nodes.filter((n) => keep.has(n.id));
  }
  if (opts.hideNoise) {
    nodes = nodes.filter((n) => !isNoiseNode(n));
  }
  if (opts.language !== "all") nodes = nodes.filter((n) => n.language === opts.language);
  if (opts.dynamicOnly) nodes = nodes.filter((n) => n.hit_count > 0);
  let allowed = new Set(nodes.map((n) => n.id));
  let edges = data.edges.filter((e) => allowed.has(e.source) && allowed.has(e.target));
  if (opts.dynamicOnly) edges = edges.filter((e) => isHitEdge(e) || isJniEdge(e));

  const matched = new Set<string>();
  if (q) {
    for (const n of nodes) if (matchesSearch(n, q)) matched.add(n.id);
    // Keep direct callers/callees so a match is shown in context, not in isolation.
    const keep = new Set(matched);
    for (const e of edges) {
      if (matched.has(e.source)) keep.add(e.target);
      if (matched.has(e.target)) keep.add(e.source);
    }
    nodes = nodes.filter((n) => keep.has(n.id));
    allowed = keep;
    edges = edges.filter((e) => allowed.has(e.source) && allowed.has(e.target));
  }

  if (!opts.clustered) {
    return {
      methods: nodes,
      clusters: [],
      edges: edges.map((e) => ({
        id: e.id,
        source: e.source,
        target: e.target,
        kind: e.kind,
        hit_count: e.hit_count,
        is_jni: isJniEdge(e),
        weight: 1,
      })),
      matched,
    };
  }

  const pkgOf = new Map<string, string>();
  const byPkg = new Map<string, CallGraphNode[]>();
  for (const n of nodes) {
    const pkg = packageOf(n);
    pkgOf.set(n.id, pkg);
    const list = byPkg.get(pkg);
    if (list) list.push(n);
    else byPkg.set(pkg, [n]);
  }
  const methods: CallGraphNode[] = [];
  const clusters: ClusterInfo[] = [];
  // A package with a single method gains nothing from a cluster box.
  const collapsedPkgs = new Set<string>();
  for (const [pkg, members] of byPkg) {
    if (opts.expanded.has(pkg) || members.length === 1) {
      methods.push(...members);
      continue;
    }
    collapsedPkgs.add(pkg);
    clusters.push({
      id: clusterId(pkg),
      pkg,
      size: members.length,
      hits: members.reduce((a, m) => a + m.hit_count, 0),
      dynamicMembers: members.filter((m) => m.hit_count > 0).length,
      jniMembers: members.filter((m) => m.is_jni_bridge).length,
      lensHitCount: opts.lensHighlightedIds ? members.filter((m) => opts.lensHighlightedIds?.has(m.id)).length : 0,
      researchHitCount: opts.researchMatchedIds ? members.filter((m) => opts.researchMatchedIds?.has(m.id)).length : 0,
      diffHitCount: opts.diffHitIds ? members.filter((m) => opts.diffHitIds?.has(m.id)).length : 0,
      langs: [...new Set(members.map((m) => m.language))],
    });
  }
  const endpoint = (id: string) => {
    const pkg = pkgOf.get(id);
    return pkg && collapsedPkgs.has(pkg) ? clusterId(pkg) : id;
  };
  const folded = new Map<string, ViewEdge>();
  for (const e of edges) {
    const source = endpoint(e.source);
    const target = endpoint(e.target);
    if (source === target) continue;
    const key = edgeKey(source, target);
    const prev = folded.get(key);
    if (!prev) {
      folded.set(key, {
        id: key,
        source,
        target,
        kind: e.kind,
        hit_count: e.hit_count,
        is_jni: isJniEdge(e),
        weight: 1,
      });
    } else {
      prev.hit_count += e.hit_count;
      prev.weight += 1;
      prev.is_jni ||= isJniEdge(e);
      if ((KIND_RANK[e.kind] ?? 0) > (KIND_RANK[prev.kind] ?? 0)) prev.kind = e.kind;
    }
  }
  return { methods, clusters, edges: [...folded.values()], matched };
}

// ---------------------------------------------------------------------------
// React Flow renderer
// ---------------------------------------------------------------------------

type Anchor = "A" | "B";

type MethodNodeData = {
  node: CallGraphNode;
  dimmed: boolean;
  lensDimmed: boolean;
  lensAccent: RevlabTopicLens | null;
  diffStatus: "added" | "changed" | "migrated" | null;
  diffDimmed: boolean;
  researchLineTitle: string | null;
  matched: boolean;
  highlight: Highlight["kind"] | null;
  anchor: Anchor | null;
};
type ClusterNodeData = {
  cluster: ClusterInfo;
  dimmed: boolean;
  lensDimmed: boolean;
  topicLens: RevlabTopicLens;
};
type LaneNodeData = { lane: LaneBox };
type MethodRFNode = RFNode<MethodNodeData, "method">;
type ClusterRFNode = RFNode<ClusterNodeData, "cluster">;
type LaneRFNode = RFNode<LaneNodeData, "lane">;
type CallRFNode = MethodRFNode | ClusterRFNode | LaneRFNode;
type HitEdgeData = {
  hits: number;
  weight: number;
  tone: EdgeTone;
  stroke: string;
  kindLabel?: string;
  dimmed: boolean;
};
type HitRFEdge = RFEdge<HitEdgeData, "hit">;

const handleClass =
  "!size-2 !border-2 !border-neutral-300 !bg-white opacity-0 transition-opacity group-hover:opacity-100 dark:!border-neutral-600 dark:!bg-neutral-800";

function AnchorBadge({ anchor, className }: { anchor: Anchor; className?: string }) {
  return (
    <span
      className={cn(
        "inline-flex size-5 items-center justify-center rounded-full font-bold font-mono text-[10px] text-white shadow ring-2 ring-white dark:ring-neutral-900",
        anchor === "A" ? "bg-blue-600" : "bg-rose-600",
        className,
      )}
    >
      {anchor}
    </span>
  );
}

function BehaviorBadge({ behavior, compact }: { behavior?: string; compact?: boolean }) {
  const b = behaviorMeta(behavior);
  if (!b) return null;
  const Icon = b.icon;
  return (
    <span
      className={cn(
        "inline-flex shrink-0 items-center gap-0.5 rounded border px-1 py-px font-semibold text-[9.5px] leading-none",
        b.chip,
      )}
      title={b.label}
    >
      <Icon className="size-2.5" />
      {!compact && b.label}
    </span>
  );
}

function MethodNode({ data, selected }: NodeProps<MethodRFNode>) {
  const isZh = locale === "zh-CN";
  const n = data.node;
  const meta = langMeta(n.language);
  const b = behaviorMeta(n.behavior);
  const hit = n.hit_count > 0;
  const named = !!n.semantic_name?.trim();
  const lensRing = data.lensAccent ? LENS_ACCENT[data.lensAccent].ring : "";
  const ring = selected
    ? "border-blue-500"
    : data.diffStatus === "added"
      ? "border-emerald-500 shadow-md shadow-emerald-500/20"
      : data.diffStatus === "migrated"
        ? "border-sky-500 shadow-md shadow-sky-500/20"
        : data.diffStatus === "changed"
          ? "border-amber-500 shadow-md shadow-amber-500/20"
          : data.highlight === "path"
            ? "border-amber-400"
            : data.highlight === "flow"
              ? "border-indigo-400"
              : lensRing
                ? lensRing
                : data.researchLineTitle
                  ? "border-indigo-500/80 shadow-sm shadow-indigo-500/15"
                  : data.matched
                    ? "border-amber-400/70"
                    : "border-transparent";
  return (
    <div
      data-lens-highlight={data.lensAccent ? "true" : "false"}
      data-research-match={data.researchLineTitle ? "true" : "false"}
      data-diff-status={data.diffStatus ?? "none"}
      className={cn(
        "group relative cursor-pointer rounded-xl border-2 transition-[opacity,border-color]",
        ring,
        data.dimmed ? "opacity-20" : data.diffDimmed || data.lensDimmed ? "opacity-35 hover:opacity-90" : "opacity-100",
      )}
      style={{ width: NODE_W }}
    >
      {data.anchor && <AnchorBadge anchor={data.anchor} className="absolute -top-2.5 -left-2.5 z-10" />}
      {data.diffStatus && (
        <span
          className={cn(
            "absolute -top-2.5 left-1/2 z-10 -translate-x-1/2 whitespace-nowrap rounded-full px-1.5 py-px font-semibold text-[9.5px] text-white shadow ring-2 ring-white dark:ring-neutral-900",
            data.diffStatus === "added"
              ? "bg-emerald-600"
              : data.diffStatus === "migrated"
                ? "bg-sky-600"
                : "bg-amber-600",
          )}
        >
          {data.diffStatus === "added"
            ? isZh
              ? "+ 新增"
              : "+ Added"
            : data.diffStatus === "migrated"
              ? isZh
                ? "⇄ 迁移"
                : "⇄ Migrated"
              : isZh
                ? "~ 变更"
                : "~ Changed"}
        </span>
      )}
      {data.researchLineTitle && (
        <span
          className="absolute -top-2 -right-2 z-10 inline-flex size-5 items-center justify-center rounded-full bg-indigo-600 text-white shadow ring-2 ring-white dark:bg-indigo-500 dark:ring-neutral-900"
          title={t("Linked to current research line: {title}", { title: data.researchLineTitle })}
          role="img"
          aria-label={t("Linked to current research line: {title}", { title: data.researchLineTitle })}
        >
          <GitBranchIcon className="size-3" />
        </span>
      )}
      <div
        className={cn(
          "relative overflow-hidden rounded-[10px] border bg-white shadow-sm transition-shadow hover:shadow-md dark:bg-neutral-900",
          data.diffStatus === "added"
            ? "border-emerald-500/60 dark:border-emerald-400/50"
            : data.diffStatus === "migrated"
              ? "border-sky-500/60 dark:border-sky-400/50"
              : data.diffStatus === "changed"
                ? "border-amber-500/60 dark:border-amber-400/50"
                : hit
                  ? "border-emerald-500/50 dark:border-emerald-400/40"
                  : "border-black/[0.08] dark:border-white/10",
          (data.highlight || data.lensAccent || data.diffStatus) && "shadow-md",
        )}
      >
        <span className="absolute inset-y-0 left-0 w-1" style={{ backgroundColor: b?.hex ?? meta.hex }} />
        <Handle type="target" position={Position.Left} className={handleClass} />
        <div className="flex items-center gap-1 pt-1.5 pr-2 pl-3">
          <span
            className={cn("shrink-0 rounded border px-1 py-px font-bold font-mono text-[9px] leading-none", meta.chip)}
            title={meta.label}
          >
            {meta.short}
          </span>
          <BehaviorBadge behavior={n.behavior} />
          {n.is_entry && <FlagIcon className="size-3 shrink-0 text-blue-500" aria-label={t("Entry point")} />}
          {n.is_jni_bridge && (
            <span className="shrink-0 rounded bg-fuchsia-500/15 px-1 font-bold font-mono text-[9px] text-fuchsia-700 dark:text-fuchsia-300">
              JNI
            </span>
          )}
          {n.is_obfuscated && <EyeOffIcon className="size-3 shrink-0 text-amber-500" aria-label={t("Obfuscated")} />}
          <span className="grow" />
          {n.process_zone && (
            <span
              className="max-w-[72px] shrink truncate rounded border border-dashed px-1 font-mono text-[9px] text-muted-foreground leading-[14px]"
              title={t("Process zone: {zone}", { zone: n.process_zone })}
            >
              {n.process_zone}
            </span>
          )}
          {hit && (
            <span
              className="inline-flex shrink-0 items-center gap-0.5 rounded-md bg-emerald-500/15 px-1 py-0.5 font-mono font-semibold text-[10px] text-emerald-700 tabular-nums leading-none dark:text-emerald-300"
              title={t("{n} runtime hits", { n: n.hit_count })}
            >
              <ZapIcon className="size-2.5" />×{formatCount(n.hit_count)}
            </span>
          )}
        </div>
        <div
          className={cn(
            "truncate pt-1 pr-2 pl-3 font-semibold text-[13px] text-neutral-900 leading-tight dark:text-neutral-50",
            !named && "font-mono text-[12px]",
          )}
          title={n.summary || displayName(n)}
        >
          {displayName(n)}
        </div>
        <div
          className="truncate pt-0.5 pr-2 pb-2 pl-3 font-mono text-[10.5px] text-neutral-500 dark:text-neutral-400"
          title={rawSignature(n)}
        >
          {rawSignature(n)}
        </div>
        <Handle type="source" position={Position.Right} className={handleClass} />
      </div>
    </div>
  );
}

function ClusterNode({ data, selected }: NodeProps<ClusterRFNode>) {
  const isZh = locale === "zh-CN";
  const c = data.cluster;
  const hasLensHits = c.lensHitCount > 0 && data.topicLens !== "feature-trace";
  const hasResearchHits = c.researchHitCount > 0;
  const hasDiffHits = c.diffHitCount > 0;
  const ring = selected
    ? "border-blue-500"
    : hasDiffHits
      ? "border-amber-500/80 shadow-sm shadow-amber-500/15"
      : hasLensHits
        ? LENS_ACCENT[data.topicLens].ring
        : hasResearchHits
          ? "border-indigo-500/75 shadow-sm shadow-indigo-500/15"
          : "border-transparent";
  return (
    <div
      data-cluster-lens-hits={c.lensHitCount}
      data-cluster-research-hits={c.researchHitCount}
      className={cn(
        "group cursor-pointer rounded-xl border-2 transition-opacity",
        ring,
        data.dimmed ? "opacity-25" : data.lensDimmed ? "opacity-45 hover:opacity-95" : "opacity-100",
      )}
      style={{ width: NODE_W }}
      title={t("Click to expand {pkg}", { pkg: c.pkg })}
    >
      <div className="relative rounded-[10px] border border-neutral-400/70 border-dashed bg-neutral-50 p-2.5 shadow-sm dark:border-neutral-600 dark:bg-neutral-900/80">
        <Handle type="target" position={Position.Left} className={handleClass} />
        <div className="flex items-center gap-1.5">
          <BoxesIcon className="size-3.5 shrink-0 text-neutral-500" />
          <span className="min-w-0 grow truncate font-mono font-semibold text-[12px]" title={c.pkg}>
            {c.pkg}
          </span>
          <span className="shrink-0 font-mono text-[10px] text-muted-foreground tabular-nums">{c.size}</span>
        </div>
        <div className="mt-1.5 flex flex-wrap items-center gap-1">
          {c.langs.map((l) => (
            <span key={l} className={cn("rounded border px-1 font-bold font-mono text-[9px]", langMeta(l).chip)}>
              {langMeta(l).short}
            </span>
          ))}
          {c.dynamicMembers > 0 && (
            <span className="inline-flex items-center gap-0.5 rounded bg-emerald-500/15 px-1 font-mono font-semibold text-[10px] text-emerald-700 dark:text-emerald-300">
              <ZapIcon className="size-2.5" />
              {c.dynamicMembers}/{c.size} · {formatCount(c.hits)}
            </span>
          )}
          {c.jniMembers > 0 && (
            <span className="rounded bg-fuchsia-500/15 px-1 font-bold font-mono text-[9px] text-fuchsia-700 dark:text-fuchsia-300">
              JNI×{c.jniMembers}
            </span>
          )}
          {hasLensHits && (
            <span
              className={cn(
                "inline-flex items-center gap-0.5 rounded border px-1 font-mono font-semibold text-[9.5px]",
                LENS_ACCENT[data.topicLens].chip,
              )}
              title={`${topicLensLabel(data.topicLens)}: ${c.lensHitCount}`}
            >
              <span className={cn("size-1.5 rounded-full", LENS_ACCENT[data.topicLens].dot)} />
              {isZh ? "核心" : "Core"}×{c.lensHitCount}
            </span>
          )}
          {hasResearchHits && (
            <span
              className="inline-flex items-center gap-0.5 rounded border border-indigo-500/35 bg-indigo-500/10 px-1 font-mono font-semibold text-[9.5px] text-indigo-700 dark:text-indigo-300"
              title={
                isZh ? `研究线命中 ${c.researchHitCount} 个折叠节点` : `${c.researchHitCount} research-matched members`
              }
            >
              <GitBranchIcon className="size-2.5" />×{c.researchHitCount}
            </span>
          )}
          {hasDiffHits && (
            <span className="inline-flex items-center gap-0.5 rounded border border-amber-500/40 bg-amber-500/15 px-1 font-mono font-semibold text-[9.5px] text-amber-700 dark:text-amber-300">
              Diff×{c.diffHitCount}
            </span>
          )}
        </div>
        <Handle type="source" position={Position.Right} className={handleClass} />
      </div>
    </div>
  );
}

function LaneNode({ data }: NodeProps<LaneRFNode>) {
  const { lane } = data;
  const m = swimlaneMeta(lane.id, lane.lens, lane.hasJvmNodes);
  const Icon = m.icon;
  const showHighlightSplit = lane.lens !== "feature-trace" && lane.count > 0;
  return (
    <div
      data-testid="graph-lane"
      data-lane-id={lane.id}
      data-lane-label={m.label}
      data-lens={lane.lens}
      className={cn("rounded-2xl border border-black/[0.06] dark:border-white/[0.07]", m.tint)}
      style={{ width: lane.width, height: lane.height }}
    >
      <div
        className="flex items-center gap-2 border-black/[0.05] border-b px-4 dark:border-white/[0.06]"
        style={{ height: LANE_HEADER }}
      >
        <span
          className="inline-flex size-6 items-center justify-center rounded-lg font-bold font-mono text-[11px] text-white"
          style={{ backgroundColor: m.hex }}
        >
          {lane.index}
        </span>
        <Icon className="size-4" />
        <div className="min-w-0">
          <div className="truncate font-semibold text-[14px] text-neutral-800 leading-tight dark:text-neutral-100">
            {m.label}
          </div>
          <div className="font-mono text-[10px] text-neutral-500 uppercase tracking-wider">{m.hint}</div>
        </div>
        <span
          className="ml-auto rounded-full px-2 py-0.5 font-mono font-semibold text-[11px] tabular-nums"
          style={{ backgroundColor: `${m.hex}1f`, color: m.hex }}
          title={
            showHighlightSplit
              ? t("{core} lens core / {total} total", { core: lane.highlightCount, total: lane.count })
              : undefined
          }
        >
          {showHighlightSplit ? `${lane.highlightCount}/${lane.count}` : lane.count}
        </span>
      </div>
    </div>
  );
}

function HitEdge({
  id,
  sourceX,
  sourceY,
  targetX,
  targetY,
  sourcePosition,
  targetPosition,
  style,
  markerEnd,
  data,
}: EdgeProps<HitRFEdge>) {
  const [path, labelX, labelY] = getBezierPath({ sourceX, sourceY, targetX, targetY, sourcePosition, targetPosition });
  const hits = data?.hits ?? 0;
  const label = hits > 0 ? `×${formatCount(hits)}` : data?.kindLabel;
  return (
    <>
      <BaseEdge id={id} path={path} style={style} markerEnd={markerEnd} />
      {label && !data?.dimmed && (
        <EdgeLabelRenderer>
          <div
            className={cn(
              "nodrag nopan pointer-events-none absolute rounded-full border bg-white px-1.5 py-px font-mono font-semibold text-[10px] tabular-nums shadow-sm dark:bg-neutral-950",
            )}
            style={{
              transform: `translate(-50%, -50%) translate(${labelX}px, ${labelY}px)`,
              color: data?.stroke,
              borderColor: `${data?.stroke ?? "#94a3b8"}66`,
            }}
          >
            {hits > 0 && data?.kindLabel ? `${data.kindLabel} ${label}` : label}
          </div>
        </EdgeLabelRenderer>
      )}
    </>
  );
}

const nodeTypes = { method: MethodNode, cluster: ClusterNode, lane: LaneNode };
const edgeTypes = { hit: HitEdge };

type CenterRequest = { id: string; lane?: boolean; seq: number };

function FlowCanvas({
  view,
  layout,
  topicLens,
  activeSwimlanes,
  swimlaneOf,
  showEmptyLanes,
  hasJvmNodes,
  lensHighlightedIds,
  diffAddedIds,
  diffChangedIds,
  diffMigratedIds,
  diffActive,
  researchMatchedIds,
  activeLineTitle,
  lensHighlightOnly,
  onToggleLensHighlightOnly,
  researchMatchedOnly,
  onToggleResearchMatchedOnly,
  scopeTaskId,
  taskScopeMeta,
  onClearScopeTask,
  protectionSummary,
  activeProtectionCategory,
  onToggleProtectionCategory,
  selectedId,
  highlight,
  anchors,
  centerRequest,
  fitViewSeq,
  onSelectMethod,
  onToggleCluster,
}: {
  view: ViewModel;
  layout: "layered" | "lanes";
  topicLens: RevlabTopicLens;
  activeSwimlanes: string[];
  swimlaneOf: Map<string, string>;
  showEmptyLanes: boolean;
  hasJvmNodes: boolean;
  lensHighlightedIds: Set<string>;
  diffAddedIds: Set<string>;
  diffChangedIds: Set<string>;
  diffMigratedIds: Set<string>;
  diffActive: boolean;
  researchMatchedIds: Set<string>;
  activeLineTitle: string | null;
  lensHighlightOnly: boolean;
  onToggleLensHighlightOnly: () => void;
  researchMatchedOnly: boolean;
  onToggleResearchMatchedOnly: () => void;
  scopeTaskId?: number | null;
  taskScopeMeta?: RevlabSubgraphScopeMeta;
  onClearScopeTask?: () => void;
  protectionSummary?: RevlabProtectionPostureSummary | null;
  activeProtectionCategory: string | null;
  onToggleProtectionCategory: (category: string) => void;
  selectedId: string | null;
  highlight: Highlight | null;
  anchors: { a: string | null; b: string | null };
  centerRequest: CenterRequest | null;
  fitViewSeq?: number;
  onSelectMethod: (id: string | null) => void;
  onToggleCluster: (pkg: string) => void;
}) {
  const isZh = locale === "zh-CN";
  const [rfNodes, setRfNodes, onNodesChange] = useNodesState<CallRFNode>([]);
  const [rfEdges, setRfEdges, onEdgesChange] = useEdgesState<HitRFEdge>([]);
  const { fitView, fitBounds, getNode, setCenter } = useReactFlow<CallRFNode, HitRFEdge>();
  const lastCenteredSeqRef = React.useRef(0);
  const centerRequestRef = React.useRef(centerRequest);
  centerRequestRef.current = centerRequest;

  // Neighborhood of the selection: everything else is dimmed (unless a flow/path owns the dimming).
  const focus = React.useMemo(() => {
    if (!selectedId) return null;
    const s = new Set([selectedId]);
    for (const e of view.edges) {
      if (e.source === selectedId) s.add(e.target);
      if (e.target === selectedId) s.add(e.source);
    }
    return s;
  }, [selectedId, view.edges]);

  const geometry = React.useMemo(() => {
    if (layout === "lanes") {
      return laneLayout(
        view.methods,
        view.edges,
        activeSwimlanes,
        swimlaneOf,
        topicLens,
        lensHighlightedIds,
        showEmptyLanes,
        hasJvmNodes,
      );
    }
    const ids = [...view.methods.map((m) => m.id), ...view.clusters.map((c) => c.id)];
    const entries = new Set(view.methods.filter((m) => m.is_entry).map((m) => m.id));
    return {
      pos: layeredLayout(ids, view.edges, view.clusters.length ? CLUSTER_ROW_H : ROW_H, entries),
      lanes: [] as LaneBox[],
    };
  }, [view, layout, activeSwimlanes, swimlaneOf, topicLens, lensHighlightedIds, showEmptyLanes, hasJvmNodes]);

  const lensActive = topicLens !== "feature-trace" && lensHighlightedIds.size > 0;

  // Re-layout only when the view or lens swimlanes change; selection changes restyle in place so
  // nodes the operator dragged stay where they put them.
  React.useEffect(() => {
    const { pos, lanes } = geometry;
    const nodes: CallRFNode[] = [
      ...lanes.map(
        (lane): LaneRFNode => ({
          id: `lane:${lane.lens}:${lane.id}`,
          type: "lane",
          position: { x: lane.x, y: 0 },
          data: { lane },
          draggable: false,
          selectable: false,
          focusable: false,
          zIndex: -1,
          // Lanes are scenery: clicks and drags fall through to the pane.
          style: { pointerEvents: "none" },
        }),
      ),
      ...view.methods.map((m): MethodRFNode => {
        const isLensCore = lensActive && lensHighlightedIds.has(m.id);
        const diffStatus: "added" | "changed" | "migrated" | null = diffActive
          ? diffAddedIds.has(m.id)
            ? "added"
            : diffMigratedIds.has(m.id)
              ? "migrated"
              : diffChangedIds.has(m.id)
                ? "changed"
                : null
          : null;
        return {
          id: m.id,
          type: "method",
          position: pos.get(m.id) ?? { x: 0, y: 0 },
          data: {
            node: m,
            dimmed: false,
            lensDimmed: lensActive && !isLensCore,
            lensAccent: isLensCore ? topicLens : null,
            diffStatus,
            diffDimmed: diffActive && !diffStatus,
            researchLineTitle: activeLineTitle && researchMatchedIds.has(m.id) ? activeLineTitle : null,
            matched: view.matched.has(m.id),
            highlight: null,
            anchor: null,
          },
        };
      }),
      ...view.clusters.map(
        (c): ClusterRFNode => ({
          id: c.id,
          type: "cluster",
          position: pos.get(c.id) ?? { x: 0, y: 0 },
          data: {
            cluster: c,
            dimmed: false,
            lensDimmed: lensActive && c.lensHitCount === 0,
            topicLens,
          },
        }),
      ),
    ];
    setRfNodes(nodes);
    const pendingCenter = centerRequestRef.current;
    const pendingPos =
      pendingCenter && !pendingCenter.lane && pendingCenter.seq !== lastCenteredSeqRef.current
        ? pos.get(pendingCenter.id)
        : undefined;
    const raf = requestAnimationFrame(() => {
      if (pendingCenter && pendingPos) {
        lastCenteredSeqRef.current = pendingCenter.seq;
        void setCenter(pendingPos.x + NODE_W / 2, pendingPos.y + 40, { zoom: 1.1, duration: 350 });
      } else {
        void fitView({ padding: 0.12, duration: 250 });
      }
    });
    return () => cancelAnimationFrame(raf);
  }, [
    view,
    geometry,
    lensActive,
    topicLens,
    lensHighlightedIds,
    diffActive,
    diffAddedIds,
    diffChangedIds,
    diffMigratedIds,
    researchMatchedIds,
    activeLineTitle,
    setRfNodes,
    fitView,
    setCenter,
  ]);

  React.useEffect(() => {
    setRfNodes((prev) =>
      prev.map((n) => {
        if (n.type === "lane") return n;
        const dimmed = highlight ? !highlight.nodes.has(n.id) : !!focus && !focus.has(n.id);
        const selected = n.id === selectedId;
        if (n.type === "cluster") {
          const clusterLensDimmed = lensActive && n.data.cluster.lensHitCount === 0 && !selected;
          if (
            n.data.dimmed === dimmed &&
            n.data.lensDimmed === clusterLensDimmed &&
            n.data.topicLens === topicLens &&
            !!n.selected === selected
          )
            return n;
          return {
            ...n,
            selected,
            data: { ...n.data, dimmed, lensDimmed: clusterLensDimmed, topicLens },
          };
        }
        const hl = highlight?.nodes.has(n.id) ? highlight.kind : null;
        const anchor: Anchor | null = n.id === anchors.a ? "A" : n.id === anchors.b ? "B" : null;
        const isLensCore = lensActive && lensHighlightedIds.has(n.id);
        const lensAccent = isLensCore ? topicLens : null;
        const lensDimmed = lensActive && !isLensCore && !selected && !hl;
        const diffStatus: "added" | "changed" | "migrated" | null = diffActive
          ? diffAddedIds.has(n.id)
            ? "added"
            : diffMigratedIds.has(n.id)
              ? "migrated"
              : diffChangedIds.has(n.id)
                ? "changed"
                : null
          : null;
        const diffDimmed = diffActive && !diffStatus && !selected && !hl;
        const researchLineTitle = activeLineTitle && researchMatchedIds.has(n.id) ? activeLineTitle : null;
        if (
          n.data.dimmed === dimmed &&
          n.data.lensDimmed === lensDimmed &&
          n.data.lensAccent === lensAccent &&
          n.data.diffStatus === diffStatus &&
          n.data.diffDimmed === diffDimmed &&
          n.data.researchLineTitle === researchLineTitle &&
          !!n.selected === selected &&
          n.data.highlight === hl &&
          n.data.anchor === anchor
        )
          return n;
        return {
          ...n,
          selected,
          data: {
            ...n.data,
            dimmed,
            lensDimmed,
            lensAccent,
            diffStatus,
            diffDimmed,
            researchLineTitle,
            highlight: hl,
            anchor,
          },
        };
      }),
    );
  }, [
    focus,
    selectedId,
    highlight,
    anchors.a,
    anchors.b,
    lensActive,
    topicLens,
    lensHighlightedIds,
    diffActive,
    diffAddedIds,
    diffChangedIds,
    diffMigratedIds,
    researchMatchedIds,
    activeLineTitle,
    setRfNodes,
  ]);

  React.useEffect(() => {
    // Animated dashes cost a repaint per frame per edge; keep them for small graphs.
    const animate = view.edges.length <= 160;
    const showKind = view.edges.length <= 150;
    setRfEdges(
      view.edges.map((e): HitRFEdge => {
        const v = edgeVisual(e);
        const onHl = !!highlight?.edges.has(edgeKey(e.source, e.target));
        const baseDimmed = highlight ? !onHl : !!selectedId && e.source !== selectedId && e.target !== selectedId;
        const srcLensCore = lensActive && lensHighlightedIds.has(e.source);
        const dstLensCore = lensActive && lensHighlightedIds.has(e.target);
        const lensEdgeDimmed = lensActive && !highlight && !selectedId && !srcLensCore && !dstLensCore;
        const lensEdgeCore = lensActive && !highlight && !selectedId && srcLensCore && dstLensCore;
        const srcDiff =
          diffActive && (diffAddedIds.has(e.source) || diffChangedIds.has(e.source) || diffMigratedIds.has(e.source));
        const dstDiff =
          diffActive && (diffAddedIds.has(e.target) || diffChangedIds.has(e.target) || diffMigratedIds.has(e.target));
        const diffEdgeDimmed = diffActive && !highlight && !selectedId && !srcDiff && !dstDiff;
        const dimmed = baseDimmed || lensEdgeDimmed || diffEdgeDimmed;
        const stroke = onHl && highlight ? HL_HEX[highlight.kind] : v.stroke;
        const kindLabel =
          showKind && (v.tone === "semantic" || e.kind === "reflect" || e.kind === "vm_handler")
            ? edgeKindLabel(e.kind)
            : undefined;
        return {
          id: e.id,
          source: e.source,
          target: e.target,
          type: "hit",
          animated: animate && !dimmed && (onHl || (v.tone === "jni" && e.hit_count > 0)),
          data: { hits: e.hit_count, weight: e.weight, tone: v.tone, stroke, kindLabel, dimmed },
          style: {
            stroke,
            strokeWidth: onHl
              ? Math.max(v.width, 2.4) + 0.8
              : lensEdgeCore || (srcDiff && dstDiff)
                ? v.width + 0.4
                : v.width,
            strokeOpacity: baseDimmed
              ? 0.07
              : lensEdgeDimmed || diffEdgeDimmed
                ? 0.18
                : onHl
                  ? 1
                  : lensEdgeCore || (srcDiff && dstDiff)
                    ? Math.max(v.opacity, 0.9)
                    : v.opacity,
            strokeDasharray: v.dashed && !onHl ? "6 4" : undefined,
          },
          markerEnd: { type: MarkerType.ArrowClosed, color: stroke, width: 12, height: 12 },
          zIndex: onHl ? 3 : lensEdgeCore ? 2 : v.tone === "static" ? 0 : 1,
        };
      }),
    );
  }, [
    view.edges,
    selectedId,
    highlight,
    lensActive,
    lensHighlightedIds,
    diffActive,
    diffAddedIds,
    diffChangedIds,
    diffMigratedIds,
    setRfEdges,
  ]);

  // A fresh flow / path brings its nodes into view.
  React.useEffect(() => {
    if (!highlight || highlight.nodes.size === 0) return;
    const ids = [...highlight.nodes].filter((id) => view.methods.some((m) => m.id === id)).map((id) => ({ id }));
    if (!ids.length) return;
    const raf = requestAnimationFrame(() => void fitView({ nodes: ids, padding: 0.25, duration: 400, maxZoom: 1.2 }));
    return () => cancelAnimationFrame(raf);
  }, [highlight, view.methods, fitView]);

  React.useEffect(() => {
    if (!fitViewSeq) return;
    const raf = requestAnimationFrame(() => void fitView({ padding: 0.12, duration: 250 }));
    return () => cancelAnimationFrame(raf);
  }, [fitViewSeq, fitView]);

  React.useEffect(() => {
    if (!centerRequest) return;
    if (centerRequest.seq === lastCenteredSeqRef.current) return;
    if (centerRequest.lane) {
      const lane = geometry.lanes.find((l) => l.id === centerRequest.id);
      if (lane) {
        lastCenteredSeqRef.current = centerRequest.seq;
        void fitBounds({ x: lane.x, y: 0, width: lane.width, height: lane.height }, { padding: 0.08, duration: 400 });
      }
      return;
    }
    const raf = requestAnimationFrame(() => {
      const n = getNode(centerRequest.id);
      const pos = n?.position ?? geometry.pos.get(centerRequest.id);
      if (pos) {
        lastCenteredSeqRef.current = centerRequest.seq;
        void setCenter(pos.x + NODE_W / 2, pos.y + 40, { zoom: 1.1, duration: 400 });
      }
    });
    return () => cancelAnimationFrame(raf);
  }, [centerRequest, geometry, getNode, setCenter, fitBounds]);

  return (
    <ReactFlow<CallRFNode, HitRFEdge>
      nodes={rfNodes}
      edges={rfEdges}
      onNodesChange={onNodesChange}
      onEdgesChange={onEdgesChange}
      nodeTypes={nodeTypes}
      edgeTypes={edgeTypes}
      onNodeClick={(_, node) => {
        if (node.type === "lane") return;
        if (node.type === "cluster") onToggleCluster((node.data as ClusterNodeData).cluster.pkg);
        else onSelectMethod(node.id === selectedId ? null : node.id);
      }}
      onPaneClick={() => onSelectMethod(null)}
      nodesConnectable={false}
      fitView
      fitViewOptions={{ padding: 0.12 }}
      proOptions={{ hideAttribution: true }}
      onlyRenderVisibleElements
      minZoom={0.04}
      maxZoom={2.5}
      className="!bg-[#f3f4f8] dark:!bg-neutral-950"
    >
      <Background
        variant={BackgroundVariant.Dots}
        gap={18}
        size={1}
        className="text-neutral-400/50 dark:text-neutral-700/60"
      />
      <Controls
        showInteractive={false}
        className="!rounded-lg !border !shadow-sm [&>button]:!border-border [&>button]:!bg-card [&>button:hover]:!bg-accent [&_svg]:!fill-foreground"
      />
      <MiniMap
        pannable
        zoomable
        className="!bg-card !rounded-lg !border !shadow-sm"
        maskColor="rgb(148 163 184 / 0.18)"
        nodeColor={(node) => {
          if (node.type === "lane") return "transparent";
          if (node.type === "cluster") return "#94a3b8";
          const m = (node.data as MethodNodeData | undefined)?.node;
          if (!m) return "#94a3b8";
          return behaviorMeta(m.behavior)?.hex ?? (m.hit_count > 0 ? "#10b981" : langMeta(m.language).hex);
        }}
        nodeStrokeWidth={0}
        nodeBorderRadius={4}
      />
      {(topicLens !== "feature-trace" ||
        !!activeLineTitle ||
        diffActive ||
        !!scopeTaskId ||
        !!activeProtectionCategory) && (
        <Panel position="top-left" className="max-w-[calc(100%-30px)]">
          <div className="flex max-w-full flex-col items-start gap-1.5 text-[11px]">
            <div className="flex max-w-full flex-wrap items-center gap-1.5">
              {scopeTaskId && (
                <div
                  data-testid="canvas-task-scope-pill"
                  className="inline-flex h-6 items-center gap-1.5 rounded-md border border-indigo-500/45 bg-card/95 px-2 font-medium text-indigo-700 shadow-sm backdrop-blur dark:text-indigo-300"
                >
                  <SparklesIcon className="size-3 shrink-0" />
                  <span>{isZh ? `任务 #${scopeTaskId}` : `Task #${scopeTaskId}`}</span>
                  {taskScopeMeta && (
                    <span className="font-mono text-[10px] opacity-80 tabular-nums">
                      {taskScopeMeta.matched_nodes}/{taskScopeMeta.total_target_nodes}
                    </span>
                  )}
                  {onClearScopeTask && (
                    <button
                      type="button"
                      onClick={onClearScopeTask}
                      title={isZh ? "切回目标全景" : "Switch to full target graph"}
                      aria-label={isZh ? "切回目标全景" : "Switch to full target graph"}
                      className="rounded p-0.5 hover:bg-indigo-500/15"
                    >
                      <XIcon className="size-3" />
                    </button>
                  )}
                </div>
              )}
              {diffActive && (
                <div
                  data-testid="canvas-diff-pill"
                  className="inline-flex h-6 items-center gap-1.5 rounded-md border border-emerald-500/40 bg-card/95 px-2 font-medium shadow-sm backdrop-blur"
                >
                  <span className="text-foreground">Diff</span>
                  <span className="font-mono text-[10px] text-emerald-600 dark:text-emerald-400">
                    +{diffAddedIds.size}
                  </span>
                  <span className="font-mono text-[10px] text-amber-600 dark:text-amber-400">
                    ~{diffChangedIds.size}
                  </span>
                  {diffMigratedIds.size > 0 && (
                    <span className="font-mono text-[10px] text-sky-600 dark:text-sky-400">
                      ⇄{diffMigratedIds.size}
                    </span>
                  )}
                </div>
              )}
              {topicLens !== "feature-trace" && (
                <button
                  type="button"
                  onClick={onToggleLensHighlightOnly}
                  aria-pressed={lensHighlightOnly}
                  title={t("Lens core only")}
                  className={cn(
                    "inline-flex h-6 items-center gap-1.5 rounded-md border bg-card/95 px-2 font-medium shadow-sm backdrop-blur transition-colors hover:bg-accent",
                    lensHighlightOnly && LENS_ACCENT[topicLens].chip,
                  )}
                >
                  <span className={cn("size-2 shrink-0 rounded-full", LENS_ACCENT[topicLens].dot)} />
                  <span>{topicLensLabel(topicLens)}</span>
                  <span className="font-mono text-[10px] tabular-nums opacity-80">
                    {t("{n} core", { n: lensHighlightedIds.size })}
                  </span>
                  {lensHighlightOnly && <span className="text-[10px] font-semibold">· {t("Lens core only")}</span>}
                </button>
              )}
              {activeLineTitle && researchMatchedIds.size > 0 && (
                <button
                  type="button"
                  onClick={onToggleResearchMatchedOnly}
                  aria-pressed={researchMatchedOnly}
                  title={t(
                    "{title}: {count} text matches. This count is not a measure of progress or verified conclusions.",
                    { title: activeLineTitle, count: researchMatchedIds.size },
                  )}
                  className={cn(
                    "inline-flex h-6 max-w-[min(300px,100%)] items-center gap-1.5 rounded-md border bg-card/95 px-2 font-medium shadow-sm backdrop-blur transition-colors hover:bg-accent",
                    researchMatchedOnly
                      ? "border-indigo-500/50 bg-indigo-500/12 text-indigo-700 dark:text-indigo-300"
                      : "border-indigo-500/30 text-indigo-700 dark:text-indigo-300",
                  )}
                >
                  <GitBranchIcon className="size-3 shrink-0" />
                  <span className="truncate">{activeLineTitle}</span>
                  <span className="shrink-0 font-mono text-[10px] tabular-nums">
                    {t("Text matches: {count}", { count: researchMatchedIds.size })}
                  </span>
                </button>
              )}
              {activeLineTitle && researchMatchedIds.size === 0 && (
                <div
                  data-testid="research-zero-hit-pill"
                  className="inline-flex h-6 max-w-[min(340px,100%)] items-center gap-1.5 rounded-md border border-border/70 bg-card/90 px-2 text-muted-foreground shadow-sm backdrop-blur"
                  title={
                    isZh
                      ? `研究线「${activeLineTitle}」· 文本匹配 0 个节点`
                      : `Line "${activeLineTitle}" · 0 text matches`
                  }
                >
                  <GitBranchIcon className="size-3 shrink-0 opacity-70" />
                  <span className="truncate">
                    {isZh
                      ? `研究线「${activeLineTitle}」· 文本匹配 0 个节点`
                      : `Line "${activeLineTitle}" · 0 text matches`}
                  </span>
                </div>
              )}
            </div>
            {(topicLens === "protection-map" || !!activeProtectionCategory) && protectionSummary && (
              <ProtectionPostureStrip
                summary={protectionSummary}
                activeCategory={activeProtectionCategory}
                onToggleCategory={onToggleProtectionCategory}
              />
            )}
          </div>
        </Panel>
      )}
      <Panel position="top-right">
        <GraphLegend view={view} />
      </Panel>
    </ReactFlow>
  );
}

function GraphLegend({ view }: { view: ViewModel }) {
  const [open, setOpen] = React.useState(false);
  const { presentLangs, presentBehaviors, presentEdgeKinds } = React.useMemo(() => {
    const langSet = new Set<string>();
    const behSet = new Set<string>();
    const edgeSet = new Set<CallGraphEdgeKind>();
    for (const m of view.methods) {
      if (m.language?.trim()) langSet.add(m.language.trim());
      if (m.behavior?.trim()) behSet.add(m.behavior.trim());
    }
    for (const c of view.clusters) {
      for (const l of c.langs) {
        if (l?.trim()) langSet.add(l.trim());
      }
    }
    for (const e of view.edges) {
      if (e.kind) edgeSet.add(e.kind);
    }
    return {
      presentLangs: [...langSet],
      presentBehaviors: [...behSet],
      presentEdgeKinds: [...edgeSet],
    };
  }, [view]);
  return (
    <div className="rounded-lg border bg-card/95 text-[11px] shadow-sm backdrop-blur">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        className="flex w-full items-center gap-1.5 px-2.5 py-1.5 font-medium text-muted-foreground hover:text-foreground"
        aria-expanded={open}
      >
        <MapIcon className="size-3.5" />
        {t("Legend")}
        <ChevronRightIcon className={cn("ml-auto size-3 transition-transform", open && "rotate-90")} />
      </button>
      {open && (
        <div className="flex w-64 flex-col gap-2 border-t px-2.5 py-2">
          {presentLangs.length > 0 && (
            <div className="flex flex-wrap gap-x-2.5 gap-y-1">
              {presentLangs.map((l) => {
                const lm = langMeta(l);
                return (
                  <span key={l} className="inline-flex items-center gap-1">
                    <span className="size-2 rounded-sm" style={{ backgroundColor: lm.hex }} />
                    {lm.label}
                  </span>
                );
              })}
            </div>
          )}
          {presentBehaviors.length > 0 && (
            <div className="flex flex-wrap gap-1 border-t pt-1.5">
              {presentBehaviors.map((b) => (
                <BehaviorBadge key={b} behavior={b} />
              ))}
            </div>
          )}
          {presentEdgeKinds.length > 0 && (
            <div className="grid grid-cols-2 gap-x-3 gap-y-1 border-t pt-1.5 text-muted-foreground">
              {presentEdgeKinds.map((k) => {
                const v = edgeVisual({ kind: k, hit_count: k === "dynamic" ? 3 : 0, is_jni: false });
                return (
                  <span key={k} className="inline-flex items-center gap-1.5">
                    <svg width="18" height="4" aria-hidden="true">
                      <line
                        x1="0"
                        y1="2"
                        x2="18"
                        y2="2"
                        stroke={v.stroke}
                        strokeWidth={Math.min(2.5, v.width + 0.4)}
                        strokeDasharray={v.dashed ? "4 3" : undefined}
                      />
                    </svg>
                    {edgeKindLabel(k)}
                  </span>
                );
              })}
            </div>
          )}
          {presentLangs.length === 0 && presentBehaviors.length === 0 && presentEdgeKinds.length === 0 && (
            <span className="text-muted-foreground">{t("No visible elements in current view.")}</span>
          )}
        </div>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// G6 renderer (large graphs). The package is imported inside an effect: G6
// touches `window` / canvas at module load, which breaks Next's server render.
// ---------------------------------------------------------------------------

function useIsDark(): boolean {
  const [dark, setDark] = React.useState(false);
  React.useEffect(() => {
    const root = document.documentElement;
    const read = () => setDark(root.classList.contains("dark"));
    read();
    const mo = new MutationObserver(read);
    mo.observe(root, { attributes: true, attributeFilter: ["class"] });
    return () => mo.disconnect();
  }, []);
  return dark;
}

function shortModuleName(pkg: string, maxLen = 22): string {
  const s = pkg.trim();
  if (s.length <= maxLen) return s;
  if (s.includes(".")) {
    const parts = s.split(".").filter(Boolean);
    if (parts.length >= 2) {
      const tail = parts.slice(-2).join(".");
      if (tail.length + 1 <= maxLen) return `…${tail}`;
    }
  }
  return `${s.slice(0, Math.max(6, maxLen - 1))}…`;
}

type ProjectedG6Node = {
  id: string;
  isSuper: boolean;
  pkg: string;
  title: string;
  subtitle: string;
  width: number;
  height: number;
  x: number;
  y: number;
  count: number;
  hits: number;
  hitNodes: number;
  hasEntry: boolean;
  hasJni: boolean;
  lang: string;
  behavior: string;
  memberIds: string[];
};

type ProjectedG6Edge = {
  id: string;
  source: string;
  target: string;
  isAggregated: boolean;
  count: number;
  totalHits: number;
  hasJni: boolean;
  hasDynamic: boolean;
  kind: CallGraphEdgeKind;
  hasReverse: boolean;
  rawEdgeKeys: string[];
  rawPairs: Array<[string, string]>;
};

type ProjectedG6Graph = {
  nodes: ProjectedG6Node[];
  edges: ProjectedG6Edge[];
  memberToDisplayId: Map<string, string>;
  superMembers: Map<string, string[]>;
  superPkgById: Map<string, string>;
  collapsiblePkgs: string[];
  expandedPkgsList: string[];
  collapsedCount: number;
};

function projectAndLayoutG6(
  methods: CallGraphNode[],
  rawEdges: CallGraphEdge[],
  clustered: boolean,
  expandedModules: Set<string>,
  isZh: boolean,
): ProjectedG6Graph {
  const pkgMembers = new Map<string, CallGraphNode[]>();
  for (const m of methods) {
    const pkg = packageOf(m);
    const list = pkgMembers.get(pkg);
    if (list) list.push(m);
    else pkgMembers.set(pkg, [m]);
  }

  const collapsiblePkgs: string[] = [];
  for (const [pkg, list] of pkgMembers) {
    if (list.length > 1) collapsiblePkgs.push(pkg);
  }
  collapsiblePkgs.sort(
    (a, b) => (pkgMembers.get(b)?.length ?? 0) - (pkgMembers.get(a)?.length ?? 0) || a.localeCompare(b),
  );

  const collapsedPkgs = new Set<string>();
  const expandedPkgsList: string[] = [];
  if (clustered) {
    for (const pkg of collapsiblePkgs) {
      if (expandedModules.has(pkg)) expandedPkgsList.push(pkg);
      else collapsedPkgs.add(pkg);
    }
  }

  const nodes: ProjectedG6Node[] = [];
  const memberToDisplayId = new Map<string, string>();
  const superMembers = new Map<string, string[]>();
  const superPkgById = new Map<string, string>();

  for (const [pkg, list] of pkgMembers) {
    if (collapsedPkgs.has(pkg)) {
      const id = clusterId(pkg);
      const memberIds = list.map((m) => m.id);
      let hitNodes = 0;
      let totalHits = 0;
      let hasEntry = false;
      let hasJni = false;
      const langCounts = new Map<string, number>();
      const behaviorCounts = new Map<string, number>();
      for (const m of list) {
        memberToDisplayId.set(m.id, id);
        if (m.hit_count > 0) {
          hitNodes += 1;
          totalHits += m.hit_count;
        }
        if (m.is_entry) hasEntry = true;
        if (m.is_jni_bridge) hasJni = true;
        if (m.language) langCounts.set(m.language, (langCounts.get(m.language) ?? 0) + 1);
        if (m.behavior) behaviorCounts.set(m.behavior, (behaviorCounts.get(m.behavior) ?? 0) + 1);
      }
      let dominantLang = "";
      let maxLang = 0;
      for (const [l, c] of langCounts) {
        if (c > maxLang) {
          maxLang = c;
          dominantLang = l;
        }
      }
      let dominantBehavior = "";
      let maxBeh = 0;
      for (const [b, c] of behaviorCounts) {
        if (c > maxBeh) {
          maxBeh = c;
          dominantBehavior = b;
        }
      }
      const subtitle =
        hitNodes > 0
          ? isZh
            ? `⚡${hitNodes} 动态命中 · 点击展开`
            : `⚡${hitNodes} dynamic · Click to expand`
          : hasJni
            ? isZh
              ? "JNI 桥接 · 点击展开"
              : "JNI bridge · Click to expand"
            : hasEntry
              ? isZh
                ? "▶ 入口模块 · 点击展开"
                : "▶ Entry · Click to expand"
              : isZh
                ? "点击展开模块"
                : "Click to expand";

      superMembers.set(id, memberIds);
      superPkgById.set(id, pkg);
      nodes.push({
        id,
        isSuper: true,
        pkg,
        title: `${shortModuleName(pkg, 21)} (${list.length})`,
        subtitle,
        width: 210,
        height: 56,
        x: 0,
        y: 0,
        count: list.length,
        hits: totalHits,
        hitNodes,
        hasEntry,
        hasJni,
        lang: dominantLang,
        behavior: dominantBehavior,
        memberIds,
      });
    } else {
      for (const m of list) {
        memberToDisplayId.set(m.id, m.id);
        const bm = behaviorMeta(m.behavior);
        const lm = langMeta(m.language);
        const subtitle =
          m.hit_count > 0
            ? `⚡${formatCount(m.hit_count)} · ${lm.label}`
            : m.is_jni_bridge
              ? `JNI · ${shortModuleName(pkg, 14)}`
              : bm
                ? `${bm.label} · ${lm.label}`
                : `${lm.label} · ${shortModuleName(pkg, 14)}`;
        nodes.push({
          id: m.id,
          isSuper: false,
          pkg,
          title: displayName(m),
          subtitle,
          width: 168,
          height: 38,
          x: 0,
          y: 0,
          count: 1,
          hits: m.hit_count,
          hitNodes: m.hit_count > 0 ? 1 : 0,
          hasEntry: !!m.is_entry,
          hasJni: !!m.is_jni_bridge,
          lang: m.language ?? "",
          behavior: m.behavior ?? "",
          memberIds: [m.id],
        });
      }
    }
  }

  // Aggregate edges cleanly per projected (source, target) pair — zero spider web.
  const aggEdgeMap = new Map<string, ProjectedG6Edge>();
  const kindRank = (k: CallGraphEdgeKind, jni: boolean, hit: boolean): number => {
    if (jni || k === "jni") return 4;
    if (SEMANTIC_KINDS.has(k)) return 3;
    if (hit || k === "dynamic") return 2;
    return 1;
  };
  for (const e of rawEdges) {
    const src = memberToDisplayId.get(e.source);
    const dst = memberToDisplayId.get(e.target);
    if (!src || !dst || src === dst) continue;
    const key = `${src}\0${dst}`;
    const ek = edgeKey(e.source, e.target);
    const eJni = isJniEdge(e);
    const eHit = isHitEdge(e);
    const existing = aggEdgeMap.get(key);
    if (existing) {
      existing.count += 1;
      existing.totalHits += e.hit_count || 0;
      existing.hasJni = existing.hasJni || eJni;
      existing.hasDynamic = existing.hasDynamic || eHit;
      existing.isAggregated = existing.isAggregated || existing.count > 1;
      if (kindRank(e.kind, eJni, eHit) > kindRank(existing.kind, existing.hasJni, existing.hasDynamic)) {
        existing.kind = e.kind;
      }
      existing.rawEdgeKeys.push(ek);
      existing.rawPairs.push([e.source, e.target]);
    } else {
      aggEdgeMap.set(key, {
        id: `g6e:${src}=>${dst}`,
        source: src,
        target: dst,
        isAggregated: src.startsWith("cluster:") || dst.startsWith("cluster:"),
        count: 1,
        totalHits: e.hit_count || 0,
        hasJni: eJni,
        hasDynamic: eHit,
        kind: e.kind,
        hasReverse: false,
        rawEdgeKeys: [ek],
        rawPairs: [[e.source, e.target]],
      });
    }
  }

  const edges = [...aggEdgeMap.values()];
  for (const e of edges) {
    if (aggEdgeMap.has(`${e.target}\0${e.source}`)) e.hasReverse = true;
  }

  // Balanced, viewport-friendly layout:
  // - <= 250 projected nodes: left-to-right topological columns for connected nodes + compact grid below for isolated nodes.
  // - > 250 projected nodes (e.g. explicit "Expand all" on huge graph): instant module-grouped grid with zero overlap.
  const priorityCompare = (a: ProjectedG6Node, b: ProjectedG6Node) =>
    Number(b.hasEntry) - Number(a.hasEntry) ||
    Number(b.isSuper) - Number(a.isSuper) ||
    b.hitNodes - a.hitNodes ||
    b.hits - a.hits ||
    b.count - a.count ||
    a.title.localeCompare(b.title);

  if (nodes.length > 250) {
    const sorted = [...nodes].sort((a, b) => a.pkg.localeCompare(b.pkg) || priorityCompare(a, b));
    const cols = Math.max(6, Math.ceil(Math.sqrt(sorted.length * 1.75)));
    const cellW = 196;
    const cellH = 58;
    sorted.forEach((n, idx) => {
      const col = idx % cols;
      const row = Math.floor(idx / cols);
      n.x = col * cellW;
      n.y = row * cellH;
    });
  } else {
    const outAdj = new Map<string, string[]>();
    const inAdj = new Map<string, string[]>();
    for (const n of nodes) {
      outAdj.set(n.id, []);
      inAdj.set(n.id, []);
    }
    for (const e of edges) {
      outAdj.get(e.source)?.push(e.target);
      inAdj.get(e.target)?.push(e.source);
    }

    const connected: ProjectedG6Node[] = [];
    const isolated: ProjectedG6Node[] = [];
    for (const n of nodes) {
      if ((outAdj.get(n.id)?.length ?? 0) > 0 || (inAdj.get(n.id)?.length ?? 0) > 0) connected.push(n);
      else isolated.push(n);
    }

    const anyExpanded = expandedPkgsList.length > 0 || !clustered;
    let connectedBottomY = 0;

    if (connected.length > 0) {
      const rank = new Map<string, number>();
      const maxDepth = Math.min(10, Math.max(3, connected.length));
      const roots = connected.filter((n) => (inAdj.get(n.id)?.length ?? 0) === 0).sort(priorityCompare);

      const bfsFrom = (startId: string) => {
        const q: string[] = [startId];
        rank.set(startId, 0);
        let head = 0;
        while (head < q.length) {
          const cur = q[head++];
          const r = rank.get(cur) ?? 0;
          for (const nxt of outAdj.get(cur) ?? []) {
            if (!rank.has(nxt)) {
              rank.set(nxt, Math.min(maxDepth, r + 1));
              q.push(nxt);
            }
          }
        }
      };

      for (const r of roots) {
        if (!rank.has(r.id)) bfsFrom(r.id);
      }
      // Handle pure cycles (nodes with no zero-in-degree ancestor).
      const remaining = connected.filter((n) => !rank.has(n.id)).sort(priorityCompare);
      for (const n of remaining) {
        if (!rank.has(n.id)) bfsFrom(n.id);
      }

      const rankBuckets = new Map<number, ProjectedG6Node[]>();
      for (const n of connected) {
        const r = rank.get(n.id) ?? 0;
        const arr = rankBuckets.get(r);
        if (arr) arr.push(n);
        else rankBuckets.set(r, [n]);
      }

      const sortedRanks = [...rankBuckets.keys()].sort((a, b) => a - b);
      const maxPerCol = anyExpanded
        ? Math.max(6, Math.min(10, Math.ceil(Math.sqrt(connected.length * 0.85))))
        : Math.max(4, Math.min(6, Math.ceil(Math.sqrt(connected.length * 0.75))));

      // Order each rank by barycenter of upstream neighbors to minimize edge crossings.
      const orderIndex = new Map<string, number>();
      const columns: ProjectedG6Node[][] = [];
      for (const r of sortedRanks) {
        const bucket = rankBuckets.get(r) ?? [];
        bucket.sort((a, b) => {
          const aParents = (inAdj.get(a.id) ?? []).filter((p) => orderIndex.has(p));
          const bParents = (inAdj.get(b.id) ?? []).filter((p) => orderIndex.has(p));
          if (aParents.length > 0 && bParents.length > 0) {
            const aAvg = aParents.reduce((s, p) => s + (orderIndex.get(p) ?? 0), 0) / aParents.length;
            const bAvg = bParents.reduce((s, p) => s + (orderIndex.get(p) ?? 0), 0) / bParents.length;
            if (Math.abs(aAvg - bAvg) > 0.01) return aAvg - bAvg;
          } else if (aParents.length !== bParents.length) {
            return bParents.length - aParents.length;
          }
          return priorityCompare(a, b);
        });
        bucket.forEach((n, i) => {
          orderIndex.set(n.id, i);
        });
        // Wrap tall columns into sub-columns so aspect ratio stays readable.
        for (let i = 0; i < bucket.length; i += maxPerCol) {
          columns.push(bucket.slice(i, i + maxPerCol));
        }
      }

      const colGap = anyExpanded ? 64 : 92;
      const rowGap = anyExpanded ? 24 : 32;
      let cursorX = 0;
      let maxColHeight = 0;
      const colHeights = columns.map((col) => col.reduce((acc, n, i) => acc + n.height + (i > 0 ? rowGap : 0), 0));
      for (const h of colHeights) if (h > maxColHeight) maxColHeight = h;

      columns.forEach((col, ci) => {
        const colW = col.reduce((m, n) => Math.max(m, n.width), 168);
        const startY = (maxColHeight - colHeights[ci]) / 2;
        let cursorY = startY;
        for (const n of col) {
          n.x = cursorX + colW / 2;
          n.y = cursorY + n.height / 2;
          cursorY += n.height + rowGap;
        }
        cursorX += colW + colGap;
      });
      connectedBottomY = maxColHeight;
    }

    if (isolated.length > 0) {
      isolated.sort(priorityCompare);
      const maxIsoW = isolated.reduce((m, n) => Math.max(m, n.width), 168);
      const maxIsoH = isolated.reduce((m, n) => Math.max(m, n.height), 38);
      const cols = Math.max(3, Math.min(8, Math.ceil(Math.sqrt(isolated.length * 1.65))));
      const cellW = maxIsoW + 28;
      const cellH = maxIsoH + 22;
      const startY = connected.length > 0 ? connectedBottomY + 64 : 0;
      isolated.forEach((n, idx) => {
        const col = idx % cols;
        const row = Math.floor(idx / cols);
        n.x = col * cellW + maxIsoW / 2;
        n.y = startY + row * cellH + maxIsoH / 2;
      });
    }
  }

  return {
    nodes,
    edges,
    memberToDisplayId,
    superMembers,
    superPkgById,
    collapsiblePkgs,
    expandedPkgsList,
    collapsedCount: collapsedPkgs.size,
  };
}

function G6Canvas({
  view,
  clustered,
  topicLens,
  lensHighlightedIds,
  diffAddedIds,
  diffChangedIds,
  diffMigratedIds,
  diffActive,
  researchMatchedIds,
  activeLineTitle,
  lensHighlightOnly,
  onToggleLensHighlightOnly,
  researchMatchedOnly,
  onToggleResearchMatchedOnly,
  scopeTaskId,
  taskScopeMeta,
  onClearScopeTask,
  protectionSummary,
  activeProtectionCategory,
  onToggleProtectionCategory,
  selectedId,
  highlight,
  centerRequest,
  fitViewSeq,
  onSelectMethod,
}: {
  /** Always the unclustered view: G6 projects large graphs into 2-Tier Module Overview → Drill-Down. */
  view: ViewModel;
  clustered: boolean;
  topicLens: RevlabTopicLens;
  lensHighlightedIds: Set<string>;
  diffAddedIds: Set<string>;
  diffChangedIds: Set<string>;
  diffMigratedIds: Set<string>;
  diffActive: boolean;
  researchMatchedIds: Set<string>;
  activeLineTitle: string | null;
  lensHighlightOnly: boolean;
  onToggleLensHighlightOnly: () => void;
  researchMatchedOnly: boolean;
  onToggleResearchMatchedOnly: () => void;
  scopeTaskId?: number | null;
  taskScopeMeta?: RevlabSubgraphScopeMeta;
  onClearScopeTask?: () => void;
  protectionSummary?: RevlabProtectionPostureSummary | null;
  activeProtectionCategory: string | null;
  onToggleProtectionCategory: (category: string) => void;
  selectedId: string | null;
  highlight: Highlight | null;
  centerRequest: CenterRequest | null;
  fitViewSeq?: number;
  onSelectMethod: (id: string | null) => void;
}) {
  const isZh = locale === "zh-CN";
  const containerRef = React.useRef<HTMLDivElement>(null);
  const graphRef = React.useRef<G6Graph | null>(null);
  const onSelectRef = React.useRef(onSelectMethod);
  onSelectRef.current = onSelectMethod;
  const dark = useIsDark();
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState<string | null>(null);
  const [zoomTier, setZoomTier] = React.useState<"far" | "mid" | "near">("mid");
  const savedViewportRef = React.useRef<{ renderKey: string; zoom: number; pos: [number, number] } | null>(null);
  const pendingFocusIdRef = React.useRef<string | null>(null);

  // Stable structural signature: visual-only changes (selection, lens highlight, diff, research)
  // NEVER tear down and rebuild the G6 instance or reset the viewport!
  const structureKey = React.useMemo(() => {
    const mIds = view.methods.map((m) => m.id).join("\0");
    const eIds = view.edges.map((e) => `${e.source}->${e.target}`).join("\0");
    return `${clustered ? "1" : "0"}|${view.methods.length}|${view.edges.length}|${mIds}|${eIds}`;
  }, [view.methods, view.edges, clustered]);

  const collapsiblePkgs = React.useMemo(() => {
    if (!clustered) return [] as string[];
    const counts = new Map<string, number>();
    for (const m of view.methods) {
      const p = packageOf(m);
      counts.set(p, (counts.get(p) ?? 0) + 1);
    }
    return [...counts.entries()]
      .filter(([, n]) => n > 1)
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .map(([pkg]) => pkg);
  }, [view.methods, clustered]);

  const hasCombos = collapsiblePkgs.length > 0;

  // Per-structureKey expanded module set (zero 1-frame stale flash on graph change):
  // - Graphs > 80 nodes default to crisp 2-Tier Module Overview (all multi-node modules collapsed).
  // - Graphs <= 80 nodes default to expanded method cards.
  const [expandedState, setExpandedState] = React.useState<{ key: string; modules: Set<string> }>(() => ({
    key: "",
    modules: new Set(),
  }));

  const expandedModules = React.useMemo(() => {
    if (expandedState.key === structureKey) return expandedState.modules;
    if (!clustered || view.methods.length > 80) return new Set<string>();
    return new Set(collapsiblePkgs);
  }, [expandedState, structureKey, clustered, view.methods.length, collapsiblePkgs]);

  const setExpandedModules = React.useCallback(
    (updater: (prev: Set<string>) => Set<string>) => {
      setExpandedState((prev) => {
        const base =
          prev.key === structureKey
            ? prev.modules
            : !clustered || view.methods.length > 80
              ? new Set<string>()
              : new Set(collapsiblePkgs);
        return { key: structureKey, modules: updater(base) };
      });
    },
    [structureKey, clustered, view.methods.length, collapsiblePkgs],
  );

  const allCombosExpanded = !hasCombos || collapsiblePkgs.every((pkg) => expandedModules.has(pkg));
  const expandedModuleCount = collapsiblePkgs.filter((pkg) => expandedModules.has(pkg)).length;

  const projected = React.useMemo(
    () => projectAndLayoutG6(view.methods, view.edges, clustered, expandedModules, isZh),
    [view.methods, view.edges, clustered, expandedModules, isZh],
  );
  const projectedRef = React.useRef(projected);
  projectedRef.current = projected;

  const renderKey = React.useMemo(() => {
    const expKey = [...expandedModules].sort().join("\0");
    return `${structureKey}||${expKey}`;
  }, [structureKey, expandedModules]);

  const handleToggleAllCombos = React.useCallback(() => {
    if (!hasCombos) return;
    if (allCombosExpanded) {
      setExpandedModules(() => new Set());
    } else {
      if (view.methods.length > 250) {
        toast.info(
          isZh
            ? `已展开全部 ${view.methods.length} 个节点（点击「按模块折叠」可一键返回模块总览）`
            : `Expanded all ${view.methods.length} nodes (click Collapse modules to return to overview)`,
        );
      }
      setExpandedModules(() => new Set(collapsiblePkgs));
    }
  }, [hasCombos, allCombosExpanded, view.methods.length, isZh, collapsiblePkgs, setExpandedModules]);

  const handleCollapseModules = React.useCallback(() => {
    setExpandedModules(() => new Set());
  }, [setExpandedModules]);

  const handleCollapseSingleModule = React.useCallback(
    (pkg: string) => {
      setExpandedModules((prev) => {
        const next = new Set(prev);
        next.delete(pkg);
        return next;
      });
    },
    [setExpandedModules],
  );

  const handleExpandSingleModuleRef = React.useRef((pkg: string) => {
    void pkg;
  });
  handleExpandSingleModuleRef.current = (pkg: string) => {
    setExpandedModules((prev) => {
      const next = new Set(prev);
      next.add(pkg);
      return next;
    });
  };

  // Build / rebuild G6 instance ONLY when projected structure (renderKey) or theme (dark) changes.
  // biome-ignore lint/correctness/useExhaustiveDependencies: projectedRef tracks latest projection for renderKey/dark rebuilds.
  React.useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const curProjected = projectedRef.current;
    let disposed = false;
    let graph: G6Graph | null = null;
    let zoomRaf = 0;
    setLoading(true);
    setError(null);

    const zoomToTier = (z: number): "far" | "mid" | "near" => (z < 0.5 ? "far" : z < 0.9 ? "mid" : "near");

    const run = async () => {
      const { Graph } = await import("@antv/g6");
      if (disposed) return;

      const options: G6GraphOptions = {
        container: el,
        autoFit: "view",
        padding: [40, 40, 40, 40],
        theme: dark ? "dark" : "light",
        animation: false,
        data: {
          nodes: curProjected.nodes.map((n) => ({
            id: n.id,
            style: { x: n.x, y: n.y },
            data: {
              isSuper: n.isSuper,
              pkg: n.pkg,
              title: n.title,
              subtitle: n.subtitle,
              width: n.width,
              height: n.height,
              count: n.count,
              hits: n.hits,
              hitNodes: n.hitNodes,
              hasEntry: n.hasEntry,
              hasJni: n.hasJni,
              lang: n.lang,
              behavior: n.behavior,
            },
          })),
          edges: curProjected.edges.map((e) => ({
            id: e.id,
            source: e.source,
            target: e.target,
            data: {
              isAggregated: e.isAggregated,
              count: e.count,
              hits: e.totalHits,
              jni: e.hasJni,
              dynamic: e.hasDynamic,
              kind: e.kind,
              hasReverse: e.hasReverse,
            },
          })),
        },
        node: {
          type: "rect",
          style: (d) => {
            const isSuper = Boolean(d.data?.isSuper);
            const hits = Number(d.data?.hits ?? 0);
            const hitNodes = Number(d.data?.hitNodes ?? 0);
            const hasJni = Boolean(d.data?.hasJni);
            const hasEntry = Boolean(d.data?.hasEntry);
            const behavior = String(d.data?.behavior ?? "");
            const bm = behaviorMeta(behavior);
            const title = String(d.data?.title ?? d.id);
            const subtitle = String(d.data?.subtitle ?? "");

            if (isSuper) {
              const stroke =
                hitNodes > 0
                  ? dark
                    ? "#34d399"
                    : "#059669"
                  : hasJni
                    ? dark
                      ? "#e879f9"
                      : "#c026d3"
                    : dark
                      ? "#818cf8"
                      : "#4f46e5";
              return {
                size: [210, 56],
                radius: 10,
                fill: dark ? "#1e293b" : "#ffffff",
                stroke,
                lineWidth: 2,
                opacity: 1,
                cursor: "pointer",
                shadowColor: dark ? "rgba(0, 0, 0, 0.45)" : "rgba(15, 23, 42, 0.12)",
                shadowBlur: 10,
                shadowOffsetY: 3,
                label: true,
                labelText: title,
                labelPlacement: "center",
                labelOffsetY: -10,
                labelFill: dark ? "#f8fafc" : "#0f172a",
                labelFontSize: 13,
                labelFontWeight: 700,
                labelWordWrap: true,
                labelMaxWidth: "90%",
                labelMaxLines: 1,
                labelTextOverflow: "ellipsis",
                labelBackground: false,
                badge: true,
                badges: subtitle
                  ? [
                      {
                        text: subtitle,
                        placement: "bottom" as const,
                        offsetY: -8,
                        background: false,
                        fill: hitNodes > 0 ? (dark ? "#6ee7b7" : "#047857") : dark ? "#cbd5e1" : "#475569",
                        fontSize: 11,
                        fontWeight: 500,
                        wordWrap: true,
                        wordWrapWidth: 192,
                        maxLines: 1,
                        textOverflow: "ellipsis",
                      },
                    ]
                  : [],
              };
            }

            const stroke = hasJni
              ? EDGE_HEX.jni
              : hits > 0
                ? dark
                  ? "#34d399"
                  : "#059669"
                : bm
                  ? bm.hex
                  : hasEntry
                    ? dark
                      ? "#60a5fa"
                      : "#2563eb"
                    : dark
                      ? "#94a3b8"
                      : "#64748b";
            return {
              size: [168, 38],
              radius: 8,
              fill: dark ? "#0f172a" : "#ffffff",
              stroke,
              lineWidth: hasJni || hits > 0 || hasEntry ? 2 : 1.5,
              opacity: 1,
              cursor: "pointer",
              shadowColor: dark ? "rgba(0, 0, 0, 0.35)" : "rgba(15, 23, 42, 0.08)",
              shadowBlur: 6,
              shadowOffsetY: 2,
              label: true,
              labelText: hasEntry ? `▶ ${title}` : title,
              labelPlacement: "center",
              labelOffsetY: -7,
              labelFill: dark ? "#f8fafc" : "#0f172a",
              labelFontSize: 11.5,
              labelFontWeight: 600,
              labelWordWrap: true,
              labelMaxWidth: "90%",
              labelMaxLines: 1,
              labelTextOverflow: "ellipsis",
              labelBackground: false,
              badge: true,
              badges: subtitle
                ? [
                    {
                      text: subtitle,
                      placement: "bottom" as const,
                      offsetY: -5,
                      background: false,
                      fill: hits > 0 ? (dark ? "#6ee7b7" : "#047857") : dark ? "#94a3b8" : "#475569",
                      fontSize: 9.5,
                      fontWeight: 500,
                      wordWrap: true,
                      wordWrapWidth: 152,
                      maxLines: 1,
                      textOverflow: "ellipsis",
                    },
                  ]
                : [],
            };
          },
          state: {
            selected: { lineWidth: 3.5, stroke: "#3b82f6", labelFontWeight: 700, label: true },
            hl_path: { lineWidth: 3.5, stroke: HL_HEX.path, labelFontWeight: 700, label: true },
            hl_flow: { lineWidth: 3.5, stroke: HL_HEX.flow, labelFontWeight: 700, label: true },
            diff_added: {
              lineWidth: 3,
              stroke: "#10b981",
              halo: true,
              haloStroke: "#10b981",
              haloLineWidth: 6,
              haloStrokeOpacity: 0.28,
              labelFontWeight: 700,
            },
            diff_changed: {
              lineWidth: 3,
              stroke: "#f59e0b",
              halo: true,
              haloStroke: "#f59e0b",
              haloLineWidth: 6,
              haloStrokeOpacity: 0.28,
              labelFontWeight: 700,
            },
            diff_migrated: {
              lineWidth: 3,
              stroke: "#0284c7",
              halo: true,
              haloStroke: "#0284c7",
              haloLineWidth: 6,
              haloStrokeOpacity: 0.28,
              labelFontWeight: 700,
            },
            diff_dim: { opacity: 0.28 },
            lens_decision: {
              lineWidth: 3,
              stroke: "#7c3aed",
              halo: true,
              haloStroke: "#7c3aed",
              haloLineWidth: 5,
              haloStrokeOpacity: 0.25,
              labelFontWeight: 700,
            },
            lens_protection: {
              lineWidth: 3,
              stroke: "#f59e0b",
              halo: true,
              haloStroke: "#f59e0b",
              haloLineWidth: 5,
              haloStrokeOpacity: 0.25,
              labelFontWeight: 700,
            },
            lens_security: {
              lineWidth: 3,
              stroke: "#0284c7",
              halo: true,
              haloStroke: "#0284c7",
              haloLineWidth: 5,
              haloStrokeOpacity: 0.25,
              labelFontWeight: 700,
            },
            research_match: { lineWidth: 3, stroke: "#6366f1", labelFontWeight: 700 },
            lens_dim: { opacity: 0.3 },
            dim: { opacity: 0.16 },
            label_hidden: { label: false, badge: false },
          },
        },
        edge: {
          type: (d) => (d.data?.hasReverse ? "quadratic" : "line"),
          style: (d) => {
            const isAgg = Boolean(d.data?.isAggregated);
            const count = Number(d.data?.count ?? 1);
            const hits = Number(d.data?.hits ?? 0);
            const jni = Boolean(d.data?.jni);
            const dynamic = Boolean(d.data?.dynamic);
            const hasReverse = Boolean(d.data?.hasReverse);
            const kind = (d.data?.kind as CallGraphEdgeKind) ?? "static";

            if (isAgg) {
              const stroke = jni
                ? EDGE_HEX.jni
                : dynamic || hits > 0
                  ? dark
                    ? "#34d399"
                    : "#059669"
                  : dark
                    ? "#94a3b8"
                    : "#64748b";
              const lineWidth = Math.min(3, 1.5 + Math.log2(Math.max(1, count)) * 0.45);
              const badgeText = hits > 0 ? `⚡×${formatCount(hits)}` : count > 1 ? `×${formatCount(count)}` : "";
              return {
                stroke,
                lineWidth,
                opacity: 0.85,
                strokeOpacity: 0.85,
                lineDash: [],
                curveOffset: hasReverse ? 24 : 0,
                endArrow: true,
                endArrowSize: 7,
                labelText: badgeText,
                labelFontSize: 10,
                labelFontWeight: 600,
                labelFill: dark ? "#e2e8f0" : "#1e293b",
                labelBackground: Boolean(badgeText),
                labelBackgroundFill: dark ? "#0f172a" : "#ffffff",
                labelBackgroundStroke: dark ? "#334155" : "#cbd5e1",
                labelBackgroundLineWidth: 1,
                labelBackgroundRadius: 4,
                labelBackgroundOpacity: 0.94,
                labelPadding: [1, 5],
              };
            }

            const v = edgeVisual({ kind, hit_count: hits, is_jni: jni });
            const stroke = v.tone === "static" ? (dark ? "#94a3b8" : "#64748b") : v.stroke;
            const badgeText = hits > 0 ? `×${formatCount(hits)}` : "";
            return {
              stroke,
              lineWidth: Math.max(1.5, Math.min(3, v.width)),
              opacity: 0.88,
              strokeOpacity: v.tone === "static" ? 0.78 : Math.max(0.85, v.opacity),
              lineDash: v.dashed ? [5, 3] : [],
              curveOffset: hasReverse ? 20 : 0,
              endArrow: true,
              endArrowSize: 6,
              labelText: badgeText,
              labelFontSize: 9.5,
              labelFontWeight: 600,
              labelFill: stroke,
              labelBackground: Boolean(badgeText),
              labelBackgroundFill: dark ? "#0f172a" : "#ffffff",
              labelBackgroundOpacity: 0.9,
              labelPadding: [1, 4],
            };
          },
          state: {
            hl_path: { stroke: HL_HEX.path, lineWidth: 3.5, strokeOpacity: 1, opacity: 1, lineDash: [] },
            hl_flow: { stroke: HL_HEX.flow, lineWidth: 3.5, strokeOpacity: 1, opacity: 1, lineDash: [] },
            lens_dim: { strokeOpacity: 0.18, opacity: 0.22 },
            dim: { strokeOpacity: 0.08, opacity: 0.15 },
          },
        },
        behaviors: ["drag-canvas", "zoom-canvas", "drag-element", { type: "hover-activate", degree: 1 }],
        plugins: [
          {
            key: "revlab-minimap",
            type: "minimap",
            size: [180, 120],
            position: "right-bottom",
            containerStyle: {
              background: dark ? "rgba(15, 23, 42, 0.92)" : "rgba(255, 255, 255, 0.92)",
              border: dark ? "1px solid rgba(148, 163, 184, 0.24)" : "1px solid rgba(15, 23, 42, 0.14)",
              borderRadius: "8px",
              boxShadow: "0 2px 8px rgba(0, 0, 0, 0.14)",
            },
            maskStyle: {
              background: dark ? "rgba(99, 102, 241, 0.22)" : "rgba(99, 102, 241, 0.16)",
              border: dark ? "1px solid rgba(129, 140, 248, 0.65)" : "1px solid rgba(79, 70, 229, 0.55)",
            },
          },
        ],
      };

      graph = new Graph(options);
      graphRef.current = graph;
      graph.on("node:click", (evt: unknown) => {
        const id = (evt as { target?: { id?: string } }).target?.id;
        if (!id) return;
        const pkg = projectedRef.current.superPkgById.get(id);
        if (pkg !== undefined) {
          handleExpandSingleModuleRef.current(pkg);
          return;
        }
        onSelectRef.current(id);
      });
      graph.on("canvas:click", () => onSelectRef.current(null));
      graph.on("aftertransform", () => {
        if (disposed || !graph) return;
        if (zoomRaf) cancelAnimationFrame(zoomRaf);
        zoomRaf = requestAnimationFrame(() => {
          if (disposed || !graph) return;
          try {
            const z = graph.getZoom();
            const pos = graph.getPosition();
            if (Number.isFinite(z)) {
              savedViewportRef.current = { renderKey, zoom: z, pos: [pos[0] ?? 0, pos[1] ?? 0] };
              const nextTier = zoomToTier(z);
              setZoomTier((prev) => (prev === nextTier ? prev : nextTier));
            }
          } catch {
            /* graph mid-destroy */
          }
        });
      });

      await graph.render();
      if (disposed) return;

      // Restore cached viewport if only theme changed for the exact same projected graph.
      const prevVp = savedViewportRef.current;
      let restoredViewport = false;
      if (prevVp && prevVp.renderKey === renderKey) {
        try {
          await graph.zoomTo(prevVp.zoom, false);
          await graph.translateTo(prevVp.pos, false);
          restoredViewport = true;
        } catch {
          /* ignore */
        }
      }

      // Clamp overly aggressive zoom-in when only a few module cards exist, so overview stays crisp ~0.85–1.05x.
      if (!restoredViewport) {
        try {
          const z = graph.getZoom();
          if (Number.isFinite(z) && z > 1.15) {
            await graph.zoomTo(1.0, false);
            await graph.fitCenter(false);
          }
        } catch {
          /* ignore */
        }
      }

      if (pendingFocusIdRef.current) {
        const targetFocusId = pendingFocusIdRef.current;
        pendingFocusIdRef.current = null;
        if (curProjected.nodes.some((n) => n.id === targetFocusId)) {
          try {
            await graph.focusElement(targetFocusId);
          } catch {
            /* ignore */
          }
        }
      }

      try {
        const z = graph.getZoom();
        if (Number.isFinite(z)) setZoomTier(zoomToTier(z));
      } catch {
        /* ignore */
      }
      setLoading(false);
    };

    run().catch((e: unknown) => {
      if (disposed) return;
      setError(errText(e));
      setLoading(false);
    });

    const ro = new ResizeObserver(() => {
      const g = graphRef.current;
      if (g && el.clientWidth > 0 && el.clientHeight > 0) {
        try {
          g.resize(el.clientWidth, el.clientHeight);
        } catch {
          /* graph may be mid-destroy */
        }
      }
    });
    ro.observe(el);

    return () => {
      disposed = true;
      if (zoomRaf) cancelAnimationFrame(zoomRaf);
      ro.disconnect();
      if (graph) {
        try {
          const z = graph.getZoom();
          const pos = graph.getPosition();
          if (Number.isFinite(z)) {
            savedViewportRef.current = { renderKey, zoom: z, pos: [pos[0] ?? 0, pos[1] ?? 0] };
          }
        } catch {
          /* ignore */
        }
      }
      graphRef.current = null;
      if (graph) {
        // @antv/g6 v5 Minimap uses @antv/util debounce (no .cancel()) and does not guard
        // renderMinimap/renderMask after destroy(). Neutralize them before destroy() so any
        // pending 128ms timer becomes a safe no-op instead of reading context.model.getData().
        try {
          const minimap = graph.getPluginInstance("revlab-minimap") as
            | {
                onRender?: { cancel?: () => void };
                onTransform?: { cancel?: () => void };
                onDraw?: { cancel?: () => void };
                renderMinimap?: () => void;
                renderMask?: () => void;
                updateMask?: () => void;
              }
            | undefined;
          if (minimap) {
            minimap.onRender?.cancel?.();
            minimap.onTransform?.cancel?.();
            minimap.onDraw?.cancel?.();
            minimap.renderMinimap = () => undefined;
            minimap.renderMask = () => undefined;
            minimap.updateMask = () => undefined;
          }
        } catch {
          /* ignore */
        }
      }
      try {
        graph?.destroy();
      } catch {
        /* destroying during an in-flight render can throw; the canvas is gone either way */
      }
    };
  }, [renderKey, dark]);

  // Selection + diff + flow/path + topic lens + research-line states on both super-nodes and expanded method cards.
  React.useEffect(() => {
    const g = graphRef.current;
    if (!g || loading) return;
    const states: Record<string, string[]> = {};
    const hlState = highlight ? `hl_${highlight.kind}` : null;
    const lensActive = topicLens !== "feature-trace" && lensHighlightedIds.size > 0;
    const lensState = LENS_ACCENT[topicLens].g6State;
    const cullDenseFarLabels = zoomTier === "far" && projected.nodes.length > 140;

    for (const n of projected.nodes) {
      const s: string[] = [];
      const members = n.memberIds;
      const inHl = highlight ? members.some((id) => highlight.nodes.has(id)) : false;
      const inLens = lensActive && members.some((id) => lensHighlightedIds.has(id));
      const isDiffAdded = diffActive && members.some((id) => diffAddedIds.has(id));
      const isDiffMigrated = diffActive && !isDiffAdded && members.some((id) => diffMigratedIds.has(id));
      const isDiffChanged =
        diffActive && !isDiffAdded && !isDiffMigrated && members.some((id) => diffChangedIds.has(id));
      const isDiffMember = isDiffAdded || isDiffMigrated || isDiffChanged;
      const isSearchMatched = members.some((id) => view.matched.has(id));
      const isResearchMatched = members.some((id) => researchMatchedIds.has(id));
      const isSelected = selectedId !== null && members.includes(selectedId);

      if (highlight) {
        if (inHl) {
          s.push(hlState as string);
          if (inLens && lensState) s.push(lensState);
        } else if (isDiffMember) {
          s.push("lens_dim");
        } else if (inLens && lensState) {
          s.push("lens_dim", lensState);
        } else if (!isSelected) {
          s.push("dim");
        }
      } else if (diffActive) {
        if (!isDiffMember && !isSelected && !inLens) s.push("diff_dim");
        if (inLens && lensState) s.push(lensState);
      } else if (lensActive) {
        if (inLens && lensState) s.push(lensState);
        else if (!isSelected) s.push("lens_dim");
      }

      if (isResearchMatched) s.push("research_match");
      if (isDiffAdded) s.push("diff_added");
      else if (isDiffMigrated) s.push("diff_migrated");
      else if (isDiffChanged) s.push("diff_changed");
      if (isSelected) s.push("selected");

      // Never hide labels on collapsed module super-nodes; only cull non-priority method cards when zoomed far out on dense graphs.
      if (!n.isSuper && cullDenseFarLabels) {
        const isPriority =
          isSelected ||
          isSearchMatched ||
          inHl ||
          inLens ||
          isDiffMember ||
          isResearchMatched ||
          n.hasEntry ||
          n.hits > 0;
        if (!isPriority) s.push("label_hidden");
      }

      states[n.id] = s;
    }

    for (const e of projected.edges) {
      if (highlight) {
        const edgeInHl = e.rawEdgeKeys.some((k) => highlight.edges.has(k));
        states[e.id] = [edgeInHl ? (hlState as string) : "dim"];
      } else if (diffActive) {
        const touchesDiff = e.rawPairs.some(
          ([src, dst]) =>
            diffAddedIds.has(src) ||
            diffChangedIds.has(src) ||
            diffMigratedIds.has(src) ||
            diffAddedIds.has(dst) ||
            diffChangedIds.has(dst) ||
            diffMigratedIds.has(dst),
        );
        states[e.id] = touchesDiff ? [] : ["lens_dim"];
      } else if (lensActive) {
        const touchesLens = e.rawPairs.some(([src, dst]) => lensHighlightedIds.has(src) || lensHighlightedIds.has(dst));
        states[e.id] = touchesLens ? [] : ["lens_dim"];
      } else {
        states[e.id] = [];
      }
    }

    void g.setElementState(states).catch(() => undefined);
  }, [
    selectedId,
    highlight,
    topicLens,
    lensHighlightedIds,
    diffActive,
    diffAddedIds,
    diffChangedIds,
    diffMigratedIds,
    researchMatchedIds,
    zoomTier,
    loading,
    projected,
    view.matched,
  ]);

  React.useEffect(() => {
    const g = graphRef.current;
    if (!g || loading || !fitViewSeq) return;
    void g.fitView().catch(() => undefined);
  }, [fitViewSeq, loading]);

  React.useEffect(() => {
    if (!centerRequest || centerRequest.lane) return;
    const method = view.methods.find((m) => m.id === centerRequest.id);
    if (!method) return;
    const pkg = packageOf(method);
    const displayId = projected.memberToDisplayId.get(method.id);
    // If target node sits inside a collapsed super-node, expand ONLY that module and focus once rendered.
    if (displayId && displayId !== method.id) {
      pendingFocusIdRef.current = method.id;
      setExpandedModules((prev) => {
        if (prev.has(pkg)) return prev;
        const next = new Set(prev);
        next.add(pkg);
        return next;
      });
      return;
    }
    const g = graphRef.current;
    if (!g || loading) return;
    void g.focusElement(method.id).catch(() => undefined);
  }, [centerRequest, loading, view.methods, projected.memberToDisplayId, setExpandedModules]);

  return (
    <div className="relative size-full bg-[#f3f4f8] dark:bg-neutral-950">
      <div ref={containerRef} className="size-full" />
      {(topicLens !== "feature-trace" ||
        !!activeLineTitle ||
        diffActive ||
        !!scopeTaskId ||
        hasCombos ||
        !!activeProtectionCategory) && (
        <div className="pointer-events-none absolute top-2 left-2 z-10 max-w-[calc(100%-16px)]">
          <div className="pointer-events-auto flex max-w-full flex-col items-start gap-1.5 text-[11px]">
            <div className="flex max-w-full flex-wrap items-center gap-1.5">
              {hasCombos && (
                <>
                  <button
                    type="button"
                    data-testid="g6-combo-toggle"
                    onClick={handleToggleAllCombos}
                    className="inline-flex h-6 items-center gap-1 rounded-md border bg-card/95 px-2 font-medium text-foreground shadow-sm backdrop-blur transition-colors hover:bg-accent"
                    title={allCombosExpanded ? t("Collapse large module groups") : t("Expand all module groups")}
                  >
                    {allCombosExpanded ? <Minimize2Icon className="size-3" /> : <Maximize2Icon className="size-3" />}
                    <span>{allCombosExpanded ? t("Collapse modules") : t("Expand all")}</span>
                  </button>
                  {expandedModuleCount > 0 && !allCombosExpanded && (
                    <button
                      type="button"
                      data-testid="g6-collapse-expanded"
                      onClick={handleCollapseModules}
                      className="inline-flex h-6 items-center gap-1 rounded-md border border-indigo-500/40 bg-card/95 px-2 font-medium text-indigo-700 shadow-sm backdrop-blur transition-colors hover:bg-indigo-500/10 dark:text-indigo-300"
                      title={t("Collapse large module groups")}
                    >
                      <Minimize2Icon className="size-3" />
                      <span>{t("Collapse modules")}</span>
                      <span className="font-mono text-[10px] opacity-75 tabular-nums">({expandedModuleCount})</span>
                    </button>
                  )}
                  {expandedModuleCount > 0 &&
                    !allCombosExpanded &&
                    projected.expandedPkgsList.slice(0, 3).map((pkg) => (
                      <button
                        key={pkg}
                        type="button"
                        onClick={() => handleCollapseSingleModule(pkg)}
                        className="inline-flex h-6 max-w-[180px] items-center gap-1 rounded-md border border-border/80 bg-card/95 px-2 font-mono text-[10.5px] text-foreground shadow-sm backdrop-blur transition-colors hover:bg-accent"
                        title={isZh ? `收起模块 ${pkg}` : `Collapse module ${pkg}`}
                      >
                        <span className="truncate">{shortModuleName(pkg, 18)}</span>
                        <XIcon className="size-3 shrink-0 opacity-70" />
                      </button>
                    ))}
                </>
              )}
              {scopeTaskId && (
                <div
                  data-testid="g6-task-scope-pill"
                  className="inline-flex h-6 items-center gap-1.5 rounded-md border border-indigo-500/45 bg-card/95 px-2 font-medium text-indigo-700 shadow-sm backdrop-blur dark:text-indigo-300"
                >
                  <SparklesIcon className="size-3 shrink-0" />
                  <span>{isZh ? `任务 #${scopeTaskId}` : `Task #${scopeTaskId}`}</span>
                  {taskScopeMeta && (
                    <span className="font-mono text-[10px] opacity-80 tabular-nums">
                      {taskScopeMeta.matched_nodes}/{taskScopeMeta.total_target_nodes}
                    </span>
                  )}
                  {onClearScopeTask && (
                    <button
                      type="button"
                      onClick={onClearScopeTask}
                      title={isZh ? "切回目标全景" : "Switch to full target graph"}
                      aria-label={isZh ? "切回目标全景" : "Switch to full target graph"}
                      className="rounded p-0.5 hover:bg-indigo-500/15"
                    >
                      <XIcon className="size-3" />
                    </button>
                  )}
                </div>
              )}
              {diffActive && (
                <div
                  data-testid="g6-diff-pill"
                  className="inline-flex h-6 items-center gap-1.5 rounded-md border border-emerald-500/40 bg-card/95 px-2 font-medium shadow-sm backdrop-blur"
                >
                  <span className="text-foreground">Diff</span>
                  <span className="font-mono text-[10px] text-emerald-600 dark:text-emerald-400">
                    +{diffAddedIds.size}
                  </span>
                  <span className="font-mono text-[10px] text-amber-600 dark:text-amber-400">
                    ~{diffChangedIds.size}
                  </span>
                  {diffMigratedIds.size > 0 && (
                    <span className="font-mono text-[10px] text-sky-600 dark:text-sky-400">
                      ⇄{diffMigratedIds.size}
                    </span>
                  )}
                </div>
              )}
              {topicLens !== "feature-trace" && (
                <button
                  type="button"
                  onClick={onToggleLensHighlightOnly}
                  aria-pressed={lensHighlightOnly}
                  title={t("Lens core only")}
                  className={cn(
                    "inline-flex h-6 items-center gap-1.5 rounded-md border bg-card/95 px-2 font-medium shadow-sm backdrop-blur transition-colors hover:bg-accent",
                    lensHighlightOnly && LENS_ACCENT[topicLens].chip,
                  )}
                >
                  <span className={cn("size-2 shrink-0 rounded-full", LENS_ACCENT[topicLens].dot)} />
                  <span>{topicLensLabel(topicLens)}</span>
                  <span className="font-mono text-[10px] tabular-nums opacity-80">
                    {t("{n} core", { n: lensHighlightedIds.size })}
                  </span>
                  {lensHighlightOnly && <span className="text-[10px] font-semibold">· {t("Lens core only")}</span>}
                </button>
              )}
              {activeLineTitle && researchMatchedIds.size > 0 && (
                <button
                  type="button"
                  onClick={onToggleResearchMatchedOnly}
                  aria-pressed={researchMatchedOnly}
                  title={t(
                    "{title}: {count} text matches. This count is not a measure of progress or verified conclusions.",
                    { title: activeLineTitle, count: researchMatchedIds.size },
                  )}
                  className={cn(
                    "inline-flex h-6 max-w-[min(300px,100%)] items-center gap-1.5 rounded-md border bg-card/95 px-2 font-medium shadow-sm backdrop-blur transition-colors hover:bg-accent",
                    researchMatchedOnly
                      ? "border-indigo-500/50 bg-indigo-500/12 text-indigo-700 dark:text-indigo-300"
                      : "border-indigo-500/30 text-indigo-700 dark:text-indigo-300",
                  )}
                >
                  <GitBranchIcon className="size-3 shrink-0" />
                  <span className="truncate">{activeLineTitle}</span>
                  <span className="shrink-0 font-mono text-[10px] tabular-nums">
                    {t("Text matches: {count}", { count: researchMatchedIds.size })}
                  </span>
                </button>
              )}
              {activeLineTitle && researchMatchedIds.size === 0 && (
                <div className="inline-flex h-6 max-w-[min(340px,100%)] items-center gap-1.5 rounded-md border border-border/70 bg-card/90 px-2 text-muted-foreground shadow-sm backdrop-blur">
                  <GitBranchIcon className="size-3 shrink-0 opacity-70" />
                  <span className="truncate">
                    {isZh
                      ? `研究线「${activeLineTitle}」· 文本匹配 0 个节点`
                      : `Line "${activeLineTitle}" · 0 text matches`}
                  </span>
                </div>
              )}
            </div>
            {(topicLens === "protection-map" || !!activeProtectionCategory) && protectionSummary && (
              <ProtectionPostureStrip
                summary={protectionSummary}
                activeCategory={activeProtectionCategory}
                onToggleCategory={onToggleProtectionCategory}
              />
            )}
          </div>
        </div>
      )}
      <div className="pointer-events-none absolute top-2 right-2">
        <div className="pointer-events-auto">
          <GraphLegend view={view} />
        </div>
      </div>
      {loading && (
        <div className="absolute inset-0 flex items-center justify-center gap-2 text-muted-foreground text-sm">
          <Loader2Icon className="size-4 animate-spin" />
          {t("Laying out {n} methods…", { n: view.methods.length })}
        </div>
      )}
      {error && (
        <div className="absolute inset-x-4 top-16 rounded-md border border-red-500/40 bg-red-500/5 px-3 py-2 text-red-600 text-xs dark:text-red-400">
          {t("G6 renderer failed: {error}", { error })}
        </div>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Detail panel: semantics · static evidence · decompiled source · runtime
// evidence · captured traffic
// ---------------------------------------------------------------------------

function PanelSection({
  icon: SectionIcon,
  title,
  meta,
  action,
  children,
  bodyClassName,
}: {
  icon: Icon;
  title: string;
  meta?: React.ReactNode;
  action?: React.ReactNode;
  children: React.ReactNode;
  bodyClassName?: string;
}) {
  return (
    <section className="border-b last:border-b-0">
      <header className="sticky top-0 z-[1] flex items-center gap-2 bg-muted/40 px-3 py-1.5 backdrop-blur">
        <SectionIcon className="size-3.5 shrink-0 text-muted-foreground" />
        <span className="font-semibold text-xs">{title}</span>
        {meta && <span className="min-w-0 truncate text-[11px] text-muted-foreground">{meta}</span>}
        {action && <span className="ml-auto shrink-0">{action}</span>}
      </header>
      <div className={cn("overflow-auto", bodyClassName)}>{children}</div>
    </section>
  );
}

function CopyButton({ text, className }: { text: string; className?: string }) {
  const [copied, setCopied] = React.useState(false);
  return (
    <Button
      size="icon"
      variant="ghost"
      className={cn("size-6", className)}
      title={t("Copy")}
      aria-label={t("Copy")}
      onClick={() => {
        void copyText(text).then((ok) => {
          if (!ok) return;
          setCopied(true);
          setTimeout(() => setCopied(false), 1200);
        });
      }}
    >
      {copied ? <CheckIcon className="size-3.5 text-emerald-500" /> : <CopyIcon className="size-3.5" />}
    </Button>
  );
}

function SourceView({ code, highlight }: { code: string; highlight?: string }) {
  const lines = React.useMemo(() => code.replace(/\r\n/g, "\n").split("\n"), [code]);
  return (
    <pre className="min-w-max py-2 font-mono text-[11.5px] leading-[1.55]">
      {lines.map((line, i) => (
        <div
          // biome-ignore lint/suspicious/noArrayIndexKey: lines are positional and never reorder.
          key={i}
          className={cn("flex", highlight && line.includes(highlight) && "bg-amber-500/10")}
        >
          <span className="w-10 shrink-0 select-none pr-3 text-right text-muted-foreground/60">{i + 1}</span>
          <span className="whitespace-pre pr-4">{line || " "}</span>
        </div>
      ))}
    </pre>
  );
}

// Frida/Unidbg stack frames look like "at com.x.Y.m(Y.java:12)" or "libfoo.so!sub_1234+0x10".
function normalizeFrame(frame: string): string {
  return frame
    .trim()
    .replace(/^at\s+/, "")
    .replace(/\(.*\)$/, "")
    .replace(/\+0x[0-9a-f]+$/i, "")
    .trim();
}

function TraceSampleView({
  sample,
  readable,
  index,
  defaultOpen,
  resolveFrame,
  onJump,
}: {
  sample: TracePresentation;
  readable: boolean;
  index: number;
  defaultOpen: boolean;
  resolveFrame: (frame: string) => string | undefined;
  onJump: (id: string) => void;
}) {
  const summary = (
    <>
      <span className="font-mono text-muted-foreground">#{index + 1}</span>
      {sample.timestamp !== undefined && <span className="font-mono">{formatTime(sample.timestamp)}</span>}
      {sample.thread && (
        <Badge variant="outline" className="h-4 px-1 font-mono text-[10px]">
          {sample.thread}
        </Badge>
      )}
      {sample.hook_engine && (
        <Badge variant="secondary" className="h-4 px-1 text-[10px]">
          {sample.hook_engine}
        </Badge>
      )}
      {sample.ret !== undefined && (
        <span className="ml-auto max-w-[45%] truncate font-mono text-muted-foreground" title={sample.ret}>
          → {sample.ret}
        </span>
      )}
    </>
  );
  if (!readable) {
    return (
      <div
        data-testid="detail-unavailable"
        className="space-y-1 border-b px-3 py-2 text-xs text-muted-foreground last:border-b-0"
      >
        <div className="flex flex-wrap items-center gap-2 text-[11px]">{summary}</div>
        <p>{t("No expandable details for this record.")}</p>
      </div>
    );
  }
  return (
    <details open={defaultOpen} className="group border-b last:border-b-0">
      <summary className="flex cursor-pointer list-none items-center gap-2 px-3 py-1.5 text-[11px] hover:bg-muted/50 [&::-webkit-details-marker]:hidden">
        <ChevronRightIcon className="size-3 text-muted-foreground transition-transform group-open:rotate-90" />
        {summary}
      </summary>
      <div className="space-y-2 px-3 pb-2.5">
        {((sample.args?.length ?? 0) > 0 || sample.ret !== undefined) && (
          <table className="w-full font-mono text-[11px]">
            <tbody>
              {(sample.args ?? []).map((arg, i) => (
                // biome-ignore lint/suspicious/noArrayIndexKey: argument slots are positional.
                <tr key={i} className="align-top">
                  <td className="w-10 pr-2 text-muted-foreground">arg{i}</td>
                  <td className="break-all">{arg}</td>
                </tr>
              ))}
              {sample.ret !== undefined && (
                <tr className="align-top">
                  <td className="w-10 pr-2 text-muted-foreground">ret</td>
                  <td className="break-all text-emerald-700 dark:text-emerald-300">{sample.ret}</td>
                </tr>
              )}
            </tbody>
          </table>
        )}
        {sample.raw && (
          <pre
            data-testid="trace-raw"
            className="max-h-64 overflow-auto whitespace-pre-wrap break-all rounded bg-muted/40 p-2 font-mono text-xs"
          >
            {sample.raw}
          </pre>
        )}
        {sample.stack && sample.stack.length > 0 && (
          <ol className="rounded-md bg-muted/40 py-1 font-mono text-[10.5px]">
            {sample.stack.map((frame, i) => {
              const target = resolveFrame(frame);
              return (
                // biome-ignore lint/suspicious/noArrayIndexKey: stack frames are positional and may repeat.
                <li key={i} className="flex gap-2 px-2 py-0.5">
                  <span className="w-5 shrink-0 text-right text-muted-foreground/70">{i}</span>
                  {target ? (
                    <button
                      type="button"
                      className="truncate text-left text-blue-600 hover:underline dark:text-blue-400"
                      title={t("Jump to {frame}", { frame })}
                      onClick={() => onJump(target)}
                    >
                      {frame}
                    </button>
                  ) : (
                    <span className="truncate" title={frame}>
                      {frame}
                    </span>
                  )}
                </li>
              );
            })}
          </ol>
        )}
      </div>
    </details>
  );
}

function statusTone(code?: number): string {
  if (!code) return "text-muted-foreground";
  if (code >= 500) return "text-red-600 dark:text-red-400";
  if (code >= 400) return "text-amber-600 dark:text-amber-400";
  if (code >= 300) return "text-sky-600 dark:text-sky-400";
  return "text-emerald-600 dark:text-emerald-400";
}

const EVIDENCE_ICON: Record<CallGraphEvidenceLink["kind"], Icon> = {
  traffic: NetworkIcon,
  evidence: FileTextIcon,
  finding: FlagIcon,
  file: FileTextIcon,
};

function EvidenceRow({ link }: { link: CallGraphEvidenceLink }) {
  const RowIcon = EVIDENCE_ICON[link.kind] ?? FileTextIcon;
  const body = (
    <>
      <RowIcon className="mt-0.5 size-3.5 shrink-0 text-muted-foreground" />
      <div className="min-w-0 flex-1">
        <div className="flex items-center gap-1.5">
          {link.method && (
            <span className="rounded bg-neutral-500/15 px-1 font-bold font-mono text-[10px]">{link.method}</span>
          )}
          {link.status_code !== undefined && (
            <span className={cn("font-mono font-semibold text-[10px]", statusTone(link.status_code))}>
              {link.status_code}
            </span>
          )}
          <span className="truncate font-medium text-xs">{link.label}</span>
        </div>
        {link.url && (
          <div className="truncate font-mono text-[10.5px] text-muted-foreground" title={link.url}>
            {link.url}
          </div>
        )}
      </div>
      {link.timestamp !== undefined && (
        <span className="shrink-0 font-mono text-[10px] text-muted-foreground">{formatTime(link.timestamp)}</span>
      )}
      {link.href && <ExternalLinkIcon className="mt-0.5 size-3 shrink-0 text-muted-foreground" />}
    </>
  );
  const cls = "flex items-start gap-2 border-b px-3 py-1.5 last:border-b-0";
  return link.href ? (
    <a href={link.href} target="_blank" rel="noreferrer" className={cn(cls, "hover:bg-muted/50")}>
      {body}
    </a>
  ) : (
    <div className={cls}>{body}</div>
  );
}

type EvidenceKind = "url" | "path" | "offset" | "import" | "string";

// The static pass writes evidence as plain strings; classify by shape so the
// panel can say "this is a URL" without the writer agreeing on a schema.
function classifyEvidence(s: string): EvidenceKind {
  const v = s.trim();
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(v)) return "url";
  if (/^(?:[+@]?0x[0-9a-f]+|[a-z0-9_.-]+\+0x[0-9a-f]+)$/i.test(v)) return "offset";
  if (/^(?:\/|~\/|[a-z]:\\)/i.test(v) || /\.(?:so|dex|db|xml|json|plist|dylib|dll|sqlite|txt|apk)$/i.test(v))
    return "path";
  if (/!|::|^Java_|^_?[A-Za-z_][\w$]*\(|^(?:imp|import)[:.]/.test(v)) return "import";
  return "string";
}

function evidenceKindMeta(k: EvidenceKind): { label: string; icon: Icon; chip: string } {
  switch (k) {
    case "url":
      return { label: t("URL"), icon: GlobeIcon, chip: "bg-blue-500/10 text-blue-700 dark:text-blue-300" };
    case "path":
      return { label: t("Path"), icon: FileTextIcon, chip: "bg-emerald-500/10 text-emerald-700 dark:text-emerald-300" };
    case "offset":
      return { label: t("Offset"), icon: CrosshairIcon, chip: "bg-rose-500/10 text-rose-700 dark:text-rose-300" };
    case "import":
      return { label: t("Import"), icon: CodeIcon, chip: "bg-violet-500/10 text-violet-700 dark:text-violet-300" };
    case "string":
      return { label: t("String"), icon: QuoteIcon, chip: "bg-neutral-500/10 text-neutral-700 dark:text-neutral-300" };
  }
}

function StaticEvidenceList({ items }: { items: string[] }) {
  return (
    <ul className="divide-y">
      {items.map((s, i) => {
        const m = evidenceKindMeta(classifyEvidence(s));
        const KindIcon = m.icon;
        return (
          // biome-ignore lint/suspicious/noArrayIndexKey: evidence strings may repeat; order is the writer's.
          <li key={i} className="group/ev flex items-center gap-2 px-3 py-1">
            <span
              className={cn(
                "inline-flex w-[68px] shrink-0 items-center gap-1 rounded px-1 py-0.5 font-medium text-[10px]",
                m.chip,
              )}
            >
              <KindIcon className="size-3" />
              {m.label}
            </span>
            <span className="min-w-0 flex-1 truncate font-mono text-[11px]" title={s}>
              {s}
            </span>
            <CopyButton text={s} className="opacity-0 group-hover/ev:opacity-100" />
          </li>
        );
      })}
    </ul>
  );
}

type InspectorTab = "details" | "evidence" | "ai";

function NodeInspectorPanel({
  node,
  data,
  layer,
  anchors,
  evidenceFlags,
  protectionCategories,
  protectionSummary,
  target,
  lens,
  activeLine,
  businessProjectId,
  onSelectLine,
  onResearchMutated,
  onLaunchNodeAITask,
  onSelect,
  onSetAnchor,
  onLaunch,
  onClose,
}: {
  node: CallGraphNode;
  data: CallGraphData;
  layer: CallGraphLayer;
  anchors: { a: string | null; b: string | null };
  evidenceFlags?: RevlabEvidenceFlags;
  protectionCategories?: string[];
  protectionSummary?: RevlabProtectionPostureSummary | null;
  target?: RevlabTarget | null;
  lens: RevlabTopicLens;
  activeLine?: RevlabResearchLine;
  businessProjectId?: string;
  onSelectLine?: (lineId: string) => void;
  onResearchMutated?: () => void;
  onLaunchNodeAITask?: (prompt: string, title: string) => void;
  onSelect: (id: string) => void;
  onSetAnchor: (anchor: Anchor, id: string) => void;
  onLaunch: () => void;
  onClose: () => void;
}) {
  const runtimeSession = useRuntimeSession();
  const isZh = locale === "zh-CN";
  const [tab, setTab] = React.useState<InspectorTab>("details");
  const nodeProtectionItems = React.useMemo(() => {
    if (!protectionCategories?.length) return [];
    const all = normalizeProtectionCategories(protectionSummary);
    const byCat = new Map(all.map((x) => [x.category, x]));
    return protectionCategories.map((cat) => {
      const found = byCat.get(cat);
      return {
        category: cat,
        label: protectionCategoryDisplayLabel(cat, found),
        signals: found?.matched_signals ?? [],
        status: found?.status ?? "detected",
      };
    });
  }, [protectionCategories, protectionSummary]);
  const meta = langMeta(node.language);
  const lm = layerMeta(layer);
  const byId = React.useMemo(() => new Map(data.nodes.map((n) => [n.id, n])), [data.nodes]);
  const { callers, callees } = React.useMemo(() => {
    const callers: Array<{ node: CallGraphNode; edge: CallGraphEdge }> = [];
    const callees: Array<{ node: CallGraphNode; edge: CallGraphEdge }> = [];
    for (const e of data.edges) {
      if (e.target === node.id) {
        const n = byId.get(e.source);
        if (n) callers.push({ node: n, edge: e });
      }
      if (e.source === node.id) {
        const n = byId.get(e.target);
        if (n) callees.push({ node: n, edge: e });
      }
    }
    const byHits = (a: { edge: CallGraphEdge }, b: { edge: CallGraphEdge }) => b.edge.hit_count - a.edge.hit_count;
    return { callers: callers.sort(byHits), callees: callees.sort(byHits) };
  }, [data.edges, byId, node.id]);

  // symbol / label → node id, to turn stack frames into graph links.
  const frameIndex = React.useMemo(() => {
    const m = new Map<string, string>();
    for (const n of data.nodes) {
      if (n.symbol) m.set(n.symbol, n.id);
      if (n.class_name) m.set(`${n.class_name}.${n.label}`, n.id);
    }
    return m;
  }, [data.nodes]);
  const resolveFrame = React.useCallback((f: string) => frameIndex.get(normalizeFrame(f)), [frameIndex]);

  const samples = summarizeDetails(
    Array.isArray(node.trace_samples) ? node.trace_samples.map(presentTrace) : [],
    traceHasBody,
  );
  const evidence = Array.isArray(node.evidence_links) ? node.evidence_links : [];
  const traffic = evidence.filter((l) => l.kind === "traffic");
  const otherEvidence = evidence.filter((l) => l.kind !== "traffic");
  const staticEvidence = asStringList(node.static_evidence);
  const raw = rawSignature(node);
  const evidenceTotal = staticEvidence.length + samples.readable + evidence.length;

  const neighborChip = (n: CallGraphNode, e: CallGraphEdge) => {
    const v = edgeVisual(e);
    return (
      <button
        key={`${e.id}`}
        type="button"
        onClick={() => onSelect(n.id)}
        className="inline-flex max-w-full items-center gap-1 rounded-md border px-1.5 py-0.5 text-[10.5px] hover:bg-muted"
        title={`${rawSignature(n)} · ${edgeKindLabel(e.kind)}`}
      >
        <span className="size-1.5 shrink-0 rounded-full" style={{ backgroundColor: v.stroke }} />
        <span className={cn("truncate", !n.semantic_name && "font-mono")}>{displayName(n)}</span>
        {e.hit_count > 0 && <span className="shrink-0 text-muted-foreground">×{formatCount(e.hit_count)}</span>}
      </button>
    );
  };

  const isA = anchors.a === node.id;
  const isB = anchors.b === node.id;

  return (
    <div className="flex min-h-0 w-full min-w-0 flex-1 flex-col overflow-hidden">
      {/* Pinned compact node header */}
      <div className="shrink-0 border-b px-3 py-2.5">
        <div className="flex items-start gap-2">
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-1">
              <span className={cn("rounded border px-1 py-px font-bold font-mono text-[10px]", meta.chip)}>
                {meta.label}
              </span>
              <span
                className="inline-flex items-center gap-1 rounded px-1.5 py-px font-semibold text-[10px]"
                style={{ backgroundColor: `${lm.hex}1a`, color: lm.hex }}
              >
                <lm.icon className="size-3" />
                {lm.label}
              </span>
              <BehaviorBadge behavior={node.behavior} />
              {node.process_zone && (
                <span className="rounded border border-dashed px-1 font-mono text-[10px] text-muted-foreground">
                  {node.process_zone}
                </span>
              )}
              {isA && <AnchorBadge anchor="A" className="size-4 text-[9px] ring-0" />}
              {isB && <AnchorBadge anchor="B" className="size-4 text-[9px] ring-0" />}
            </div>
            <h3
              className={cn(
                "mt-1.5 break-words font-semibold text-sm leading-snug",
                !node.semantic_name && "font-mono text-[13px]",
              )}
            >
              {displayName(node)}
            </h3>
            <div className="mt-0.5 flex items-center gap-1 font-mono text-[10.5px] text-muted-foreground">
              <span className="min-w-0 truncate" title={raw}>
                {raw}
                {node.address && !raw.includes(node.address) && ` @ ${node.address}`}
              </span>
              <CopyButton text={raw} className="size-5 shrink-0" />
            </div>
          </div>
          <Button
            size="icon"
            variant="ghost"
            className="size-6 shrink-0"
            title={t("Close")}
            aria-label={t("Close")}
            onClick={onClose}
          >
            <XIcon className="size-3.5" />
          </Button>
        </div>
      </div>

      {/* 3-Tab Inspector Bar: Details | Evidence | AI */}
      <div role="tablist" className="flex shrink-0 items-center gap-1 border-b bg-muted/20 px-2.5 py-1.5">
        {(
          [
            { id: "details", label: t("Details") },
            { id: "evidence", label: t("Evidence"), count: evidenceTotal },
            { id: "ai", label: "AI" },
          ] as Array<{ id: InspectorTab; label: string; count?: number }>
        ).map((item) => (
          <button
            key={item.id}
            type="button"
            role="tab"
            aria-selected={tab === item.id}
            onClick={() => setTab(item.id)}
            className={cn(
              "inline-flex h-6 flex-1 items-center justify-center gap-1 rounded-md px-2 text-xs font-medium transition-colors",
              tab === item.id
                ? "bg-background text-foreground shadow-xs ring-1 ring-border"
                : "text-muted-foreground hover:text-foreground",
            )}
          >
            <span>{item.label}</span>
            {item.count !== undefined && item.count > 0 && (
              <span className="font-mono text-[10px] text-muted-foreground tabular-nums">{item.count}</span>
            )}
            {item.id === "evidence" && evidenceFlags?.conflict && (
              <span className="size-1.5 rounded-full bg-destructive" />
            )}
          </button>
        ))}
      </div>

      {/* Single vertical scroll body */}
      <div className="min-h-0 flex-1 overflow-y-auto">
        {tab === "details" && (
          <div className="min-w-0">
            <div className="space-y-2 border-b p-3">
              {node.summary && (
                <p className="rounded-lg bg-muted/40 px-2.5 py-2 text-xs text-foreground/90 leading-relaxed">
                  {node.summary}
                </p>
              )}
              <div className="flex flex-wrap gap-1">
                {node.hit_count > 0 ? (
                  <Badge className="h-5 gap-1 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300">
                    <ZapIcon className="size-3" />
                    {t("{n} hits", { n: formatCount(node.hit_count) })}
                  </Badge>
                ) : (
                  <Badge variant="outline" className="h-5">
                    {t("Static only")}
                  </Badge>
                )}
                {node.first_hit_at !== undefined && (
                  <Badge variant="outline" className="h-5 font-mono">
                    {t("First hit {time}", { time: formatTime(node.first_hit_at) })}
                  </Badge>
                )}
                {node.is_entry && (
                  <Badge variant="outline" className="h-5">
                    {t("Entry point")}
                  </Badge>
                )}
                {node.is_jni_bridge && (
                  <Badge className="h-5 bg-fuchsia-500/15 text-fuchsia-700 dark:text-fuchsia-300">
                    {t("JNI bridge")}
                  </Badge>
                )}
                {node.is_obfuscated && (
                  <Badge className="h-5 bg-amber-500/15 text-amber-700 dark:text-amber-300">{t("Obfuscated")}</Badge>
                )}
                {asStringList(node.tags).map((tag) => (
                  <Badge key={tag} variant="secondary" className="h-5 font-normal">
                    #{tag}
                  </Badge>
                ))}
              </div>
              <div className="flex flex-wrap gap-1.5 pt-0.5">
                <Button
                  size="xs"
                  variant={isA ? "default" : "outline"}
                  className={cn(isA && "bg-blue-600 text-white hover:bg-blue-600/90")}
                  onClick={() => onSetAnchor("A", node.id)}
                >
                  <span className="font-bold font-mono">A</span>
                  {t("Set as start A")}
                </Button>
                <Button
                  size="xs"
                  variant={isB ? "default" : "outline"}
                  className={cn(isB && "bg-rose-600 text-white hover:bg-rose-600/90")}
                  onClick={() => onSetAnchor("B", node.id)}
                >
                  <span className="font-bold font-mono">B</span>
                  {t("Set as end B")}
                </Button>
                <Button size="xs" variant="ghost" className="ml-auto" onClick={onLaunch}>
                  <SparklesIcon className="text-indigo-500" />
                  {t("AI deep-dive")}
                </Button>
              </div>
            </div>

            {(callers.length > 0 || callees.length > 0) && (
              <div className="space-y-1.5 border-b px-3 py-2">
                {callers.length > 0 && (
                  <div className="flex flex-wrap items-center gap-1">
                    <span className="w-12 shrink-0 text-[11px] text-muted-foreground">{t("Callers")}</span>
                    {callers.slice(0, 12).map(({ node: n, edge }) => neighborChip(n, edge))}
                    {callers.length > 12 && (
                      <span className="text-[11px] text-muted-foreground">+{callers.length - 12}</span>
                    )}
                  </div>
                )}
                {callees.length > 0 && (
                  <div className="flex flex-wrap items-center gap-1">
                    <span className="w-12 shrink-0 text-[11px] text-muted-foreground">{t("Callees")}</span>
                    {callees.slice(0, 12).map(({ node: n, edge }) => neighborChip(n, edge))}
                    {callees.length > 12 && (
                      <span className="text-[11px] text-muted-foreground">+{callees.length - 12}</span>
                    )}
                  </div>
                )}
              </div>
            )}

            <PanelSection
              icon={CodeIcon}
              title={t("Decompiled")}
              meta={node.decompiler}
              action={node.pseudocode ? <CopyButton text={node.pseudocode} /> : undefined}
              bodyClassName="max-h-[420px] bg-neutral-50/60 dark:bg-neutral-950/40"
            >
              {node.pseudocode ? (
                <SourceView code={node.pseudocode} highlight={node.label} />
              ) : (
                <p className="p-3 text-muted-foreground text-xs">
                  {isAndroidTarget(target) || node.language === "java" || node.language === "kotlin"
                    ? t("No decompiled source attached. Run JADX, IDA Pro, or Ghidra on this target to populate it.")
                    : t(
                        "No decompiled source attached. Run IDA Pro, Ghidra, NeverD, or radare2 on this target to populate it.",
                      )}
                </p>
              )}
            </PanelSection>
          </div>
        )}

        {tab === "evidence" && (
          <div className="min-w-0">
            {evidenceFlags && (
              <div className="flex flex-wrap items-center gap-1.5 border-b px-3 py-2 text-[11px]">
                {evidenceFlags.static_fact && <Badge variant="outline">S · {t("Static")}</Badge>}
                {evidenceFlags.dynamic_verified && (
                  <Badge variant="outline" className="bg-emerald-500/15 text-emerald-700 dark:text-emerald-300">
                    D ×{evidenceFlags.dynamic_hit_count ?? node.hit_count}
                  </Badge>
                )}
                {evidenceFlags.inferred && <Badge variant="secondary">? · {t("Inferred by AI")}</Badge>}
                {evidenceFlags.conflict && <Badge variant="destructive">! · {t("Counterevidence")}</Badge>}
                {evidenceFlags.human_reviewed && <Badge variant="outline">✓ · {t("Reviewed")}</Badge>}
                {evidenceFlags.conflict_reason && (
                  <p className="mt-1 w-full rounded bg-destructive/10 px-2 py-1 text-[10.5px] text-destructive">
                    {evidenceFlags.conflict_reason}
                  </p>
                )}
              </div>
            )}
            {nodeProtectionItems.length > 0 && (
              <div className="space-y-1.5 border-b px-3 py-2 text-[11px]">
                <div className="flex items-center gap-1.5 font-medium text-muted-foreground">
                  <ShieldAlertIcon className="size-3.5 text-rose-500" />
                  <span>{isZh ? "命中防护维度与信号" : "Matched protection posture & signals"}</span>
                </div>
                <div className="flex flex-wrap gap-1">
                  {nodeProtectionItems.map((item) => (
                    <Badge
                      key={item.category}
                      variant="outline"
                      className={cn(
                        "h-5 gap-1 px-1.5 text-[10px]",
                        item.status === "detected"
                          ? "border-rose-500/50 bg-rose-500/10 text-rose-700 dark:text-rose-300"
                          : "border-dashed border-amber-500/60 bg-amber-500/10 text-amber-800 dark:text-amber-300",
                      )}
                      title={item.signals.length > 0 ? item.signals.join(", ") : item.label}
                    >
                      <span>{item.label}</span>
                      <span className="opacity-75">· {protectionStatusLabel(item.status)}</span>
                    </Badge>
                  ))}
                </div>
                {nodeProtectionItems.some((item) => item.signals.length > 0) && (
                  <div className="flex flex-wrap gap-1 pt-0.5">
                    {[...new Set(nodeProtectionItems.flatMap((item) => item.signals))].slice(0, 8).map((sig) => (
                      <span
                        key={sig}
                        className="rounded border bg-muted/50 px-1.5 py-px font-mono text-[10px] text-muted-foreground"
                      >
                        {sig}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            )}

            <PanelSection
              icon={ScanSearchIcon}
              title={t("Static evidence")}
              meta={staticEvidence.length ? String(staticEvidence.length) : undefined}
              bodyClassName="max-h-60"
            >
              {staticEvidence.length ? (
                <StaticEvidenceList items={staticEvidence} />
              ) : (
                <p className="p-3 text-muted-foreground text-xs">
                  {t(
                    "No static evidence yet. Quick static mapping attaches key strings, URLs, paths, offsets and imports.",
                  )}
                </p>
              )}
            </PanelSection>

            {runtimeSession && (
              <Button size="xs" variant="outline" onClick={() => runtimeSession.selectNode(node.id)}>
                {t("Prepare runtime experiment for this node")}
              </Button>
            )}
            <PanelSection
              icon={ActivityIcon}
              title={t("Runtime trace")}
              meta={
                samples.total
                  ? t("Showing {shown} of {total} · {readable} with details", {
                      shown: samples.shown.length,
                      total: samples.total,
                      readable: samples.readable,
                    })
                  : undefined
              }
              bodyClassName="max-h-[300px]"
            >
              {samples.total ? (
                samples.shown.map(({ item: s, index: i, readable }) => (
                  <TraceSampleView
                    key={s?.id ?? i}
                    readable={readable}
                    sample={s ?? {}}
                    index={i}
                    defaultOpen={i === 0}
                    resolveFrame={resolveFrame}
                    onJump={onSelect}
                  />
                ))
              ) : (
                <p className="p-3 text-muted-foreground text-xs">
                  {node.hit_count > 0
                    ? t(
                        "Hit at runtime, but no argument snapshot was captured. Hook it with Frida to record arguments.",
                      )
                    : t("Not observed at runtime yet.")}
                </p>
              )}
            </PanelSection>

            <PanelSection
              icon={NetworkIcon}
              title={isMobileTarget(target) ? t(":8788 traffic & evidence") : t("Network traffic & external evidence")}
              meta={evidence.length ? String(evidence.length) : undefined}
            >
              {evidence.length ? (
                <>
                  {traffic.map((l) => (
                    <EvidenceRow key={l.id} link={l} />
                  ))}
                  {otherEvidence.map((l) => (
                    <EvidenceRow key={l.id} link={l} />
                  ))}
                </>
              ) : (
                <p className="p-3 text-muted-foreground text-xs">
                  {isMobileTarget(target)
                    ? t(
                        "No captured request is correlated with this method yet. Route the device via :8788 and exercise the feature.",
                      )
                    : t(
                        "No network traffic or external evidence is correlated with this method yet. Attach packet backtraces or runtime traces to link evidence.",
                      )}
                </p>
              )}
            </PanelSection>
          </div>
        )}

        {tab === "ai" && (
          <div className="min-w-0 p-3">
            {target ? (
              <NodeAIWorkbench
                key={`${target.id}:${node.id}`}
                target={target}
                node={node}
                evidence={evidenceFlags}
                lens={lens}
                activeLine={activeLine}
                businessProjectId={businessProjectId}
                onSelectLine={onSelectLine}
                onResearchMutated={onResearchMutated}
                onLaunchNodeAITask={onLaunchNodeAITask}
              />
            ) : (
              <div className="space-y-2 text-xs text-muted-foreground">
                <p>{t("Feature flows, semantics and evidence")}</p>
                <Button size="sm" variant="outline" className="h-7 w-full gap-1.5 text-xs" onClick={onLaunch}>
                  <SparklesIcon className="size-3.5 text-indigo-500" />
                  {t("AI deep-dive")}
                </Button>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

function FlowInspectorPanel({
  flow,
  index,
  steps,
  focusOnly,
  onFocusOnly,
  onLocate,
  onLaunch,
  onReport,
  onClose,
}: {
  flow: CallGraphFeatureFlow;
  index: number;
  steps: FlowStepView[];
  focusOnly: boolean;
  onFocusOnly: (v: boolean) => void;
  onLocate: (ids: string[]) => void;
  onLaunch: () => void;
  onReport: () => void;
  onClose: () => void;
}) {
  const color = flowColor(flow, index);
  const uid = React.useId();
  const cat = behaviorMeta(flow.category);
  return (
    <div className="flex min-h-0 w-full min-w-0 flex-1 flex-col overflow-hidden">
      <div className="flex shrink-0 items-start gap-2 border-b px-3 py-2.5" style={{ backgroundColor: `${color}0a` }}>
        <span className="mt-1.5 size-2.5 shrink-0 rounded-full" style={{ backgroundColor: color }} />
        <div className="min-w-0 flex-1">
          <h3 className="break-words font-semibold text-sm leading-snug">{flow.title}</h3>
          <div className="mt-1 flex flex-wrap items-center gap-1.5">
            {flow.category &&
              (cat ? (
                <BehaviorBadge behavior={flow.category} />
              ) : (
                <Badge variant="outline" className="h-4 px-1 text-[10px]">
                  {flow.category}
                </Badge>
              ))}
            <span className="font-mono text-[10.5px] text-muted-foreground">
              {t("{n} nodes", { n: flowNodeIds(flow).size })}
            </span>
          </div>
        </div>
        <Button
          size="icon"
          variant="ghost"
          className="size-6 shrink-0"
          title={t("Close")}
          aria-label={t("Close")}
          onClick={onClose}
        >
          <XIcon className="size-3.5" />
        </Button>
      </div>

      <div className="min-h-0 flex-1 space-y-3 overflow-y-auto p-3 text-xs">
        {flow.summary && (
          <p className="rounded-lg bg-muted/40 px-2.5 py-2 text-foreground/90 leading-relaxed">{flow.summary}</p>
        )}

        <div className="flex flex-col gap-2 rounded-lg border bg-muted/20 p-2.5">
          <label htmlFor={`${uid}-only`} className="flex cursor-pointer items-center justify-between gap-2 text-xs">
            <span>{t("Show only this flow")}</span>
            <Switch id={`${uid}-only`} size="sm" checked={focusOnly} onCheckedChange={onFocusOnly} />
          </label>
          <div className="grid grid-cols-2 gap-1.5">
            <Button size="sm" variant="outline" className="h-7 gap-1 text-[11px]" onClick={onReport}>
              <FileDownIcon className="size-3" />
              {t("Flow report")}
            </Button>
            <Button size="sm" variant="outline" className="h-7 gap-1 text-[11px]" onClick={onLaunch}>
              <SparklesIcon className="size-3 text-indigo-500" />
              {t("AI deep-dive")}
            </Button>
          </div>
        </div>

        {steps.length > 0 && (
          <div className="space-y-1.5">
            <div className="font-semibold text-[11px] text-muted-foreground">
              {t("Feature flows")} ({steps.length})
            </div>
            <ol className="space-y-1">
              {steps.map((s, i) => (
                <li key={s.key}>
                  <button
                    type="button"
                    disabled={!s.nodeIds.length}
                    onClick={() => onLocate(s.nodeIds)}
                    className="flex w-full items-start gap-2 rounded-md border bg-background px-2 py-1.5 text-left transition-colors hover:bg-muted/60 disabled:cursor-default disabled:opacity-60"
                  >
                    <span
                      className="mt-0.5 inline-flex size-4 shrink-0 items-center justify-center rounded font-bold font-mono text-[9px] text-white"
                      style={{ backgroundColor: color }}
                    >
                      {i + 1}
                    </span>
                    <span className="min-w-0 flex-1">
                      <span className="block break-words font-medium leading-snug">{s.title}</span>
                      {s.detail && (
                        <span className="mt-0.5 block break-words text-[10.5px] text-muted-foreground leading-snug">
                          {s.detail}
                        </span>
                      )}
                    </span>
                    {s.nodeIds.length > 0 && <ArrowRightIcon className="mt-1 size-3 shrink-0 text-muted-foreground" />}
                  </button>
                </li>
              ))}
            </ol>
          </div>
        )}
      </div>
    </div>
  );
}

type DiffOverlayInput = RevlabDiffOverlay;

function DiffInspectorPanel({
  diff,
  onLocate,
  onClear,
  onClose,
}: {
  diff: DiffOverlayInput;
  onLocate: (id: string) => void;
  onClear?: () => void;
  onClose: () => void;
}) {
  const isZh = locale === "zh-CN";
  const migratedList = React.useMemo(
    () =>
      (diff.migrated ?? [])
        .map((m) => ({
          oldId: m.old_node_id || m.old_id || "",
          newId: m.new_node_id || m.new_id || "",
          name: m.name || "",
          reason: m.reason || "",
        }))
        .filter((m) => Boolean(m.newId || m.oldId)),
    [diff.migrated],
  );
  const migratedNewSet = React.useMemo(() => new Set(migratedList.map((m) => m.newId).filter(Boolean)), [migratedList]);
  const pureChanged = React.useMemo(
    () => diff.changed.filter((id) => !migratedNewSet.has(id)),
    [diff.changed, migratedNewSet],
  );
  return (
    <div className="flex min-h-0 w-full min-w-0 flex-1 flex-col overflow-hidden">
      <div className="flex shrink-0 items-center justify-between gap-2 border-b bg-primary/5 px-3 py-2.5">
        <div className="min-w-0">
          <div className="truncate font-semibold text-xs">{t("Regression Diff Overlay")}</div>
          <div className="truncate text-[11px] text-muted-foreground">{diff.label}</div>
        </div>
        <div className="flex shrink-0 items-center gap-1">
          {onClear && (
            <Button size="xs" variant="outline" onClick={onClear}>
              {t("Clear")}
            </Button>
          )}
          <Button
            size="icon"
            variant="ghost"
            className="size-6"
            title={t("Close")}
            aria-label={t("Close")}
            onClick={onClose}
          >
            <XIcon className="size-3.5" />
          </Button>
        </div>
      </div>
      <div className="min-h-0 flex-1 space-y-3 overflow-y-auto p-3 text-xs">
        {diff.added.length > 0 && (
          <div className="space-y-1">
            <div className="font-medium text-emerald-700 dark:text-emerald-400">
              +{diff.added.length} {isZh ? "新增" : "added"}
            </div>
            <div className="space-y-1">
              {diff.added.map((nid) => (
                <button
                  key={`add:${nid}`}
                  type="button"
                  onClick={() => onLocate(nid)}
                  className="block w-full truncate rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-1 text-left font-mono text-[11px] text-emerald-700 hover:bg-emerald-500/15 dark:text-emerald-300"
                  title={nid}
                >
                  +{nid}
                </button>
              ))}
            </div>
          </div>
        )}
        {migratedList.length > 0 && (
          <div className="space-y-1">
            <div className="font-medium text-sky-700 dark:text-sky-400">
              ⇄{migratedList.length} {isZh ? "迁移节点" : "migrated"}
            </div>
            <div className="space-y-1">
              {migratedList.map((m, idx) => (
                <button
                  key={`mig:${m.oldId}:${m.newId}:${idx}`}
                  type="button"
                  disabled={!m.newId}
                  onClick={() => m.newId && onLocate(m.newId)}
                  className="block w-full rounded border border-sky-500/35 bg-sky-500/10 px-2 py-1 text-left text-[11px] text-sky-800 hover:bg-sky-500/15 disabled:cursor-default disabled:opacity-70 dark:text-sky-300"
                  title={[m.name, m.oldId && m.newId ? `${m.oldId} → ${m.newId}` : m.newId || m.oldId, m.reason]
                    .filter(Boolean)
                    .join("\n")}
                >
                  <div className="truncate font-mono">⇄ {m.name || m.newId || m.oldId}</div>
                  {m.oldId && m.newId && m.oldId !== m.newId && (
                    <div className="truncate font-mono text-[10px] opacity-80">
                      {m.oldId} → {m.newId}
                    </div>
                  )}
                  {m.reason && <div className="truncate text-[10px] opacity-80">{m.reason}</div>}
                </button>
              ))}
            </div>
          </div>
        )}
        {pureChanged.length > 0 && (
          <div className="space-y-1">
            <div className="font-medium text-amber-700 dark:text-amber-400">
              ~{pureChanged.length} {isZh ? "变更" : "changed"}
            </div>
            <div className="space-y-1">
              {pureChanged.map((nid) => (
                <button
                  key={`chg:${nid}`}
                  type="button"
                  onClick={() => onLocate(nid)}
                  className="block w-full truncate rounded border border-amber-500/30 bg-amber-500/10 px-2 py-1 text-left font-mono text-[11px] text-amber-700 hover:bg-amber-500/15 dark:text-amber-300"
                  title={nid}
                >
                  ~{nid}
                </button>
              ))}
            </div>
          </div>
        )}
        {diff.removed.length > 0 && (
          <div className="space-y-1">
            <div className="font-medium text-destructive">
              -{diff.removed.length} {t("removed")}
            </div>
            <p className="rounded bg-destructive/5 px-2 py-1 text-[10.5px] text-muted-foreground leading-snug">
              {isZh
                ? "已移除节点在当前目标调用图中已不存在，因此无法在画布上高亮，仅在此列出以便核对。"
                : "Removed nodes no longer exist in the current target graph so they cannot be highlighted on canvas; listed here for reference."}
            </p>
            <div className="space-y-1">
              {diff.removed.map((nid) => (
                <div
                  key={`rem:${nid}`}
                  className="truncate rounded border border-destructive/30 bg-destructive/5 px-2 py-1 font-mono text-[11px] text-destructive"
                  title={nid}
                >
                  -{nid}
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Popover helpers: node picker · path tracer · report
// ---------------------------------------------------------------------------

function NodePicker({
  nodes,
  layerOf,
  value,
  anchor,
  onChange,
}: {
  nodes: CallGraphNode[];
  layerOf: Map<string, CallGraphLayer>;
  value: string | null;
  anchor: Anchor;
  onChange: (id: string | null) => void;
}) {
  const [open, setOpen] = React.useState(false);
  const [q, setQ] = React.useState("");
  const selected = value ? nodes.find((n) => n.id === value) : undefined;
  const matches = React.useMemo(() => {
    if (!open) return [];
    const query = q.trim().toLowerCase();
    if (query) return nodes.filter((n) => matchesSearch(n, query)).slice(0, 60);
    // Unfiltered: the likely picks first — entries for A, sinks for B.
    const want: CallGraphLayer = anchor === "A" ? "entry" : "sink";
    return [...nodes]
      .sort(
        (a, b) => Number(layerOf.get(b.id) === want) - Number(layerOf.get(a.id) === want) || b.hit_count - a.hit_count,
      )
      .slice(0, 60);
  }, [open, q, nodes, layerOf, anchor]);
  const placeholder = anchor === "A" ? t("Pick start A…") : t("Pick end B…");
  return (
    <Popover open={open} onOpenChange={setOpen}>
      {/* The clear button sits beside the trigger, not inside it: nested buttons are invalid HTML. */}
      <div className="relative w-full min-w-0">
        <PopoverTrigger asChild>
          <button
            type="button"
            className={cn(
              "inline-flex h-7 w-full min-w-0 items-center gap-1.5 rounded-md border bg-background px-1.5 text-left text-xs hover:bg-muted/50",
              selected && "pr-6",
            )}
          >
            <AnchorBadge anchor={anchor} className="size-4 shrink-0 text-[9px] ring-0" />
            <span className={cn("min-w-0 flex-1 truncate", !selected && "text-muted-foreground")}>
              {selected ? displayName(selected) : placeholder}
            </span>
          </button>
        </PopoverTrigger>
        {selected && (
          <button
            type="button"
            aria-label={t("Clear")}
            className="absolute top-1/2 right-1.5 -translate-y-1/2 text-muted-foreground hover:text-foreground"
            onClick={() => onChange(null)}
          >
            <XIcon className="size-3" />
          </button>
        )}
      </div>
      <PopoverContent align="start" className="w-80 p-2">
        <div className="relative">
          <SearchIcon className="absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
          <Input
            autoFocus
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder={t("Name, symbol, behavior, 0xaddr…")}
            className="h-7 pl-8 text-xs"
          />
        </div>
        <div className="mt-1.5 max-h-64 overflow-y-auto">
          {matches.length === 0 && (
            <p className="px-2 py-6 text-center text-muted-foreground text-xs">{t("No matching method.")}</p>
          )}
          {matches.map((n) => {
            const lm = layerMeta(layerOf.get(n.id) ?? "app");
            return (
              <button
                key={n.id}
                type="button"
                onClick={() => {
                  onChange(n.id);
                  setOpen(false);
                }}
                className={cn(
                  "flex w-full items-start gap-2 rounded-md px-2 py-1.5 text-left hover:bg-muted",
                  n.id === value && "bg-muted",
                )}
              >
                <span
                  className="mt-1 size-2 shrink-0 rounded-full"
                  style={{ backgroundColor: lm.hex }}
                  title={lm.label}
                />
                <span className="min-w-0 flex-1">
                  <span className="flex items-center gap-1">
                    <span className={cn("truncate font-medium text-xs", !n.semantic_name && "font-mono")}>
                      {displayName(n)}
                    </span>
                    <BehaviorBadge behavior={n.behavior} compact />
                  </span>
                  <span className="block truncate font-mono text-[10.5px] text-muted-foreground">
                    {rawSignature(n)}
                  </span>
                </span>
                <span className="shrink-0 text-[10px] text-muted-foreground">{lm.label}</span>
              </button>
            );
          })}
        </div>
      </PopoverContent>
    </Popover>
  );
}

function PathPopoverBody({
  nodes,
  layerOf,
  anchors,
  onAnchor,
  onSwap,
  loading,
  onTrace,
  onSinks,
  paths,
  mode,
  index,
  onIndex,
  focusOnly,
  onFocusOnly,
  onClear,
}: {
  nodes: CallGraphNode[];
  layerOf: Map<string, CallGraphLayer>;
  anchors: { a: string | null; b: string | null };
  onAnchor: (anchor: Anchor, id: string | null) => void;
  onSwap: () => void;
  loading: CallGraphPathMode | null;
  onTrace: () => void;
  onSinks: () => void;
  paths: CallGraphPath[];
  mode: CallGraphPathMode | null;
  index: number;
  onIndex: (i: number) => void;
  focusOnly: boolean;
  onFocusOnly: (v: boolean) => void;
  onClear: () => void;
}) {
  const uid = React.useId();
  const n = paths.length;
  const step = (d: 1 | -1) => {
    const order = [-1, ...paths.map((_, i) => i)];
    const pos = order.indexOf(index);
    onIndex(order[(pos + d + order.length) % order.length]);
  };
  const current = index >= 0 ? paths[index] : undefined;
  return (
    <div className="space-y-2.5 text-xs">
      <div className="flex items-center justify-between">
        <span className="flex items-center gap-1.5 font-semibold">
          <RouteIcon className="size-3.5 text-muted-foreground" />
          {t("Path tracing")}
        </span>
        {mode && (
          <Button size="xs" variant="ghost" className="h-6 px-1.5 text-[11px]" onClick={onClear}>
            <XIcon className="size-3" />
            {t("Clear")}
          </Button>
        )}
      </div>

      <div className="space-y-1.5">
        <div className="flex items-center gap-1.5">
          <div className="min-w-0 flex-1">
            <NodePicker
              nodes={nodes}
              layerOf={layerOf}
              value={anchors.a}
              anchor="A"
              onChange={(id) => onAnchor("A", id)}
            />
          </div>
          <Button
            size="icon"
            variant="ghost"
            className="size-7 shrink-0"
            onClick={onSwap}
            title={t("Swap A and B")}
            aria-label={t("Swap A and B")}
            disabled={!anchors.a && !anchors.b}
          >
            <ArrowLeftRightIcon className="size-3.5" />
          </Button>
        </div>
        <NodePicker nodes={nodes} layerOf={layerOf} value={anchors.b} anchor="B" onChange={(id) => onAnchor("B", id)} />
      </div>

      <div className="flex flex-col gap-1.5">
        <Button
          size="sm"
          className="h-7 w-full gap-1.5 text-xs"
          disabled={!anchors.a || !anchors.b || !!loading}
          onClick={onTrace}
        >
          {loading === "pair" ? (
            <Loader2Icon className="size-3.5 animate-spin" />
          ) : (
            <WaypointsIcon className="size-3.5" />
          )}
          {t("Trace path")}
        </Button>
        <Button
          size="sm"
          variant="outline"
          className="h-7 w-full gap-1.5 border-red-500/40 text-xs text-red-700 hover:bg-red-500/10 dark:text-red-300"
          disabled={!!loading}
          onClick={onSinks}
          title={t("Every path from an entry point to a sensitive system behavior")}
        >
          {loading === "sinks" ? <Loader2Icon className="size-3.5 animate-spin" /> : <SirenIcon className="size-3.5" />}
          {t("High-risk chains (entry → sink)")}
        </Button>
      </div>

      {mode && (
        <div className="space-y-2 border-t pt-2">
          {n > 0 ? (
            <>
              <div className="flex items-center justify-between gap-2">
                <div className="inline-flex h-7 items-center rounded-md bg-muted text-xs">
                  <Button size="icon-xs" variant="ghost" onClick={() => step(-1)} aria-label={t("Previous path")}>
                    <ChevronLeftIcon />
                  </Button>
                  <span className="min-w-[80px] text-center font-medium tabular-nums">
                    {index < 0 ? t("All {n} paths", { n }) : t("Path {i}/{n}", { i: index + 1, n })}
                  </span>
                  <Button size="icon-xs" variant="ghost" onClick={() => step(1)} aria-label={t("Next path")}>
                    <ChevronRightIcon />
                  </Button>
                </div>
                {current && (
                  <span className="font-mono text-[11px] text-muted-foreground">
                    {t("{n} hops", { n: current.length })}
                  </span>
                )}
              </div>
              <label htmlFor={`${uid}-only`} className="flex cursor-pointer items-center justify-between gap-2 text-xs">
                <span>{t("Path nodes only")}</span>
                <Switch id={`${uid}-only`} size="sm" checked={focusOnly} onCheckedChange={onFocusOnly} />
              </label>
            </>
          ) : (
            <span className="block text-center text-muted-foreground text-xs">{t("No path found")}</span>
          )}
        </div>
      )}
    </div>
  );
}

function ReportDialog({
  open,
  onOpenChange,
  loading,
  report,
  local,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  loading: boolean;
  report: CallGraphReport | null;
  local: boolean;
}) {
  const download = () => {
    if (!report) return;
    const blob = new Blob([report.markdown], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    try {
      const a = document.createElement("a");
      a.href = url;
      a.download = report.filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
    } finally {
      URL.revokeObjectURL(url);
    }
  };
  const copy = () => {
    if (!report) return;
    void copyText(report.markdown).then((ok) =>
      ok ? toast.success(t("Markdown copied")) : toast.error(t("Copy failed; select the text manually.")),
    );
  };
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <FileDownIcon className="size-4" />
            {t("Export call-graph report")}
          </DialogTitle>
          <DialogDescription>
            {local
              ? t(
                  "This server has no /report yet; the report below was generated in the browser from the loaded graph.",
                )
              : t("Markdown with a Mermaid flowchart; paste it into a wiki, an issue or a PR.")}
          </DialogDescription>
        </DialogHeader>
        {loading || !report ? (
          <div className="flex items-center justify-center gap-2 py-16 text-muted-foreground text-sm">
            <Loader2Icon className="size-4 animate-spin" />
            {t("Generating report…")}
          </div>
        ) : (
          <>
            <div className="flex items-center gap-2">
              <code className="min-w-0 truncate rounded bg-muted px-1.5 py-0.5 font-mono text-xs">
                {report.filename}
              </code>
              <span className="text-[11px] text-muted-foreground">
                {t("{n} lines", { n: report.markdown.split("\n").length })}
              </span>
              <div className="ml-auto flex gap-1.5">
                <Button size="sm" variant="outline" onClick={copy}>
                  <CopyIcon />
                  {t("Copy Markdown")}
                </Button>
                <Button size="sm" onClick={download}>
                  <DownloadIcon />
                  {t("Download .md")}
                </Button>
              </div>
            </div>
            <pre className="max-h-[55vh] overflow-auto whitespace-pre-wrap rounded-lg border bg-muted/40 p-3 font-mono text-[11.5px] leading-relaxed">
              {report.markdown || t("The server returned an empty report.")}
            </pre>
          </>
        )}
      </DialogContent>
    </Dialog>
  );
}

function EmptyGraphCard({
  canAnalyze,
  analyzing,
  onAnalyze,
  onLaunch,
}: {
  canAnalyze: boolean;
  analyzing: boolean;
  onAnalyze: () => void;
  onLaunch: () => void;
}) {
  return (
    <div className="absolute inset-0 flex items-center justify-center p-6">
      <div className="w-full max-w-xl rounded-2xl border bg-card/90 p-6 text-center shadow-sm backdrop-blur">
        <div className="mx-auto flex size-12 items-center justify-center rounded-2xl bg-indigo-500/10">
          <Columns3Icon className="size-6 text-indigo-500" />
        </div>
        <h3 className="mt-3 font-semibold text-base">{t("No call graph for this sample yet")}</h3>
        <p className="mx-auto mt-1 max-w-md text-muted-foreground text-sm">
          {t(
            "Start with a quick static map (entries, JNI bridges, behavior hotspots in seconds), or hand the sample to an AI agent that keeps writing feature flows into this graph.",
          )}
        </p>
        <div className="mt-4 grid gap-2 sm:grid-cols-2">
          <button
            type="button"
            disabled={!canAnalyze || analyzing}
            onClick={onAnalyze}
            className="flex items-start gap-2.5 rounded-xl border p-3 text-left transition-colors hover:border-foreground/25 hover:bg-muted/40 disabled:opacity-60"
          >
            <span className="rounded-lg bg-emerald-500/10 p-1.5 text-emerald-600 dark:text-emerald-400">
              {analyzing ? <Loader2Icon className="size-4 animate-spin" /> : <ZapIcon className="size-4" />}
            </span>
            <span>
              <span className="block font-semibold text-sm">{t("Quick static mapping")}</span>
              <span className="block text-muted-foreground text-xs">
                {t("Skeleton + behavior hotspots in seconds")}
              </span>
            </span>
          </button>
          <button
            type="button"
            onClick={onLaunch}
            className="flex items-start gap-2.5 rounded-xl border border-indigo-500/40 bg-indigo-500/5 p-3 text-left transition-colors hover:bg-indigo-500/10"
          >
            <span className="rounded-lg bg-indigo-500/15 p-1.5 text-indigo-600 dark:text-indigo-400">
              <SparklesIcon className="size-4" />
            </span>
            <span>
              <span className="block font-semibold text-sm">{t("Launch AI deep analysis")}</span>
              <span className="block text-muted-foreground text-xs">{t("Feature flows, semantics and evidence")}</span>
            </span>
          </button>
        </div>
        <p className="mt-3 text-[11px] text-muted-foreground">
          {t("Attaching a Frida trace also fills in runtime hits on top of the static skeleton.")}
        </p>
      </div>
    </div>
  );
}

function EmptyTaskScopeCard({
  taskId,
  scopeMeta,
  onClearScope,
}: {
  taskId: number;
  scopeMeta?: RevlabSubgraphScopeMeta;
  onClearScope?: () => void;
}) {
  const isZh = locale === "zh-CN";
  const isLegacy = scopeMeta?.unattributed_legacy === true;
  const totalNodes = scopeMeta?.total_target_nodes ?? 0;
  return (
    <div
      data-testid="empty-task-scope-card"
      className="absolute inset-0 z-10 flex items-center justify-center bg-[#f3f4f8]/90 p-6 backdrop-blur-xs dark:bg-neutral-950/90"
    >
      <div className="w-full max-w-md rounded-2xl border bg-card/95 p-6 text-center shadow-sm">
        <div className="mx-auto flex size-12 items-center justify-center rounded-2xl bg-indigo-500/10">
          <WaypointsIcon className="size-6 text-indigo-500" />
        </div>
        <h3 className="mt-3 font-semibold text-base">
          {isZh ? `任务 #${taskId} 暂无归属调用图节点` : `No call-graph nodes attributed to Task #${taskId}`}
        </h3>
        <p className="mx-auto mt-1.5 text-muted-foreground text-xs leading-relaxed">
          {isLegacy
            ? isZh
              ? `该历史任务早于子图隔离机制，或尚未写入任务归属标签（当前目标全景共有 ${totalNodes} 个节点）。`
              : `This legacy task predates subgraph isolation or has no attributed nodes (${totalNodes} nodes in the full target graph).`
            : isZh
              ? `该任务尚未向调用图写入归属节点（当前目标全景共有 ${totalNodes} 个节点）。`
              : `No graph nodes are attributed to this task yet (${totalNodes} nodes in the full target graph).`}
        </p>
        {onClearScope && (
          <div className="mt-4 flex justify-center">
            <Button size="sm" type="button" onClick={onClearScope} className="gap-1.5">
              <Columns3Icon className="size-3.5" />
              {isZh ? "切回目标全景" : "Switch to full target graph"}
            </Button>
          </div>
        )}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Public component
// ---------------------------------------------------------------------------

type Renderer = "lanes" | "flow" | "g6";

interface CallGraphProps {
  /** Fetch the graph for this target. Ignored when `data` is supplied. */
  targetId?: string;
  /** Controlled data (e.g. pushed from a parent poller). */
  data?: CallGraphData;
  /** The sample behind the graph; gives the AI task dialog its context block. */
  target?: RevlabTarget | null;
  /** Devices offered in the AI task dialog. */
  devices?: RevlabDevice[];
  /**
   * Opens the caller's LaunchTaskDialog. Without it the request goes to a
   * page-level listener (useLaunchTaskRequests) or, failing that, a local dialog.
   */
  onLaunchTask?: (req: LaunchTaskRequest) => void;
  className?: string;
  /** Tailwind height class for the canvas area. */
  heightClass?: string;
  onNodeSelect?: (node: CallGraphNode | null) => void;
  /**
   * An AI task is writing into this graph right now: poll even if the operator
   * switched Live off, so the agent's results still show up.
   */
  hasActiveTask?: boolean;
  /** Optional node ID to select and center (legacy prop; prefer focusNodeRequest). */
  focusNodeId?: string | null;
  /** Versioned external focus request so repeated jumps to the same node always re-trigger. */
  focusNodeRequest?: { nodeId: string; seq: number; clear?: boolean } | null;
  /** Versioned external request from Workflow Stage 4 to focus static + dynamic cross-validation view. */
  crossFocusRequest?: { seq: number } | null;
  /** When true, blocks changing selected node and notifies the operator. */
  selectionLocked?: boolean;
  /** Optional ARTEX task ID to scope the displayed subgraph (null/undefined = full target graph). */
  scopeTaskId?: number | null;
  onClearScopeTask?: () => void;
  /**
   * Fired after a dynamic trace wrote hits back, so siblings that summarize the
   * graph (overview pipeline, signal counters) can refetch instead of going stale.
   */
  onDynamicTraceComplete?: () => void;
  /** Unified active research line for node-anchored AI actions & verification. */
  activeLine?: RevlabResearchLine;
  /** Optional explicit entries for the active research line (defaults to activeLine.entries). */
  activeLineEntries?: RevlabResearchEntry[];
  businessProjectId?: string;
  onSelectLine?: (lineId: string) => void;
  onResearchMutated?: () => void;
  initialLens?: RevlabTopicLens;
  /** Optional controlled topic lens persisted by the workspace shell. */
  lens?: RevlabTopicLens;
  onLensChange?: (lens: RevlabTopicLens) => void;
  /** Incremented by workspace-level Refresh to force reload of graph and topic projection. */
  refreshVersion?: number;
  /** Optional regression diff overlay from a frozen baseline comparison. */
  diffOverlay?: DiffOverlayInput | null;
  onClearDiffOverlay?: () => void;
}

export function CallGraph({
  targetId,
  data: dataProp,
  target,
  devices,
  onLaunchTask,
  className,
  heightClass = "h-full",
  onNodeSelect,
  hasActiveTask = false,
  focusNodeId,
  focusNodeRequest,
  crossFocusRequest,
  selectionLocked = false,
  scopeTaskId = null,
  onClearScopeTask,
  onDynamicTraceComplete,
  activeLine,
  activeLineEntries,
  businessProjectId,
  onSelectLine,
  onResearchMutated,
  initialLens = "feature-trace",
  lens: controlledLens,
  onLensChange,
  refreshVersion,
  diffOverlay,
  onClearDiffOverlay,
}: CallGraphProps) {
  const isZh = locale === "zh-CN";
  const [fetched, setFetched] = React.useState<CallGraphData | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [search, setSearch] = React.useState("");
  const [deferredSearch, setDeferredSearch] = React.useState("");
  const [language, setLanguage] = React.useState<CallGraphLang | "all">("all");
  const [dynamicOnly, setDynamicOnly] = React.useState(false);
  const [hideNoise, setHideNoise] = React.useState(false);
  const [showEmptyLanes, setShowEmptyLanes] = React.useState(false);
  // true on the server render too; the stored choice is applied after mount to keep hydration stable.
  const [live, setLiveState] = React.useState(true);
  const [lastSyncAt, setLastSyncAt] = React.useState<number | null>(null);
  const [growth, setGrowth] = React.useState<GraphGrowth | null>(null);
  const [rendererChoice, setRendererChoice] = React.useState<Renderer | null>(null);
  const [clusterChoice, setClusterChoice] = React.useState<boolean | null>(null);
  const [expanded, setExpanded] = React.useState<Set<string>>(() => new Set());
  const [selectedId, setSelectedId] = React.useState<string | null>(focusNodeRequest?.nodeId ?? focusNodeId ?? null);
  const [reloadKey, setReloadKey] = React.useState(0);
  const [analyzing, setAnalyzing] = React.useState(false);
  const [tracing, setTracing] = React.useState(false);
  // Feature flow focus.
  const [activeFlowId, setActiveFlowId] = React.useState<string | null>(null);
  const [flowFocusOnly, setFlowFocusOnly] = React.useState(false);
  const [pinnedOutline, setPinnedOutline] = React.useState(false);
  const [flowSearch, setFlowSearch] = React.useState("");
  const [inspectorMode, setInspectorMode] = React.useState<"none" | "flow" | "diff">("none");
  const [fitViewSeq, setFitViewSeq] = React.useState(0);
  // A → B path tracing.
  const [anchors, setAnchors] = React.useState<{ a: string | null; b: string | null }>({ a: null, b: null });
  const [paths, setPaths] = React.useState<CallGraphPath[]>([]);
  const [pathMode, setPathMode] = React.useState<CallGraphPathMode | null>(null);
  const [pathIndex, setPathIndex] = React.useState(0);
  const [pathLoading, setPathLoading] = React.useState<CallGraphPathMode | null>(null);
  const [pathFocusOnly, setPathFocusOnly] = React.useState(false);
  const [centerRequest, setCenterRequest] = React.useState<CenterRequest | null>(null);
  // Report + local AI dialog.
  const [reportOpen, setReportOpen] = React.useState(false);
  const [reportLoading, setReportLoading] = React.useState(false);
  const [report, setReport] = React.useState<CallGraphReport | null>(null);
  const [reportLocal, setReportLocal] = React.useState(false);
  const [launchReq, setLaunchReq] = React.useState<LaunchTaskRequest | null>(null);
  const [internalTopicLens, setInternalTopicLens] = React.useState<RevlabTopicLens>(controlledLens ?? initialLens);
  const [topicProjection, setTopicProjection] = React.useState<RevlabTopicProjection | null>(null);
  const [topicLoading, setTopicLoading] = React.useState(false);
  const [topicError, setTopicError] = React.useState<string | null>(null);
  const [topicRetrySeq, setTopicRetrySeq] = React.useState(0);
  const [lensHighlightOnly, setLensHighlightOnly] = React.useState(false);
  const [researchMatchedOnly, setResearchMatchedOnly] = React.useState(false);
  const [activeProtectionCategory, setActiveProtectionCategory] = React.useState<string | null>(null);
  const [sseLive, setSseLive] = React.useState(false);
  const uid = React.useId();
  const centerSeqRef = React.useRef(1);
  const graphReqSeqRef = React.useRef(0);
  const topicReqSeqRef = React.useRef(0);
  const prevTargetIdRef = React.useRef<string | undefined>(targetId);
  const lastHandledCrossFocusSeqRef = React.useRef<number>(0);
  const prevScopeTaskIdRef = React.useRef<number | null>(scopeTaskId ?? null);
  const prevRefreshVersionRef = React.useRef<number | undefined>(refreshVersion);
  const legacyFocusSeqRef = React.useRef(0);
  const [pendingFocus, setPendingFocus] = React.useState<{
    nodeId: string;
    seq: number;
    clear?: boolean;
    retriedServerFilters?: boolean;
  } | null>(() =>
    focusNodeRequest
      ? { nodeId: focusNodeRequest.nodeId, seq: focusNodeRequest.seq, clear: focusNodeRequest.clear }
      : focusNodeId
        ? { nodeId: focusNodeId, seq: ++legacyFocusSeqRef.current }
        : null,
  );
  const lastHandledFocusKeyRef = React.useRef<string | null>(null);

  const topicLens = controlledLens ?? internalTopicLens;
  const setTopicLens = React.useCallback(
    (next: RevlabTopicLens) => {
      setInternalTopicLens(next);
      onLensChange?.(next);
    },
    [onLensChange],
  );

  React.useEffect(() => {
    if (controlledLens !== undefined) {
      setInternalTopicLens(controlledLens);
    }
  }, [controlledLens]);

  React.useEffect(() => {
    if (controlledLens === undefined) {
      setInternalTopicLens(initialLens);
    }
  }, [initialLens, controlledLens]);

  React.useEffect(() => {
    if (diffOverlay) setInspectorMode("diff");
  }, [diffOverlay]);

  React.useEffect(() => {
    if (prevRefreshVersionRef.current === refreshVersion) return;
    prevRefreshVersionRef.current = refreshVersion;
    if (refreshVersion && refreshVersion > 0) {
      setReloadKey((k) => k + 1);
    }
  }, [refreshVersion]);

  const data = dataProp ?? fetched;
  const graphTargetId = targetId ?? dataProp?.target_id;

  // biome-ignore lint/correctness/useExhaustiveDependencies: lastSyncAt and topicRetrySeq are explicit refetch triggers.
  React.useEffect(() => {
    if (!graphTargetId) {
      topicReqSeqRef.current += 1;
      setTopicProjection(null);
      setTopicError(null);
      setTopicLoading(false);
      return;
    }
    const seq = ++topicReqSeqRef.current;
    const ac = new AbortController();
    setTopicLoading(true);
    setTopicError(null);
    getTopicCallGraph(graphTargetId, topicLens, {
      taskId: scopeTaskId,
      protectionCategory: activeProtectionCategory,
      signal: ac.signal,
    })
      .then((proj) => {
        if (seq === topicReqSeqRef.current && !ac.signal.aborted) {
          setTopicProjection(proj);
          setTopicError(null);
        }
      })
      .catch((e: unknown) => {
        if (seq !== topicReqSeqRef.current || ac.signal.aborted) return;
        setTopicProjection(null);
        if (!isMissingRouteError(e)) {
          const msg = errText(e);
          setTopicError(msg);
          toast.error(t("Failed to load topic lens: {error}", { error: msg }), {
            action: {
              label: t("Retry"),
              onClick: () => setTopicRetrySeq((s) => s + 1),
            },
          });
        }
      })
      .finally(() => {
        if (seq === topicReqSeqRef.current && !ac.signal.aborted) setTopicLoading(false);
      });
    return () => {
      ac.abort();
    };
  }, [graphTargetId, topicLens, scopeTaskId, activeProtectionCategory, lastSyncAt, topicRetrySeq, isZh]);

  // Capture external node jump / clear requests (versioned focusNodeRequest or legacy focusNodeId).
  React.useEffect(() => {
    if (focusNodeRequest && (focusNodeRequest.nodeId || focusNodeRequest.clear)) {
      const key = `req:${focusNodeRequest.seq}:${focusNodeRequest.clear ? "__clear__" : focusNodeRequest.nodeId}`;
      if (lastHandledFocusKeyRef.current !== key) {
        setPendingFocus({
          nodeId: focusNodeRequest.nodeId,
          seq: focusNodeRequest.seq,
          clear: focusNodeRequest.clear,
        });
      }
      return;
    }
    if (focusNodeId) {
      const seq = ++legacyFocusSeqRef.current;
      setPendingFocus({ nodeId: focusNodeId, seq });
    }
  }, [focusNodeRequest, focusNodeId]);

  // Search filters client-side; debounce so typing doesn't relayout per keystroke.
  React.useEffect(() => {
    const id = setTimeout(() => setDeferredSearch(search), 200);
    return () => clearTimeout(id);
  }, [search]);

  // Clear previous scope snapshot immediately when switching task scope so stale nodes never flash.
  React.useEffect(() => {
    const normalized = scopeTaskId ?? null;
    if (prevScopeTaskIdRef.current === normalized) return;
    prevScopeTaskIdRef.current = normalized;
    setFetched(null);
    setTopicProjection(null);
    setActiveProtectionCategory(null);
    setActiveFlowId(null);
    setFlowFocusOnly(false);
    setPaths([]);
    setPathMode(null);
    setPathFocusOnly(false);
    setAnchors({ a: null, b: null });
  }, [scopeTaskId]);

  // Language, dynamic-only, task scope, and protection category go to the server too,
  // guarded by monotonic request-seq + AbortController so slow previous responses never overwrite newer scopes.
  // biome-ignore lint/correctness/useExhaustiveDependencies: reloadKey is the manual Refresh trigger.
  React.useEffect(() => {
    if (dataProp || !targetId) return;
    const seq = ++graphReqSeqRef.current;
    const ac = new AbortController();
    setLoading(true);
    setError(null);
    getCallGraph(targetId, {
      language,
      dynamicOnly,
      hideNoise,
      taskId: scopeTaskId,
      protectionCategory: activeProtectionCategory,
      signal: ac.signal,
    })
      .then((g) => {
        if (seq !== graphReqSeqRef.current || ac.signal.aborted) return;
        setFetched(g);
        setLastSyncAt(Date.now());
      })
      .catch((e: unknown) => {
        if (seq === graphReqSeqRef.current && !ac.signal.aborted) setError(errText(e));
      })
      .finally(() => {
        if (seq === graphReqSeqRef.current && !ac.signal.aborted) setLoading(false);
      });
    return () => {
      ac.abort();
    };
  }, [dataProp, targetId, language, dynamicOnly, hideNoise, scopeTaskId, activeProtectionCategory, reloadKey]);

  React.useEffect(() => {
    setLiveState(readStoredLive());
  }, []);
  const setLive = React.useCallback((on: boolean) => {
    setLiveState(on);
    storeLive(on);
  }, []);
  const polling = (live || hasActiveTask) && !dataProp && !!targetId;

  // Live mode: prefer real-time SSE incremental sync (<2s R13) with 300ms burst debounce,
  // trailing refresh (P1-08), fallback timer stop on SSE reconnect (P2-01), and atomic tip cursor (P1-01).
  const fetchedRef = React.useRef(fetched);
  fetchedRef.current = fetched;
  React.useEffect(() => {
    if (!polling || !targetId) return;
    let cancelled = false;
    let inFlight = false;
    let pendingRefresh = false;
    let debounceTimer: ReturnType<typeof setTimeout> | null = null;
    let liveAc: AbortController | null = null;
    const refreshNow = () => {
      if (cancelled) return;
      if (inFlight) {
        pendingRefresh = true;
        return;
      }
      inFlight = true;
      pendingRefresh = false;
      const seq = ++graphReqSeqRef.current;
      liveAc = new AbortController();
      getCallGraph(targetId, {
        language,
        dynamicOnly,
        hideNoise,
        taskId: scopeTaskId,
        protectionCategory: activeProtectionCategory,
        signal: liveAc.signal,
      })
        .then((g) => {
          if (cancelled || seq !== graphReqSeqRef.current || liveAc?.signal.aborted) return;
          const grown = graphGrowth(fetchedRef.current, g);
          setError(null);
          setFetched(g);
          setLastSyncAt(Date.now());
          if (grown) setGrowth(grown);
        })
        .catch((e: unknown) => {
          if (!cancelled && seq === graphReqSeqRef.current && !liveAc?.signal.aborted) setError(errText(e));
        })
        .finally(() => {
          inFlight = false;
          if (seq === graphReqSeqRef.current && !cancelled) {
            setLoading(false);
          }
          if (!cancelled && pendingRefresh) {
            pendingRefresh = false;
            scheduleRefresh();
          }
        });
    };

    const scheduleRefresh = () => {
      if (cancelled) return;
      if (inFlight) {
        pendingRefresh = true;
        return;
      }
      if (debounceTimer) return;
      debounceTimer = setTimeout(() => {
        debounceTimer = null;
        refreshNow();
      }, 300);
    };

    let fallbackTimer: ReturnType<typeof setInterval> | null = null;
    const stopFallback = () => {
      if (fallbackTimer) {
        clearInterval(fallbackTimer);
        fallbackTimer = null;
      }
    };
    const startFallback = () => {
      if (fallbackTimer || cancelled) return;
      fallbackTimer = setInterval(() => {
        if (document.visibilityState === "visible") refreshNow();
      }, LIVE_REFRESH_MS);
    };

    let stream: ReturnType<typeof openTargetEventsStream> | null = null;
    void getTargetTimeline(targetId, { limit: 1 })
      .then((tl) => tl.latest_seq ?? 0)
      .catch(() => 0)
      .then((sinceSeq) => {
        if (cancelled) return;
        try {
          stream = openTargetEventsStream(targetId, sinceSeq);
          stream.onopen = () => {
            if (!cancelled) {
              setSseLive(true);
              stopFallback();
            }
          };
          stream.onmessage = () => {
            if (!cancelled) scheduleRefresh();
          };
          stream.onerror = () => {
            if (!cancelled) {
              setSseLive(false);
              startFallback();
            }
          };
        } catch {
          startFallback();
        }
      });

    return () => {
      cancelled = true;
      liveAc?.abort();
      setSseLive(false);
      stream?.close();
      if (debounceTimer) clearTimeout(debounceTimer);
      stopFallback();
    };
  }, [polling, targetId, language, dynamicOnly, hideNoise, scopeTaskId, activeProtectionCategory]);

  React.useEffect(() => {
    if (!growth) return;
    const id = setTimeout(() => setGrowth(null), AI_UPDATE_BANNER_MS);
    return () => clearTimeout(id);
  }, [growth]);

  // New target: forget per-graph view state ONLY when targetId actually changes from a previous target.
  // Never wipe initial selectedId / pendingFocus on initial mount (P0-01).
  React.useEffect(() => {
    if (prevTargetIdRef.current === targetId) return;
    prevTargetIdRef.current = targetId;
    setFetched(null);
    setLastSyncAt(null);
    setGrowth(null);
    setSelectedId(null);
    setExpanded(new Set());
    setRendererChoice(null);
    setClusterChoice(null);
    setActiveFlowId(null);
    setFlowFocusOnly(false);
    setAnchors({ a: null, b: null });
    setPaths([]);
    setPathMode(null);
    setPathFocusOnly(false);
    setLensHighlightOnly(false);
    setResearchMatchedOnly(false);
    setActiveProtectionCategory(null);
    setReport(null);
    setTopicError(null);
  }, [targetId]);

  const layerOf = React.useMemo(() => (data ? inferLayers(data) : new Map<string, CallGraphLayer>()), [data]);
  const byId = React.useMemo(() => new Map((data?.nodes ?? []).map((n) => [n.id, n])), [data]);
  const flows = data?.flows ?? [];
  const activeFlowIndex = flows.findIndex((f) => f.id === activeFlowId);
  const activeFlow = activeFlowIndex >= 0 ? flows[activeFlowIndex] : null;
  const activeSteps = React.useMemo(() => (activeFlow ? flowSteps(activeFlow, byId) : []), [activeFlow, byId]);

  // P1-12: strictly enforce lens match across ALL derived projection consumers.
  const effectiveProjection = React.useMemo(
    () => (topicProjection && topicProjection.lens === topicLens ? topicProjection : null),
    [topicProjection, topicLens],
  );

  const topicNodeById = React.useMemo(() => {
    const m = new Map<string, RevlabTopicNode>();
    if (effectiveProjection) {
      for (const tn of effectiveProjection.nodes) m.set(tn.id, tn);
    }
    return m;
  }, [effectiveProjection]);

  const activeSwimlanes = React.useMemo(() => {
    if (topicLens === "feature-trace") return DEFAULT_SWIMLANES_FOR_LENS["feature-trace"];
    if (effectiveProjection && effectiveProjection.swimlanes.length > 0) {
      return effectiveProjection.swimlanes;
    }
    return DEFAULT_SWIMLANES_FOR_LENS[topicLens];
  }, [topicLens, effectiveProjection]);

  const swimlaneOf = React.useMemo(() => {
    const m = new Map<string, string>();
    const laneSet = new Set(activeSwimlanes);
    for (const n of data?.nodes ?? []) {
      const baseLayer = layerOf.get(n.id) ?? "app";
      if (topicLens === "feature-trace") {
        m.set(n.id, baseLayer);
        continue;
      }
      const projectedLane = topicNodeById.get(n.id)?.swimlane;
      if (projectedLane && laneSet.has(projectedLane)) {
        m.set(n.id, projectedLane);
      } else {
        const layerIdx = LAYER_ORDER.indexOf(baseLayer);
        m.set(n.id, activeSwimlanes[Math.min(Math.max(layerIdx, 0), activeSwimlanes.length - 1)] ?? baseLayer);
      }
    }
    return m;
  }, [data?.nodes, layerOf, topicLens, topicNodeById, activeSwimlanes]);

  const lensHighlightedIds = React.useMemo(() => {
    const s = new Set<string>();
    if (topicLens === "feature-trace") return s;
    for (const [id, tn] of topicNodeById) {
      if (tn.highlight || (tn.relevance ?? 0) >= 0.7 || tn.evidence?.conflict) {
        s.add(id);
      }
    }
    return s;
  }, [topicLens, topicNodeById]);

  const lensCoreCount = effectiveProjection
    ? (effectiveProjection.stats.lens_core_nodes ??
      effectiveProjection.stats.highlighted_nodes ??
      lensHighlightedIds.size)
    : lensHighlightedIds.size;

  const researchMatchedIds = React.useMemo(
    () => computeResearchMatchedNodeIds(data?.nodes ?? [], activeLine, activeLineEntries),
    [data?.nodes, activeLine, activeLineEntries],
  );

  // P0-02 & P1-14: Diff overlay sets for both FlowCanvas and G6Canvas, keeping migrated distinct.
  const { diffAddedIds, diffChangedIds, diffMigratedIds, diffHitIds, diffActive } = React.useMemo(() => {
    const added = new Set<string>(diffOverlay?.added ?? []);
    const migrated = new Set<string>();
    for (const m of diffOverlay?.migrated ?? []) {
      const id = m.new_node_id || m.new_id;
      if (id) migrated.add(id);
    }
    const changed = new Set<string>((diffOverlay?.changed ?? []).filter((id) => !migrated.has(id)));
    const all = new Set<string>([...added, ...changed, ...migrated]);
    const active =
      !!diffOverlay && (added.size > 0 || changed.size > 0 || migrated.size > 0 || diffOverlay.removed.length > 0);
    return {
      diffAddedIds: added,
      diffChangedIds: changed,
      diffMigratedIds: migrated,
      diffHitIds: all,
      diffActive: active,
    };
  }, [diffOverlay]);

  const protectionMatchedIds = React.useMemo(() => {
    if (!activeProtectionCategory) return null;
    // If the server already scoped the subgraph by protection_category (including context hops), trust server nodes.
    const serverScoped =
      data?.task_scope?.protection_categories?.includes(activeProtectionCategory) ||
      effectiveProjection?.task_scope?.protection_categories?.includes(activeProtectionCategory);
    if (serverScoped) return null;
    const matched = new Set<string>();
    for (const [id, tn] of topicNodeById) {
      if (tn.protection_categories?.includes(activeProtectionCategory)) matched.add(id);
    }
    const cats = normalizeProtectionCategories(effectiveProjection?.protection_summary);
    const catInfo = cats.find((c) => c.category === activeProtectionCategory);
    for (const id of catInfo?.representative_node_ids ?? []) {
      if (id) matched.add(id);
    }
    return matched;
  }, [activeProtectionCategory, data?.task_scope, effectiveProjection, topicNodeById]);

  const handleToggleProtectionCategory = React.useCallback((category: string) => {
    setActiveProtectionCategory((prev) => (prev === category ? null : category));
  }, []);

  const highlight = React.useMemo((): Highlight | null => {
    if (paths.length) return pathHighlight(pathIndex < 0 ? paths : paths.slice(pathIndex, pathIndex + 1));
    if (activeFlow && data) {
      const nodes = flowNodeIds(activeFlow);
      const edges = new Set<string>();
      for (const e of data.edges)
        if (nodes.has(e.source) && nodes.has(e.target)) edges.add(edgeKey(e.source, e.target));
      return { kind: "flow", nodes, edges };
    }
    return null;
  }, [paths, pathIndex, activeFlow, data]);

  const restrictTo = React.useMemo(() => {
    const sets: Set<string>[] = [];
    if (highlight && (highlight.kind === "path" ? pathFocusOnly : flowFocusOnly)) {
      sets.push(highlight.nodes);
    }
    if (lensHighlightOnly && topicLens !== "feature-trace" && effectiveProjection) {
      sets.push(lensHighlightedIds);
    }
    if (researchMatchedOnly && activeLine) {
      sets.push(researchMatchedIds);
    }
    if (protectionMatchedIds) {
      sets.push(protectionMatchedIds);
    }
    if (sets.length === 0) return undefined;
    if (sets.length === 1) return sets[0];
    const [first, ...rest] = sets;
    const inter = new Set<string>();
    for (const id of first) {
      if (rest.every((s) => s.has(id))) inter.add(id);
    }
    return inter;
  }, [
    highlight,
    pathFocusOnly,
    flowFocusOnly,
    lensHighlightOnly,
    topicLens,
    effectiveProjection,
    lensHighlightedIds,
    researchMatchedOnly,
    activeLine,
    researchMatchedIds,
    protectionMatchedIds,
  ]);

  const nodeCount = data?.nodes.length ?? 0;
  const large = nodeCount > LARGE_GRAPH_NODES;
  const hasLayers = React.useMemo(
    () => !!data && (data.nodes.some((n) => !!n.layer) || (data.flows?.length ?? 0) > 0),
    [data],
  );
  const renderer: Renderer = rendererChoice ?? (large ? "g6" : hasLayers ? "lanes" : "flow");
  const clustered = clusterChoice ?? (renderer === "g6" ? nodeCount > 80 : large);

  // Only the layered React Flow view folds packages into cluster nodes; lanes need
  // every method in its lane and G6 draws packages as combos. A flow / path
  // highlight also needs real method ids, so it unfolds clusters.
  const foldClusters = clustered && renderer === "flow" && !highlight;
  const view = React.useMemo(
    () =>
      data
        ? buildViewModel(data, {
            search: deferredSearch,
            language,
            dynamicOnly,
            hideNoise,
            clustered: foldClusters,
            expanded,
            restrictTo,
            lensHighlightedIds: topicLens !== "feature-trace" ? lensHighlightedIds : undefined,
            researchMatchedIds,
            diffHitIds: diffActive ? diffHitIds : undefined,
          })
        : null,
    [
      data,
      deferredSearch,
      language,
      dynamicOnly,
      hideNoise,
      foldClusters,
      expanded,
      restrictTo,
      topicLens,
      lensHighlightedIds,
      researchMatchedIds,
      diffActive,
      diffHitIds,
    ],
  );

  // P1-07: Single unified selection mutator enforcing selectionLocked across ALL entry points
  // (node click, pane click clear, clear-all focus, Escape/close Inspector, external jump, history restore).
  const trySetSelectedId = React.useCallback(
    (nextId: string | null, opts?: { force?: boolean; silent?: boolean }): boolean => {
      if (!opts?.force && selectionLocked && nextId !== selectedId) {
        if (!opts?.silent) {
          toast.info(t("Selection is locked. Unlock it from the top-right menu first."));
        }
        return false;
      }
      if (nextId && foldClusters) {
        const n = byId.get(nextId);
        if (n) {
          const pkg = packageOf(n);
          setExpanded((prev) => (prev.has(pkg) ? prev : new Set(prev).add(pkg)));
        }
      }
      if (nextId) setInspectorMode("none");
      setSelectedId(nextId);
      return true;
    },
    [byId, foldClusters, selectionLocked, selectedId],
  );

  // Escape clears selection via the unified selection lock guard (ignoring editable inputs & open dialogs).
  React.useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key !== "Escape" || e.isComposing || !selectedId) return;
      const active = document.activeElement as HTMLElement | null;
      if (
        active &&
        (active.tagName === "INPUT" ||
          active.tagName === "TEXTAREA" ||
          active.tagName === "SELECT" ||
          active.isContentEditable)
      ) {
        return;
      }
      if (document.querySelector('[role="dialog"][data-state="open"], [role="alertdialog"][data-state="open"]')) {
        return;
      }
      trySetSelectedId(null);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [selectedId, trySetSelectedId]);

  // Stage 4 ("Static & dynamic cross-validation"): focus cross-validated static+dynamic view cleanly.
  React.useEffect(() => {
    const seq = crossFocusRequest?.seq ?? 0;
    if (!seq || seq === lastHandledCrossFocusSeqRef.current) return;
    if (!data || (targetId && data.target_id !== targetId)) return;
    lastHandledCrossFocusSeqRef.current = seq;
    setDynamicOnly(false);
    setHideNoise(false);
    setActiveProtectionCategory(null);
    setFlowFocusOnly(false);
    const verifiedIds = new Set<string>();
    for (const n of data.nodes) {
      if (isNodeDynamicallyVerified(n)) verifiedIds.add(n.id);
    }
    if (effectiveProjection) {
      for (const tn of effectiveProjection.nodes) {
        if (isNodeDynamicallyVerified(tn)) verifiedIds.add(tn.id);
      }
    }
    const crossFlow = (data.flows ?? []).find((flow) =>
      [...(flow.node_ids ?? []), flow.entry_node_id ?? "", ...(flow.sink_node_ids ?? [])].some((id) =>
        verifiedIds.has(id),
      ),
    );
    if (crossFlow) {
      setActiveFlowId(crossFlow.id);
      setInspectorMode("flow");
    }
    setFitViewSeq((s) => s + 1);
  }, [crossFocusRequest, data, targetId, effectiveProjection]);

  // P0-01 & P1-03 & P1-04: Execute pending external focus / clear request once the target's graph data is loaded.
  React.useEffect(() => {
    if (!pendingFocus) return;
    const { nodeId, seq, clear, retriedServerFilters } = pendingFocus;
    const reqKey = focusNodeRequest ? `req:${seq}:${clear ? "__clear__" : nodeId}` : `legacy:${seq}:${nodeId}`;

    if (clear) {
      lastHandledFocusKeyRef.current = reqKey;
      setPendingFocus(null);
      trySetSelectedId(null);
      return;
    }

    if (!data || (targetId && data.target_id !== targetId)) return;
    if (!dataProp && loading) return;

    if (selectionLocked && nodeId !== selectedId) {
      lastHandledFocusKeyRef.current = reqKey;
      setPendingFocus(null);
      trySetSelectedId(nodeId);
      return;
    }

    const node = byId.get(nodeId);
    if (!node) {
      if ((language !== "all" || dynamicOnly || !!activeProtectionCategory) && !retriedServerFilters && !dataProp) {
        setLanguage("all");
        setDynamicOnly(false);
        setActiveProtectionCategory(null);
        setPendingFocus({ nodeId, seq, retriedServerFilters: true });
        toast.info(t("Cleared blocking filters and reloading graph for the target node…"));
        return;
      }
      lastHandledFocusKeyRef.current = reqKey;
      setPendingFocus(null);
      toast.warning(t('Node "{id}" is not in the loaded call graph.', { id: nodeId }));
      return;
    }

    let clearedBlockingFilter = false;
    if (search.trim() !== "" || deferredSearch.trim() !== "") {
      const q = (deferredSearch || search).trim().toLowerCase();
      if (q && !matchesSearch(node, q)) {
        setSearch("");
        setDeferredSearch("");
        clearedBlockingFilter = true;
      }
    }
    if (flowFocusOnly && activeFlow && !flowNodeIds(activeFlow).has(nodeId)) {
      setFlowFocusOnly(false);
      clearedBlockingFilter = true;
    }
    if (pathFocusOnly && paths.length > 0 && !highlight?.nodes.has(nodeId)) {
      setPathFocusOnly(false);
      clearedBlockingFilter = true;
    }
    if (lensHighlightOnly && topicLens !== "feature-trace" && !lensHighlightedIds.has(nodeId)) {
      setLensHighlightOnly(false);
      clearedBlockingFilter = true;
    }
    if (researchMatchedOnly && activeLine && !researchMatchedIds.has(nodeId)) {
      setResearchMatchedOnly(false);
      clearedBlockingFilter = true;
    }
    if (clearedBlockingFilter) {
      toast.info(t("Cleared filters hiding the target node."));
    }

    lastHandledFocusKeyRef.current = reqKey;
    setPendingFocus(null);
    if (trySetSelectedId(nodeId)) {
      setCenterRequest({ id: nodeId, seq: ++centerSeqRef.current });
    }
  }, [
    pendingFocus,
    data,
    dataProp,
    targetId,
    loading,
    selectionLocked,
    selectedId,
    byId,
    language,
    dynamicOnly,
    activeProtectionCategory,
    search,
    deferredSearch,
    flowFocusOnly,
    activeFlow,
    pathFocusOnly,
    paths.length,
    highlight,
    lensHighlightOnly,
    topicLens,
    lensHighlightedIds,
    researchMatchedOnly,
    activeLine,
    researchMatchedIds,
    focusNodeRequest,
    trySetSelectedId,
  ]);

  const selectedNode = selectedId ? (byId.get(selectedId) ?? null) : null;

  const onSelectRef = React.useRef(onNodeSelect);
  onSelectRef.current = onNodeSelect;
  React.useEffect(() => {
    onSelectRef.current?.(selectedNode);
  }, [selectedNode]);

  const selectMethod = React.useCallback(
    (id: string | null) => {
      trySetSelectedId(id);
    },
    [trySetSelectedId],
  );

  const locate = React.useCallback(
    (ids: string[]) => {
      const id = ids.find((x) => byId.has(x));
      if (!id) {
        toast.info(t("That step's method is not in the loaded graph."));
        return;
      }
      if (trySetSelectedId(id)) {
        setCenterRequest({ id, seq: ++centerSeqRef.current });
      }
    },
    [byId, trySetSelectedId],
  );

  const toggleCluster = React.useCallback((pkg: string) => {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(pkg)) next.delete(pkg);
      else next.add(pkg);
      return next;
    });
  }, []);

  const stats = React.useMemo(() => {
    if (!data) return null;
    const computed = {
      total_nodes: data.nodes.length,
      total_edges: data.edges.length,
      dynamic_nodes: data.nodes.filter((n) => n.hit_count > 0).length,
      dynamic_edges: data.edges.filter(isHitEdge).length,
      jni_bridges: data.nodes.filter((n) => n.is_jni_bridge).length,
      sink_nodes: [...layerOf.values()].filter((l) => l === "sink").length,
      flows_count: data.flows?.length ?? 0,
    };
    return { ...computed, ...data.stats };
  }, [data, layerOf]);

  const behaviorCounts = React.useMemo(() => {
    const m = new Map<string, number>();
    for (const n of data?.nodes ?? []) {
      const b = n.behavior?.trim();
      if (b) m.set(b, (m.get(b) ?? 0) + 1);
    }
    return [...m].sort((a, b) => b[1] - a[1]);
  }, [data]);

  const laneCounts = React.useMemo(() => {
    const c = new Map<string, number>(activeSwimlanes.map((l) => [l, 0]));
    const fallback = activeSwimlanes[1] ?? activeSwimlanes[0] ?? "app";
    for (const m of view?.methods ?? []) {
      const l = swimlaneOf.get(m.id) ?? fallback;
      c.set(l, (c.get(l) ?? 0) + 1);
    }
    return c;
  }, [view, activeSwimlanes, swimlaneOf]);

  const hasJvmNodes = React.useMemo(
    () =>
      (data?.nodes ?? []).some((n) => {
        const l = n.language?.trim().toLowerCase();
        return l === "java" || l === "kotlin" || l === "smali";
      }),
    [data],
  );

  const noiseNodeCount = React.useMemo(() => (data?.nodes ?? []).filter((n) => isNoiseNode(n)).length, [data]);

  const languageCounts = React.useMemo(() => {
    const m = new Map<string, number>();
    for (const n of data?.nodes ?? []) {
      const l = n.language?.trim();
      if (l) m.set(l, (m.get(l) ?? 0) + 1);
    }
    const sorted = [...m.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
    if (language !== "all" && !m.has(language)) {
      sorted.push([language, 0]);
    }
    return sorted;
  }, [data, language]);

  // ---- actions ----

  const launch = (focus?: { node?: CallGraphNode | null; flow?: CallGraphFeatureFlow | null }) => {
    const req: LaunchTaskRequest = {
      target: target ?? null,
      targetId: graphTargetId,
      devices,
      focusNode: focus?.node ?? null,
      focusFlow: focus?.flow ?? null,
      template: focus?.node || focus?.flow ? "custom" : undefined,
    };
    if (onLaunchTask) onLaunchTask(req);
    else if (!requestLaunchTask(req)) setLaunchReq(req);
  };

  const runStatic = async () => {
    if (!graphTargetId) return;
    const seq = ++graphReqSeqRef.current;
    setAnalyzing(true);
    try {
      const g = await analyzeStaticCallGraph(graphTargetId);
      if (seq !== graphReqSeqRef.current) return;
      if (scopeTaskId || language !== "all" || dynamicOnly || activeProtectionCategory) {
        setReloadKey((k) => k + 1);
      } else {
        setFetched(g);
        setLastSyncAt(Date.now());
      }
      setError(null);
      setPaths([]);
      setPathMode(null);
      toast.success(
        t("Static map ready: {nodes} methods, {flows} feature flows", {
          nodes: g.nodes.length,
          flows: g.flows?.length ?? 0,
        }),
      );
    } catch (e) {
      toast.error(
        isMissingRouteError(e)
          ? t("This ARTEX server has no /callgraph/{id}/analyze-static yet; update the server.")
          : t("Static mapping failed: {error}", { error: errText(e) }),
      );
    } finally {
      setAnalyzing(false);
    }
  };

  // The server does the whole chain (frida-server, app launch, sampling, write-back), so the
  // UI only needs to refetch afterwards; the request blocks for ~duration_sec + startup time.
  const runTrace = async () => {
    if (!graphTargetId || tracing) return;
    setTracing(true);
    try {
      const res = await runDynamicTrace(graphTargetId, { duration_sec: 10, launch_if_stopped: true });
      setReloadKey((k) => k + 1);
      if (!res.ok) {
        toast.error(
          t("Dynamic trace did not complete on {device}; check frida-server and the app on that device.", {
            device: res.device_id || "?",
          }),
        );
        return;
      }
      onDynamicTraceComplete?.();
      const nodes = res.hit_nodes ?? 0;
      const hits = res.total_hits ?? 0;
      const summary = res.frida_started
        ? t("Dynamic trace done: {nodes} methods hit ({hits} calls); frida-server was started automatically", {
            nodes,
            hits,
          })
        : t("Dynamic trace done: {nodes} methods hit ({hits} calls)", { nodes, hits });
      const description = res.package ? t("{pkg} on {device}", { pkg: res.package, device: res.device_id }) : undefined;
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
      if (nodes === 0) {
        toast.warning(summary, {
          description:
            warnParts.length > 0
              ? warnParts.join(" · ")
              : t("No hooked method ran during sampling. Use the app on the device, then trace again."),
        });
      } else if (dynamicOnly) {
        toast.success(summary, { description });
        if (warnParts.length > 0) {
          toast.warning(t("Dynamic trace warnings"), {
            description: warnParts.join(" · "),
          });
        }
      } else {
        toast.success(summary, {
          description,
          action: { label: t("Show hits only"), onClick: () => setDynamicOnly(true) },
        });
        if (warnParts.length > 0) {
          toast.warning(t("Dynamic trace warnings"), {
            description: warnParts.join(" · "),
          });
        }
      }
    } catch (e) {
      toast.error(
        isMissingRouteError(e)
          ? t("This ARTEX server has no /targets/{id}/dynamic-trace yet; update the server.")
          : t("Dynamic trace failed: {error}", { error: errText(e) }),
      );
    } finally {
      setTracing(false);
    }
  };

  const runPaths = async (mode: CallGraphPathMode) => {
    if (!data) return;
    if (mode === "pair" && (!anchors.a || !anchors.b)) return;
    setPathLoading(mode);
    const limit = mode === "pair" ? 8 : 20;
    let found: CallGraphPath[];
    let local = false;
    try {
      if (!graphTargetId) throw new Error("no target");
      const res = await findCallGraphPaths(graphTargetId, {
        mode,
        from: mode === "pair" ? (anchors.a ?? undefined) : undefined,
        to: mode === "pair" ? (anchors.b ?? undefined) : undefined,
        maxDepth: PATH_MAX_DEPTH,
        limit,
      });
      found = res.paths;
    } catch (e) {
      if (graphTargetId && !isMissingRouteError(e)) {
        toast.error(t("Path search failed: {error}", { error: errText(e) }));
        setPathLoading(null);
        return;
      }
      found = localPaths(data, layerOf, mode, anchors.a, anchors.b, limit);
      local = true;
    }
    setFlowFocusOnly(false);
    setPaths(found);
    setPathMode(mode);
    setPathIndex(mode === "sinks" || found.length === 0 ? -1 : 0);
    setPathLoading(null);
    if (!found.length) {
      toast.info(
        mode === "pair"
          ? t("No call path from A to B within {n} hops.", { n: PATH_MAX_DEPTH })
          : t("No entry-to-sink chain found. Run quick static mapping so sinks get classified."),
      );
    } else if (local) {
      toast.success(t("{n} paths found (searched in the browser; the server has no /paths yet)", { n: found.length }));
    } else {
      toast.success(t("{n} paths found", { n: found.length }));
    }
  };

  const clearPaths = () => {
    setPaths([]);
    setPathMode(null);
    setPathFocusOnly(false);
  };

  // P0-07: Selecting a Feature Flow or toggling "Show only this flow" clears any active Path so
  // the newly selected flow takes over highlight/isolation immediately.
  const handleSelectFlow = (id: string | null) => {
    if (id !== null && (paths.length > 0 || pathMode !== null)) {
      setPaths([]);
      setPathMode(null);
      setPathFocusOnly(false);
    }
    setActiveFlowId(id);
    if (!id) {
      setFlowFocusOnly(false);
      if (inspectorMode === "flow") setInspectorMode("none");
    }
  };

  const handleFlowFocusOnlyChange = (v: boolean) => {
    if (v && (paths.length > 0 || pathMode !== null)) {
      setPaths([]);
      setPathMode(null);
      setPathFocusOnly(false);
    }
    setFlowFocusOnly(v);
  };

  const handlePathFocusOnlyChange = (v: boolean) => {
    if (v) setFlowFocusOnly(false);
    setPathFocusOnly(v);
  };

  // P1-15: Clear separation between Reset Filters and Clear All Focus.
  const resetFilters = () => {
    setSearch("");
    setDeferredSearch("");
    setLanguage("all");
    setDynamicOnly(false);
    setHideNoise(false);
    setLensHighlightOnly(false);
    setResearchMatchedOnly(false);
    setActiveProtectionCategory(null);
    setFlowFocusOnly(false);
    setPathFocusOnly(false);
  };

  const clearAllFocus = () => {
    resetFilters();
    setActiveFlowId(null);
    setPaths([]);
    setPathMode(null);
    setAnchors({ a: null, b: null });
    if (trySetSelectedId(null)) {
      setInspectorMode("none");
    }
    onClearDiffOverlay?.();
  };

  const setAnchor = (anchor: Anchor, id: string | null) => {
    setAnchors((prev) => {
      const next = anchor === "A" ? { ...prev, a: id } : { ...prev, b: id };
      // The same node cannot be both ends.
      if (id && anchor === "A" && prev.b === id) next.b = null;
      if (id && anchor === "B" && prev.a === id) next.a = null;
      return next;
    });
  };

  const openReport = async (flow?: CallGraphFeatureFlow | null) => {
    if (!data) return;
    setReportOpen(true);
    setReportLoading(true);
    setReport(null);
    const title = t("RevLab call-graph report · {sample}", {
      sample: target ? targetLabel(target) : (data.target_label ?? data.target_id),
    });
    try {
      if (!graphTargetId) throw new Error("no target");
      setReport(await getCallGraphReport(graphTargetId, flow?.id));
      setReportLocal(false);
    } catch (e) {
      if (graphTargetId && !isMissingRouteError(e)) {
        toast.error(t("Report export failed: {error}", { error: errText(e) }));
        setReportOpen(false);
        setReportLoading(false);
        return;
      }
      setReport(buildLocalReport(data, layerOf, flow ?? null, title));
      setReportLocal(true);
    }
    setReportLoading(false);
  };

  if (!targetId && !dataProp) {
    return (
      <div
        className={cn(
          "flex flex-col items-center justify-center gap-2 rounded-xl border border-dashed p-10 text-center text-muted-foreground text-sm",
          heightClass,
          className,
        )}
      >
        <WaypointsIcon className="size-10 opacity-40" />
        {t("Select or upload a sample to see its cross-layer behavior & feature-flow graph.")}
      </div>
    );
  }

  const visibleCount = (view?.methods.length ?? 0) + (view?.clusters.length ?? 0);
  const activeScopeMeta = data?.task_scope ?? effectiveProjection?.task_scope;
  const serverFiltered = dynamicOnly || hideNoise || language !== "all" || !!activeProtectionCategory;
  const isTaskScopedEmpty =
    !!scopeTaskId &&
    !loading &&
    !error &&
    (activeScopeMeta?.unattributed_legacy === true || (!!data && data.nodes.length === 0 && !serverFiltered));
  const graphEmpty = !isTaskScopedEmpty && !!data && data.nodes.length === 0 && !serverFiltered;
  const filteredEmpty =
    !isTaskScopedEmpty &&
    ((!!data && data.nodes.length === 0 && serverFiltered) || (!!view && !graphEmpty && visibleCount === 0));
  const flowLike = renderer === "lanes" || renderer === "flow";
  const activeFilterCount =
    (search.trim() ? 1 : 0) +
    (language !== "all" ? 1 : 0) +
    (dynamicOnly ? 1 : 0) +
    (hideNoise ? 1 : 0) +
    (activeProtectionCategory ? 1 : 0) +
    (lensHighlightOnly && topicLens !== "feature-trace" ? 1 : 0) +
    (researchMatchedOnly && activeLine ? 1 : 0) +
    (flowFocusOnly && activeFlow ? 1 : 0) +
    (pathFocusOnly && paths.length > 0 ? 1 : 0);
  const hasAnyFocusState = activeFilterCount > 0 || !!activeFlow || paths.length > 0 || !!diffOverlay || !!selectedId;
  const gaps = effectiveProjection?.gaps ?? [];
  const showNodeInspector = !!(selectedNode && data);
  const showFlowInspector = !showNodeInspector && inspectorMode === "flow" && !!activeFlow;
  const showDiffInspector = !showNodeInspector && !showFlowInspector && inspectorMode === "diff" && !!diffOverlay;
  const showInspector = showNodeInspector || showFlowInspector || showDiffInspector;
  const selectedTopicNode = selectedNode ? topicNodeById.get(selectedNode.id) : undefined;
  const selectedEvidence = selectedTopicNode?.evidence;
  const selectedProtectionCategories = selectedTopicNode?.protection_categories;
  const { state: coverageState, coverage } = graphPanelCoverage(
    loading || topicLoading,
    error ?? topicError,
    data?.stats,
    effectiveProjection?.stats,
  );
  const unifiedDynamicVerifiedCount = coverage?.verified ?? "—";
  const unifiedTotalNodeCount = coverage?.total ?? "—";
  const evidenceProtectionPills = resolveProtectionPills(effectiveProjection?.protection_summary);
  const hasConfirmedEvidenceProtection = evidenceProtectionPills.some((p) => p.status === "detected");
  const hasSuspectedEvidenceProtection = evidenceProtectionPills.some((p) => p.status === "suspected");

  return (
    <div
      className={cn(
        "@container flex min-h-0 min-w-0 flex-col overflow-hidden rounded-xl border bg-card",
        heightClass,
        className,
      )}
    >
      {/* Single 40px Graph Toolbar */}
      <div
        data-testid="graph-toolbar"
        className="flex h-10 shrink-0 flex-nowrap items-center justify-between gap-1 overflow-hidden border-b bg-card px-2 @[900px]:gap-1.5 @[900px]:px-2.5"
      >
        {/* Left Controls */}
        <div className="flex min-w-0 flex-1 flex-nowrap items-center gap-1 overflow-hidden @[900px]:gap-1.5">
          {/* 1. Topic Lens Select */}
          <Select
            value={topicLens}
            onValueChange={(v) => {
              const next = v as RevlabTopicLens;
              setTopicLens(next);
              if (next === "feature-trace") setLensHighlightOnly(false);
            }}
          >
            <SelectTrigger
              className="h-7 w-auto min-w-[48px] max-w-[116px] shrink gap-1 overflow-hidden px-1.5 text-xs font-medium @[900px]:max-w-[148px] @[900px]:px-2 [&>[data-slot=select-value]]:min-w-0 [&>[data-slot=select-value]]:flex-1 [&>[data-slot=select-value]]:overflow-hidden [&>[data-slot=select-value]]:truncate"
              aria-label={t("Feature Trace")}
            >
              {topicLens !== "feature-trace" && (
                <span className={cn("size-1.5 shrink-0 rounded-full", LENS_ACCENT[topicLens].dot)} />
              )}
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {(["feature-trace", "decision-flow", "protection-map", "security-audit"] as RevlabTopicLens[]).map(
                (lens) => (
                  <SelectItem key={lens} value={lens} className="text-xs">
                    <span className="inline-flex items-center gap-1.5">
                      <span>{topicLensLabel(lens)}</span>
                      {lens === topicLens && lens !== "feature-trace" && effectiveProjection && (
                        <span className="font-mono text-[10px] text-muted-foreground tabular-nums">
                          ({lensCoreCount})
                        </span>
                      )}
                    </span>
                  </SelectItem>
                ),
              )}
            </SelectContent>
          </Select>

          {/* 2. View Mode Select */}
          <Select value={renderer} onValueChange={(v) => setRendererChoice(v as Renderer)}>
            <SelectTrigger
              className="h-7 w-auto min-w-[48px] max-w-[108px] shrink gap-1 overflow-hidden px-1.5 text-xs @[900px]:max-w-[132px] @[900px]:px-2 [&>[data-slot=select-value]]:min-w-0 [&>[data-slot=select-value]]:flex-1 [&>[data-slot=select-value]]:overflow-hidden [&>[data-slot=select-value]]:truncate"
              aria-label={t("5-lane view")}
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="lanes" className="text-xs">
                <span className="inline-flex items-center gap-1.5">
                  <Columns3Icon className="size-3.5 text-muted-foreground" />
                  {t("5-lane view")}
                </span>
              </SelectItem>
              <SelectItem value="flow" className="text-xs">
                <span className="inline-flex items-center gap-1.5">
                  <GitForkIcon className="size-3.5 text-muted-foreground" />
                  {t("Dependency view")}
                </span>
              </SelectItem>
              <SelectItem value="g6" className="text-xs">
                <span className="inline-flex items-center gap-1.5">
                  <ShareIcon className="size-3.5 text-muted-foreground" />
                  {t("Large graph (G6)")}
                </span>
              </SelectItem>
            </SelectContent>
          </Select>

          {/* 3. Feature Flow Picker (Popover + Pinnable Left Outline Rail) */}
          <FlowPicker
            flows={flows}
            activeFlowId={activeFlowId}
            focusOnly={flowFocusOnly}
            hasActivePath={paths.length > 0}
            pinnedOutline={pinnedOutline}
            search={flowSearch}
            onSearchChange={setFlowSearch}
            onSelectFlow={handleSelectFlow}
            onFocusOnlyChange={handleFlowFocusOnlyChange}
            onPinnedOutlineChange={setPinnedOutline}
            onInspectFlow={() => {
              if (trySetSelectedId(null)) {
                setInspectorMode("flow");
              }
            }}
            onReport={(flow) => void openReport(flow)}
            onLaunch={(flow) => launch({ flow })}
            getFlowColor={flowColor}
            getFlowNodeCount={(flow) => flowNodeIds(flow).size}
          />

          {/* 4. Filter Popover */}
          <Popover>
            <PopoverTrigger asChild>
              <Button
                size="sm"
                type="button"
                variant={activeFilterCount > 0 ? "secondary" : "outline"}
                className="h-7 shrink-0 gap-1 px-2 text-xs"
                aria-label={t("Advanced filters")}
                title={t("Advanced filters")}
              >
                <SlidersHorizontalIcon className="size-3.5" />
                <span className="hidden @[900px]:inline">{t("Advanced filters")}</span>
                {activeFilterCount > 0 ? (
                  <Badge variant="default" className="h-4 min-w-4 px-1 text-[10px] tabular-nums">
                    {activeFilterCount}
                  </Badge>
                ) : activeLine && researchMatchedIds.size > 0 ? (
                  <span
                    className="size-1.5 shrink-0 rounded-full bg-indigo-500"
                    title={t("Linked to current research line: {title}", { title: activeLine.title })}
                  />
                ) : null}
              </Button>
            </PopoverTrigger>
            <PopoverContent align="start" className="w-80 space-y-2.5 p-3 text-xs">
              <div className="flex items-center justify-between">
                <span className="font-semibold">{t("Advanced filters")}</span>
                {activeFilterCount > 0 && (
                  <Button
                    size="xs"
                    type="button"
                    variant="ghost"
                    className="h-6 px-1.5 text-[11px]"
                    onClick={resetFilters}
                  >
                    {t("Reset filters")}
                  </Button>
                )}
              </div>
              <div className="relative">
                <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
                <Input
                  className="h-7 pl-8 text-xs"
                  value={search}
                  placeholder={t("Name, method, symbol, behavior, 0xaddr…")}
                  onChange={(e) => setSearch(e.target.value)}
                />
              </div>
              <Select value={language} onValueChange={(v) => setLanguage(v as CallGraphLang | "all")}>
                <SelectTrigger className="h-7 w-full text-xs">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all" className="text-xs">
                    {t("All languages")}
                  </SelectItem>
                  {languageCounts.map(([l, count]) => {
                    const lm = langMeta(l);
                    return (
                      <SelectItem key={l} value={l} className="text-xs">
                        {lm.label} ({count})
                      </SelectItem>
                    );
                  })}
                </SelectContent>
              </Select>
              <label htmlFor={`${uid}-hit`} className="flex cursor-pointer items-center justify-between gap-2 text-xs">
                <span>{t("Hit only")}</span>
                <Switch id={`${uid}-hit`} size="sm" checked={dynamicOnly} onCheckedChange={setDynamicOnly} />
              </label>
              <label
                htmlFor={`${uid}-hide-noise`}
                className="flex cursor-pointer items-center justify-between gap-2 text-xs"
                title={t(
                  "Collapse system library, compiler stub, and third-party SDK nodes while keeping boundary sinks",
                )}
              >
                <span className="inline-flex items-center gap-1.5">
                  <span>{t("Hide system libs / SDK")}</span>
                  {noiseNodeCount > 0 && (
                    <span className="font-mono text-[10px] text-muted-foreground tabular-nums">({noiseNodeCount})</span>
                  )}
                </span>
                <Switch id={`${uid}-hide-noise`} size="sm" checked={hideNoise} onCheckedChange={setHideNoise} />
              </label>
              {renderer === "lanes" && (
                <label
                  htmlFor={`${uid}-empty-lanes`}
                  className="flex cursor-pointer items-center justify-between gap-2 text-xs"
                >
                  <span>{t("Show empty swimlanes")}</span>
                  <Switch
                    id={`${uid}-empty-lanes`}
                    size="sm"
                    checked={showEmptyLanes}
                    onCheckedChange={setShowEmptyLanes}
                  />
                </label>
              )}
              {topicLens !== "feature-trace" && (
                <label
                  htmlFor={`${uid}-lens-core`}
                  className="flex cursor-pointer items-center justify-between gap-2 text-xs"
                >
                  <span className="inline-flex items-center gap-1.5">
                    <span className={cn("size-2 shrink-0 rounded-full", LENS_ACCENT[topicLens].dot)} />
                    <span>{t("Lens core only")}</span>
                    <span className="font-mono text-[10px] text-muted-foreground tabular-nums">({lensCoreCount})</span>
                  </span>
                  <Switch
                    id={`${uid}-lens-core`}
                    size="sm"
                    checked={lensHighlightOnly}
                    onCheckedChange={setLensHighlightOnly}
                  />
                </label>
              )}
              {activeLine && (
                <div className="space-y-1">
                  <label
                    htmlFor={`${uid}-research-line`}
                    className="flex cursor-pointer items-center justify-between gap-2 text-xs"
                    title={activeLine.title}
                  >
                    <span className="min-w-0 flex-1">
                      <span className="flex items-center gap-1.5">
                        <GitBranchIcon className="size-3.5 shrink-0 text-indigo-500" />
                        <span className="truncate">
                          {t("Current line only · {count} text matches", { count: researchMatchedIds.size })}
                        </span>
                      </span>
                      <span className="block truncate pl-5 text-[10px] text-muted-foreground">{activeLine.title}</span>
                    </span>
                    <Switch
                      id={`${uid}-research-line`}
                      size="sm"
                      checked={researchMatchedOnly}
                      onCheckedChange={setResearchMatchedOnly}
                    />
                  </label>
                  {researchMatchedIds.size === 0 && (
                    <div className="rounded border border-border/60 bg-muted/40 px-2 py-1 text-[10.5px] text-muted-foreground">
                      {isZh
                        ? `研究线「${activeLine.title}」· 文本匹配 0 个节点`
                        : `Line "${activeLine.title}" · 0 text matches`}
                    </div>
                  )}
                </div>
              )}
              {activeFlow && (
                <label
                  htmlFor={`${uid}-flow-only-filter`}
                  className="flex cursor-pointer items-center justify-between gap-2 text-xs"
                >
                  <span className="truncate">{t("Show only this flow")}</span>
                  <Switch
                    id={`${uid}-flow-only-filter`}
                    size="sm"
                    checked={flowFocusOnly}
                    onCheckedChange={handleFlowFocusOnlyChange}
                  />
                </label>
              )}
              {paths.length > 0 && (
                <label
                  htmlFor={`${uid}-path-only-filter`}
                  className="flex cursor-pointer items-center justify-between gap-2 text-xs"
                >
                  <span className="truncate">{t("Path nodes only")}</span>
                  <Switch
                    id={`${uid}-path-only-filter`}
                    size="sm"
                    checked={pathFocusOnly}
                    onCheckedChange={handlePathFocusOnlyChange}
                  />
                </label>
              )}
              {renderer !== "lanes" && (
                <label
                  htmlFor={`${uid}-cluster`}
                  className="flex cursor-pointer items-center justify-between gap-2 text-xs"
                  title={t("Fold methods into their package / module")}
                >
                  <span className="inline-flex items-center gap-1.5">
                    <LayersIcon className="size-3.5 text-muted-foreground" />
                    {t("Cluster")}
                  </span>
                  <Switch
                    id={`${uid}-cluster`}
                    size="sm"
                    checked={clustered}
                    onCheckedChange={(v) => setClusterChoice(v)}
                  />
                </label>
              )}
              {behaviorCounts.length > 0 && (
                <div className="flex flex-wrap gap-1 border-t pt-2">
                  {behaviorCounts.slice(0, 8).map(([b, c]) => {
                    const bm = behaviorMeta(b);
                    if (!bm) return null;
                    return (
                      <button
                        key={b}
                        type="button"
                        onClick={() => setSearch(search === b ? "" : b)}
                        title={t("Search {behavior} nodes", { behavior: bm.label })}
                        className={cn(
                          "inline-flex items-center gap-0.5 rounded border px-1.5 py-0.5 font-medium text-[10px]",
                          bm.chip,
                          search === b && "ring-1 ring-foreground",
                        )}
                      >
                        <bm.icon className="size-2.5" />
                        {bm.label} {c}
                      </button>
                    );
                  })}
                </div>
              )}
            </PopoverContent>
          </Popover>

          {/* 5. Path Tracer Popover */}
          <div className="inline-flex shrink-0 items-center gap-0.5">
            <Popover>
              <PopoverTrigger asChild>
                <Button
                  size="sm"
                  type="button"
                  variant={pathMode ? "secondary" : "outline"}
                  disabled={!data || graphEmpty}
                  className={cn(
                    "h-7 shrink-0 gap-1 px-2 text-xs",
                    pathMode && "border-amber-500/50 bg-amber-500/10 text-amber-700 dark:text-amber-300",
                  )}
                  aria-label={t("Path tracing")}
                  title={t("Path tracing")}
                >
                  <RouteIcon className="size-3.5" />
                  <span className="hidden @[900px]:inline">{t("Path")}</span>
                  {pathMode && paths.length > 0 && (
                    <span className="font-mono text-[10px] tabular-nums">{paths.length}</span>
                  )}
                </Button>
              </PopoverTrigger>
              <PopoverContent align="start" className="w-[340px] p-3">
                {data && (
                  <PathPopoverBody
                    nodes={data.nodes}
                    layerOf={layerOf}
                    anchors={anchors}
                    onAnchor={setAnchor}
                    onSwap={() => setAnchors((p) => ({ a: p.b, b: p.a }))}
                    loading={pathLoading}
                    onTrace={() => void runPaths("pair")}
                    onSinks={() => void runPaths("sinks")}
                    paths={paths}
                    mode={pathMode}
                    index={pathIndex}
                    onIndex={setPathIndex}
                    focusOnly={pathFocusOnly}
                    onFocusOnly={handlePathFocusOnlyChange}
                    onClear={clearPaths}
                  />
                )}
              </PopoverContent>
            </Popover>
            {pathMode && (
              <Button
                size="icon"
                type="button"
                variant="ghost"
                className="size-7 shrink-0 text-muted-foreground"
                title={t("Clear")}
                aria-label={t("Clear")}
                onClick={clearPaths}
              >
                <XIcon className="size-3.5" />
              </Button>
            )}
          </div>
        </div>

        {/* Right Controls */}
        <div className="flex shrink-0 flex-nowrap items-center gap-1 @[900px]:gap-1.5">
          {/* Diff Overlay pill when active */}
          {diffOverlay && (
            <Button
              size="sm"
              type="button"
              variant={showDiffInspector ? "secondary" : "outline"}
              className="h-7 shrink-0 gap-1 border-primary/40 bg-primary/5 px-2 text-xs"
              onClick={() => {
                if (trySetSelectedId(null)) {
                  setInspectorMode((prev) => (prev === "diff" ? "none" : "diff"));
                }
              }}
              title={diffOverlay.label}
            >
              <span>Diff</span>
              <span className="font-mono text-[10px] text-emerald-600 dark:text-emerald-400">+{diffAddedIds.size}</span>
              <span className="font-mono text-[10px] text-amber-600 dark:text-amber-400">~{diffChangedIds.size}</span>
              {diffMigratedIds.size > 0 && (
                <span className="font-mono text-[10px] text-sky-600 dark:text-sky-400">⇄{diffMigratedIds.size}</span>
              )}
            </Button>
          )}

          {/* 6. Evidence & Stats Popover */}
          <Popover>
            <PopoverTrigger asChild>
              <Button
                size="sm"
                type="button"
                variant="outline"
                data-testid="graph-evidence-trigger"
                data-coverage-state={coverageState}
                data-total-nodes={coverage?.total}
                data-dynamic-verified={coverage?.verified}
                data-lens={topicLens}
                className="h-7 shrink-0 gap-1.5 px-2 text-xs"
                aria-label={t("Evidence")}
                title={t("Evidence")}
              >
                <ShieldCheckIcon className="size-3.5 text-muted-foreground" />
                <span className="hidden @[900px]:inline">{t("Evidence")}</span>
                {coverageState === "error" ? (
                  <AlertTriangleIcon className="size-3 text-amber-500" />
                ) : coverageState === "loading" ? (
                  <Loader2Icon className="size-3 animate-spin text-muted-foreground" />
                ) : effectiveProjection ? (
                  <span className="inline-flex items-center gap-1 font-mono text-[10.5px] tabular-nums">
                    <span data-testid="graph-evidence-static" className="text-muted-foreground">
                      S:{effectiveProjection.stats.static_fact_nodes}
                    </span>
                    <span data-testid="graph-evidence-dynamic" className="text-emerald-600 dark:text-emerald-400">
                      D:{unifiedDynamicVerifiedCount}
                    </span>
                    {effectiveProjection.stats.conflict_nodes > 0 && (
                      <span className="rounded bg-destructive px-1 text-[9.5px] text-destructive-foreground">
                        !{effectiveProjection.stats.conflict_nodes}
                      </span>
                    )}
                  </span>
                ) : stats ? (
                  <span className="inline-flex items-center gap-1 font-mono text-[10.5px] text-muted-foreground tabular-nums">
                    <span>{unifiedTotalNodeCount}</span>
                    <span data-testid="graph-evidence-dynamic" className="text-emerald-600 dark:text-emerald-400">
                      D:{unifiedDynamicVerifiedCount}
                    </span>
                  </span>
                ) : null}
                <ChevronDownIcon className="size-3 text-muted-foreground" />
              </Button>
            </PopoverTrigger>
            <PopoverContent align="end" className="w-80 space-y-2.5 p-3 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold">{t("Evidence")}</span>
                {topicLoading && <Loader2Icon className="size-3 animate-spin text-muted-foreground" />}
              </div>
              {topicError && (
                <div className="flex items-start justify-between gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 p-2 text-[11px] text-amber-800 dark:text-amber-300">
                  <div className="min-w-0 flex-1 break-words">
                    <div className="font-medium">{isZh ? "视角投影加载失败" : "Topic projection failed"}</div>
                    <div className="text-[10px] opacity-85">{topicError}</div>
                  </div>
                  <Button
                    size="xs"
                    type="button"
                    variant="outline"
                    className="h-6 shrink-0 px-2 text-[10.5px]"
                    onClick={() => setTopicRetrySeq((s) => s + 1)}
                  >
                    {t("Retry")}
                  </Button>
                </div>
              )}
              {effectiveProjection && (
                <div className="grid grid-cols-2 gap-1.5">
                  <div className="flex items-center justify-between rounded border px-2 py-1">
                    <span className="text-muted-foreground">S · {t("Static")}</span>
                    <strong className="font-mono tabular-nums">{effectiveProjection.stats.static_fact_nodes}</strong>
                  </div>
                  <div className="flex items-center justify-between rounded border px-2 py-1 text-emerald-700 dark:text-emerald-400">
                    <span>D · {t("Dynamic hit")}</span>
                    <strong className="font-mono tabular-nums">{unifiedDynamicVerifiedCount}</strong>
                  </div>
                  <div className="flex items-center justify-between rounded border px-2 py-1">
                    <span className="text-muted-foreground">? · {t("Inferred by AI")}</span>
                    <strong className="font-mono tabular-nums">{effectiveProjection.stats.inferred_nodes}</strong>
                  </div>
                  <div
                    className={cn(
                      "flex items-center justify-between rounded border px-2 py-1",
                      effectiveProjection.stats.conflict_nodes > 0 &&
                        "border-destructive/50 bg-destructive/10 text-destructive",
                    )}
                  >
                    <span>! · {t("Counterevidence")}</span>
                    <strong className="font-mono tabular-nums">{effectiveProjection.stats.conflict_nodes}</strong>
                  </div>
                  <div className="col-span-2 flex items-center justify-between rounded border px-2 py-1">
                    <span className="text-muted-foreground">✓ · {t("Reviewed")}</span>
                    <strong className="font-mono tabular-nums">{effectiveProjection.stats.human_reviewed_nodes}</strong>
                  </div>
                  {topicLens !== "feature-trace" && (
                    <div className="col-span-2 flex items-center justify-between rounded border px-2 py-1">
                      <span className="inline-flex items-center gap-1.5 text-muted-foreground">
                        <span className={cn("size-2 shrink-0 rounded-full", LENS_ACCENT[topicLens].dot)} />
                        {topicLensLabel(topicLens)} · {t("Lens core")}
                      </span>
                      <strong className="font-mono tabular-nums">
                        {lensCoreCount}/{effectiveProjection.stats.total_nodes}
                      </strong>
                    </div>
                  )}
                </div>
              )}

              {stats && (
                <div className="space-y-1 border-t pt-2 text-[11px] text-muted-foreground">
                  <div className="flex items-center justify-between">
                    <span>
                      <CpuIcon className="mr-1 inline size-3" />
                      {t("{n} methods", { n: unifiedTotalNodeCount })} · {t("{n} edges", { n: stats.total_edges })}
                    </span>
                    {view && (
                      <span className="font-mono tabular-nums">
                        {t("Showing {n}", { n: visibleCount })}
                        {view.clusters.length > 0 && ` (${t("{n} clusters", { n: view.clusters.length })})`}
                      </span>
                    )}
                  </div>
                  <div className="flex flex-wrap gap-x-3 gap-y-0.5">
                    <span className="text-emerald-700 dark:text-emerald-400">
                      <ZapIcon className="mr-0.5 inline size-3" />
                      {t("{n} hit methods", { n: unifiedDynamicVerifiedCount })} ·{" "}
                      {t("{n} hit edges", { n: stats.dynamic_edges })}
                    </span>
                    <span className="text-fuchsia-700 dark:text-fuchsia-400">
                      {t("{n} JNI bridges", { n: stats.jni_bridges })}
                    </span>
                    <span className="text-violet-700 dark:text-violet-400">
                      <SirenIcon className="mr-0.5 inline size-3" />
                      {t("{n} sinks", { n: stats.sink_nodes ?? 0 })}
                    </span>
                  </div>
                  {data?.truncated && (
                    <div className="rounded bg-amber-500/10 px-2 py-1 text-[10.5px] text-amber-700 dark:text-amber-300">
                      {t("Truncated by the server: narrow by language or Hit only to see the rest.")}
                    </div>
                  )}
                  {flowLike && !foldClusters && visibleCount > LARGE_GRAPH_NODES * 2 && (
                    <div className="rounded bg-amber-500/10 px-2 py-1 text-[10.5px] text-amber-700 dark:text-amber-300">
                      {t("Large graph: switch to G6 or Cluster for smoother panning.")}
                    </div>
                  )}
                </div>
              )}

              {/* Data-Driven Protection Mechanisms inside Evidence Popover (P2-05 honest detected vs suspected) */}
              {evidenceProtectionPills.length > 0 && (
                <div className="space-y-1.5 border-t pt-2">
                  <div className="flex items-center justify-between gap-2 text-[11px] font-medium text-muted-foreground">
                    <span className="inline-flex items-center gap-1">
                      <ShieldAlertIcon
                        className={cn("size-3.5", hasConfirmedEvidenceProtection ? "text-rose-500" : "text-amber-500")}
                      />
                      {hasConfirmedEvidenceProtection && hasSuspectedEvidenceProtection
                        ? t("Protection signals (detected & suspected)")
                        : hasConfirmedEvidenceProtection
                          ? t("Detected protections")
                          : t("Suspected protections")}
                    </span>
                    {activeProtectionCategory && (
                      <button
                        type="button"
                        onClick={() => setActiveProtectionCategory(null)}
                        className="text-[10px] text-primary hover:underline"
                      >
                        {t("Clear")}
                      </button>
                    )}
                  </div>
                  <ProtectionPostureStrip
                    summary={effectiveProjection?.protection_summary}
                    activeCategory={activeProtectionCategory}
                    onToggleCategory={handleToggleProtectionCategory}
                    compact
                  />
                </div>
              )}

              {/* Quick Lane Jump inside Evidence/Overview Popover */}
              {renderer === "lanes" && view && visibleCount > 0 && (
                <div className="space-y-1 border-t pt-2">
                  <div className="font-medium text-[11px] text-muted-foreground">
                    {topicLens === "feature-trace" ? t("5-lane view") : topicLensLabel(topicLens)}
                  </div>
                  <div className="flex flex-wrap gap-1">
                    {activeSwimlanes
                      .filter((l) => showEmptyLanes || (laneCounts.get(l) ?? 0) > 0)
                      .map((l, i) => {
                        const m = swimlaneMeta(l, topicLens, hasJvmNodes);
                        return (
                          <button
                            key={l}
                            type="button"
                            onClick={() => setCenterRequest({ id: l, lane: true, seq: Date.now() })}
                            title={t("Zoom to the {lane} lane", { lane: m.label })}
                            className="inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[10.5px] hover:bg-muted"
                          >
                            <span
                              className="inline-flex size-3.5 items-center justify-center rounded font-bold font-mono text-[8.5px] text-white"
                              style={{ backgroundColor: m.hex }}
                            >
                              {i + 1}
                            </span>
                            <span>{m.label}</span>
                            <span className="font-mono text-[10px] text-muted-foreground tabular-nums">
                              {laneCounts.get(l) ?? 0}
                            </span>
                          </button>
                        );
                      })}
                  </div>
                </div>
              )}
            </PopoverContent>
          </Popover>

          {/* 7. Single Compact Gap Popover (lists ALL gaps) */}
          {shouldShowGapTrigger(gaps.length) && (
            <Popover>
              <PopoverTrigger asChild>
                <Button
                  size="sm"
                  type="button"
                  variant="outline"
                  className="h-7 shrink-0 gap-1 border-amber-500/50 bg-amber-500/10 px-1.5 text-xs text-amber-700 hover:bg-amber-500/15 dark:text-amber-300 @[900px]:px-2"
                  aria-label={`${t("Gap")} ${gaps.length}`}
                  title={`${t("Gap")} ${gaps.length}`}
                >
                  <AlertTriangleIcon className="size-3.5" />
                  <span className="hidden @[900px]:inline">{t("Gap")}</span>
                  <span className="font-mono text-[10.5px] tabular-nums">{gaps.length}</span>
                  <ChevronDownIcon className="size-3 opacity-70" />
                </Button>
              </PopoverTrigger>
              <PopoverContent align="end" className="flex max-h-[380px] w-[360px] flex-col gap-0 overflow-hidden p-0">
                <div className="flex shrink-0 items-center justify-between border-b px-3 py-2 text-xs font-semibold">
                  <span className="flex items-center gap-1.5 text-amber-700 dark:text-amber-300">
                    <AlertTriangleIcon className="size-3.5" />
                    {t("Gap")} ({gaps.length})
                  </span>
                </div>
                <div className="min-h-0 flex-1 divide-y overflow-y-auto">
                  {gaps.map((g) => {
                    const localized = formatGapTexts(g, byId);
                    const anchorNode = g.anchor_node_id ? byId.get(g.anchor_node_id) : undefined;
                    const anchorLabel = g.source_label || (anchorNode ? displayName(anchorNode) : g.anchor_node_id);
                    return (
                      <div key={g.id} className="flex w-full flex-col gap-1 px-3 py-2 text-left text-xs">
                        <button
                          type="button"
                          disabled={!g.anchor_node_id}
                          onClick={() => {
                            if (g.anchor_node_id) {
                              locate([g.anchor_node_id]);
                            }
                          }}
                          className="flex w-full flex-col gap-1 rounded text-left transition-colors hover:bg-muted/60 disabled:cursor-default disabled:opacity-60"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <div className="flex min-w-0 items-center gap-1">
                              <Badge
                                variant="outline"
                                className="h-4 shrink-0 border-amber-500/40 bg-amber-500/10 px-1.5 text-[10px] text-amber-700 dark:text-amber-300"
                              >
                                {gapReasonLabel(g.reason)}
                              </Badge>
                              {g.lens_relevant && topicLens !== "feature-trace" && (
                                <Badge
                                  variant="outline"
                                  className={cn("h-4 shrink-0 px-1 text-[9.5px]", LENS_ACCENT[topicLens].chip)}
                                >
                                  {t("Current lens")}
                                </Badge>
                              )}
                            </div>
                            {anchorLabel && (
                              <span
                                className="truncate font-mono text-[10px] text-muted-foreground"
                                title={g.anchor_node_id}
                              >
                                {anchorLabel}
                              </span>
                            )}
                          </div>
                          <p className="whitespace-normal break-words text-[11.5px] text-foreground/90 leading-snug">
                            {localized.summary}
                          </p>
                          {localized.action && (
                            <p className="whitespace-normal break-words text-[10.5px] text-muted-foreground">
                              → {localized.action}
                            </p>
                          )}
                        </button>
                        {localized.rawTechnical && (
                          <details className="rounded border border-border/60 bg-muted/30 px-2 py-1 text-[10px] text-muted-foreground">
                            <summary className="cursor-pointer select-none font-medium">
                              {isZh ? "查看原始技术说明" : "Raw technical details"}
                            </summary>
                            <pre className="mt-1 whitespace-pre-wrap break-words font-mono text-[10px]">
                              {localized.rawTechnical}
                            </pre>
                          </details>
                        )}
                      </div>
                    );
                  })}
                </div>
              </PopoverContent>
            </Popover>
          )}

          {/* 8. ONE Unified Sync Status Popover (NO duplicate SSE badge!) */}
          {!dataProp && targetId && (
            <Popover>
              <PopoverTrigger asChild>
                <Button
                  size="sm"
                  type="button"
                  variant="outline"
                  className={cn("h-7 shrink-0 gap-1.5 px-2 text-xs", growth && "border-amber-500/50 bg-amber-500/10")}
                  aria-label={t("Live")}
                  title={
                    hasActiveTask && !live
                      ? t("An AI task is running on this project, so the graph keeps syncing every 5s")
                      : t("Re-fetch the whole graph (nodes, edges, feature flows) every 5s")
                  }
                >
                  <span className="relative flex size-2 shrink-0">
                    {polling && (
                      <span className="absolute inline-flex size-full animate-ping rounded-full bg-emerald-400 opacity-75" />
                    )}
                    <span
                      className={cn(
                        "relative inline-flex size-2 rounded-full",
                        polling ? "bg-emerald-500" : "bg-neutral-400",
                      )}
                    />
                  </span>
                  <span className="hidden @[660px]:inline">{t("Live")}</span>
                  <ChevronDownIcon className="size-3 text-muted-foreground" />
                </Button>
              </PopoverTrigger>
              <PopoverContent align="end" className="w-72 space-y-2.5 p-3 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="flex items-center gap-1.5 font-semibold">
                    <RadioIcon className={cn("size-3.5", polling ? "text-emerald-500" : "text-muted-foreground")} />
                    {t("Live")}
                  </span>
                  <Badge variant="outline" className="h-4 px-1.5 font-mono text-[10px]">
                    {sseLive ? t("SSE <2s") : polling ? "5s" : t("Off")}
                  </Badge>
                </div>
                {lastSyncAt !== null && (
                  <div className="flex items-center justify-between text-[11px] text-muted-foreground">
                    <span>{t("In sync")}</span>
                    <span className="font-mono tabular-nums">{clockTime(lastSyncAt)}</span>
                  </div>
                )}
                {growth && (
                  <div
                    role="status"
                    className="flex items-center gap-1.5 rounded-md bg-amber-500/15 px-2 py-1.5 text-[11px] font-medium text-amber-700 dark:text-amber-300"
                  >
                    <SparklesIcon className="size-3 shrink-0" />
                    <span>{growthText(growth)}</span>
                  </div>
                )}
                <label
                  htmlFor={`${uid}-live`}
                  className="flex cursor-pointer items-center justify-between gap-2 border-t pt-2 text-xs"
                >
                  <span className="hidden @[660px]:inline">{t("Live")}</span>
                  <Switch id={`${uid}-live`} size="sm" checked={live} onCheckedChange={setLive} />
                </label>
                <Button
                  size="sm"
                  type="button"
                  variant="outline"
                  className="h-7 w-full gap-1.5 text-xs"
                  disabled={loading}
                  onClick={() => {
                    setReloadKey((k) => k + 1);
                    setTopicRetrySeq((s) => s + 1);
                  }}
                >
                  <RefreshCwIcon className={cn("size-3.5", loading && "animate-spin")} />
                  {t("Refresh")}
                </Button>
              </PopoverContent>
            </Popover>
          )}

          {/* 9. More Actions Menu (···) */}
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button
                size="icon"
                type="button"
                variant="outline"
                className="size-7 shrink-0"
                aria-label={t("More")}
                title={t("More")}
              >
                {analyzing || tracing ? (
                  <Loader2Icon className="size-3.5 animate-spin" />
                ) : (
                  <MoreHorizontalIcon className="size-3.5" />
                )}
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-56 text-xs">
              <DropdownMenuItem
                disabled={!graphTargetId || analyzing}
                onSelect={() => void runStatic()}
                className="text-xs"
              >
                {analyzing ? (
                  <Loader2Icon className="size-3.5 animate-spin" />
                ) : (
                  <ZapIcon className="size-3.5 text-emerald-500" />
                )}
                {analyzing ? t("Mapping…") : t("Quick static mapping")}
              </DropdownMenuItem>
              <DropdownMenuItem
                disabled={!graphTargetId || tracing}
                onSelect={() => void runTrace()}
                className="text-xs"
              >
                {tracing ? (
                  <Loader2Icon className="size-3.5 animate-spin" />
                ) : (
                  <SyringeIcon className="size-3.5 text-rose-500" />
                )}
                {tracing ? t("Tracing…") : t("One-click dynamic trace")}
              </DropdownMenuItem>
              <DropdownMenuItem onSelect={() => launch()} className="text-xs">
                <SparklesIcon className="size-3.5 text-indigo-500" />
                {t("Launch AI deep analysis")}
              </DropdownMenuItem>
              <DropdownMenuSeparator />
              <DropdownMenuItem
                disabled={!data || graphEmpty}
                onSelect={() => void openReport(activeFlow)}
                className="text-xs"
              >
                <FileDownIcon className="size-3.5" />
                {t("Export report")}
              </DropdownMenuItem>
              <DropdownMenuItem
                disabled={!view || visibleCount === 0}
                onSelect={() => setFitViewSeq((s) => s + 1)}
                className="text-xs"
              >
                <Maximize2Icon className="size-3.5" />
                {isZh ? "适应视野" : "Fit view"}
              </DropdownMenuItem>
              <DropdownMenuItem disabled={activeFilterCount === 0} onSelect={resetFilters} className="text-xs">
                <SlidersHorizontalIcon className="size-3.5" />
                {t("Reset filters")}
              </DropdownMenuItem>
              <DropdownMenuItem disabled={!hasAnyFocusState} onSelect={clearAllFocus} className="text-xs">
                <XIcon className="size-3.5" />
                {isZh ? "清除全部聚焦" : "Clear all focus"}
              </DropdownMenuItem>
              {diffOverlay && onClearDiffOverlay && (
                <>
                  <DropdownMenuSeparator />
                  <DropdownMenuItem onSelect={onClearDiffOverlay} className="text-xs">
                    <XIcon className="size-3.5" />
                    {t("Clear")} · {t("Regression Diff Overlay")}
                  </DropdownMenuItem>
                </>
              )}
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
      </div>

      {/* Main Graph Body: Optional Pinned Outline Rail + Canvas Viewport + Optional 360px Inspector */}
      <div className="flex min-h-0 min-w-0 flex-1 overflow-hidden">
        {pinnedOutline && flows.length > 0 && (
          <FlowOutlineRail
            flows={flows}
            activeFlowId={activeFlowId}
            focusOnly={flowFocusOnly}
            hasActivePath={paths.length > 0}
            search={flowSearch}
            onSearchChange={setFlowSearch}
            onSelectFlow={handleSelectFlow}
            onFocusOnlyChange={handleFlowFocusOnlyChange}
            onInspectFlow={() => {
              if (trySetSelectedId(null)) {
                setInspectorMode("flow");
              }
            }}
            onReport={(flow) => void openReport(flow)}
            onLaunch={(flow) => launch({ flow })}
            getFlowColor={flowColor}
            getFlowNodeCount={(flow) => flowNodeIds(flow).size}
            onUnpin={() => setPinnedOutline(false)}
          />
        )}

        {/* Dynamic full-height canvas container */}
        <div
          data-testid="graph-viewport"
          className="relative h-full min-h-0 min-w-0 flex-1 overflow-hidden bg-[#f3f4f8] dark:bg-neutral-950"
        >
          {error && (
            <div className="absolute inset-x-3 top-3 z-20 rounded-md border border-red-500/40 bg-card/95 px-3 py-2 text-red-600 text-xs shadow-sm backdrop-blur dark:text-red-400">
              {t("Failed to load call graph: {error}", { error })}
            </div>
          )}
          {!view && loading && (
            <div className="absolute inset-0 flex items-center justify-center gap-2 text-muted-foreground text-sm">
              <Loader2Icon className="size-4 animate-spin" />
              {t("Loading call graph…")}
            </div>
          )}
          {isTaskScopedEmpty && scopeTaskId && (
            <EmptyTaskScopeCard taskId={scopeTaskId} scopeMeta={activeScopeMeta} onClearScope={onClearScopeTask} />
          )}
          {(graphEmpty || (!isTaskScopedEmpty && !data && !loading && !!error)) && (
            <EmptyGraphCard
              canAnalyze={!!graphTargetId}
              analyzing={analyzing}
              onAnalyze={() => void runStatic()}
              onLaunch={() => launch()}
            />
          )}
          {filteredEmpty && (
            <div className="absolute inset-0 flex flex-col items-center justify-center gap-3 p-6 text-center text-muted-foreground text-sm">
              <WaypointsIcon className="size-8 opacity-40" />
              <div>{t("No method matches the current filters.")}</div>
              {dynamicOnly && (
                <>
                  <Badge variant="outline" className="text-xs">
                    {t("Hit only")}
                  </Badge>
                  <div className="max-w-sm text-xs">
                    {t(
                      "No dynamic hits recorded yet. A trace starts Frida, launches the app and records which methods run.",
                    )}
                  </div>
                </>
              )}
              <div className="flex flex-wrap items-center justify-center gap-2">
                {dynamicOnly && (
                  <Button size="sm" disabled={!graphTargetId || tracing} onClick={() => void runTrace()}>
                    {tracing ? <Loader2Icon className="animate-spin" /> : <SyringeIcon />}
                    {tracing ? t("Tracing…") : t("Start Frida & collect dynamic hits")}
                  </Button>
                )}
                <Button size="sm" variant="outline" onClick={resetFilters}>
                  {t("Clear filters")}
                </Button>
              </div>
            </div>
          )}
          {!isTaskScopedEmpty && view && visibleCount > 0 && flowLike && (
            <ReactFlowProvider>
              <FlowCanvas
                view={view}
                layout={renderer === "lanes" ? "lanes" : "layered"}
                topicLens={topicLens}
                activeSwimlanes={activeSwimlanes}
                swimlaneOf={swimlaneOf}
                showEmptyLanes={showEmptyLanes}
                hasJvmNodes={hasJvmNodes}
                lensHighlightedIds={lensHighlightedIds}
                diffAddedIds={diffAddedIds}
                diffChangedIds={diffChangedIds}
                diffMigratedIds={diffMigratedIds}
                diffActive={diffActive}
                researchMatchedIds={researchMatchedIds}
                activeLineTitle={activeLine?.title ?? null}
                lensHighlightOnly={lensHighlightOnly}
                onToggleLensHighlightOnly={() => setLensHighlightOnly((v) => !v)}
                researchMatchedOnly={researchMatchedOnly}
                onToggleResearchMatchedOnly={() => setResearchMatchedOnly((v) => !v)}
                scopeTaskId={scopeTaskId}
                taskScopeMeta={activeScopeMeta}
                onClearScopeTask={onClearScopeTask}
                protectionSummary={effectiveProjection?.protection_summary}
                activeProtectionCategory={activeProtectionCategory}
                onToggleProtectionCategory={handleToggleProtectionCategory}
                selectedId={selectedId}
                highlight={highlight}
                anchors={anchors}
                centerRequest={centerRequest}
                fitViewSeq={fitViewSeq}
                onSelectMethod={selectMethod}
                onToggleCluster={toggleCluster}
              />
            </ReactFlowProvider>
          )}
          {!isTaskScopedEmpty && view && visibleCount > 0 && renderer === "g6" && (
            <G6Canvas
              view={view}
              clustered={clustered}
              topicLens={topicLens}
              lensHighlightedIds={lensHighlightedIds}
              diffAddedIds={diffAddedIds}
              diffChangedIds={diffChangedIds}
              diffMigratedIds={diffMigratedIds}
              diffActive={diffActive}
              researchMatchedIds={researchMatchedIds}
              activeLineTitle={activeLine?.title ?? null}
              lensHighlightOnly={lensHighlightOnly}
              onToggleLensHighlightOnly={() => setLensHighlightOnly((v) => !v)}
              researchMatchedOnly={researchMatchedOnly}
              onToggleResearchMatchedOnly={() => setResearchMatchedOnly((v) => !v)}
              scopeTaskId={scopeTaskId}
              taskScopeMeta={activeScopeMeta}
              onClearScopeTask={onClearScopeTask}
              protectionSummary={effectiveProjection?.protection_summary}
              activeProtectionCategory={activeProtectionCategory}
              onToggleProtectionCategory={handleToggleProtectionCategory}
              selectedId={selectedId}
              highlight={highlight}
              centerRequest={centerRequest}
              fitViewSeq={fitViewSeq}
              onSelectMethod={selectMethod}
            />
          )}
        </div>

        {/* Single-Owner Right Inspector (360px, mounted ONLY when Node / Flow / Diff selected) */}
        {showInspector && (
          <aside
            data-testid="inspector"
            className="flex min-h-0 w-[360px] shrink-0 flex-col overflow-hidden border-l bg-card"
          >
            {showNodeInspector && selectedNode && data && (
              <NodeInspectorPanel
                key={selectedNode.id}
                node={selectedNode}
                data={data}
                layer={layerOf.get(selectedNode.id) ?? "app"}
                anchors={anchors}
                evidenceFlags={selectedEvidence}
                protectionCategories={selectedProtectionCategories}
                protectionSummary={effectiveProjection?.protection_summary}
                target={target}
                lens={topicLens}
                activeLine={activeLine}
                businessProjectId={businessProjectId}
                onSelectLine={onSelectLine}
                onResearchMutated={onResearchMutated}
                onLaunchNodeAITask={(prompt, title) => {
                  if (!target) return;
                  const req: LaunchTaskRequest = {
                    target,
                    focusNode: selectedNode,
                    researchGoal: `${title}\n\n${prompt}`,
                  };
                  if (onLaunchTask) onLaunchTask(req);
                  else setLaunchReq(req);
                }}
                onSelect={(id) => locate([id])}
                onSetAnchor={(a, id) => setAnchor(a, id)}
                onLaunch={() => launch({ node: selectedNode })}
                onClose={() => trySetSelectedId(null)}
              />
            )}
            {showFlowInspector && activeFlow && (
              <FlowInspectorPanel
                flow={activeFlow}
                index={activeFlowIndex}
                steps={activeSteps}
                focusOnly={flowFocusOnly}
                onFocusOnly={handleFlowFocusOnlyChange}
                onLocate={locate}
                onLaunch={() => launch({ flow: activeFlow })}
                onReport={() => void openReport(activeFlow)}
                onClose={() => setInspectorMode("none")}
              />
            )}
            {showDiffInspector && diffOverlay && (
              <DiffInspectorPanel
                diff={diffOverlay}
                onLocate={(id) => locate([id])}
                onClear={onClearDiffOverlay}
                onClose={() => setInspectorMode("none")}
              />
            )}
          </aside>
        )}
      </div>

      <ReportDialog
        open={reportOpen}
        onOpenChange={setReportOpen}
        loading={reportLoading}
        report={report}
        local={reportLocal}
      />
      {launchReq && (
        <LaunchTaskDialog
          {...launchReq}
          open={!!launchReq}
          onOpenChange={(o) => {
            if (!o) setLaunchReq(null);
          }}
        />
      )}
    </div>
  );
}
