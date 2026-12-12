"use client";

import * as React from "react";

import {
  BoxIcon,
  CheckCircle2Icon,
  ExternalLinkIcon,
  FilterIcon,
  LayersIcon,
  LockIcon,
  SearchIcon,
  ServerIcon,
  ShieldCheckIcon,
  ShieldQuestionIcon,
  SparklesIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { t } from "@/i18n";
import { cn } from "@/lib/utils";

import type { RevlabExecutionPlane, RevlabHost, RevlabTool, RevlabToolApprovalTier, RevlabToolClass } from "./types";

interface ToolkitPanelProps {
  tools: RevlabTool[];
  hosts?: RevlabHost[];
  loading?: boolean;
  className?: string;
}

interface DeobfTier {
  level: "L1" | "L2" | "L3";
  title: string;
  targets: string;
  pipeline: string;
  output: string;
  toolIds: string[];
  accent: string;
  badgeClass: string;
}

const DEOBF_MATRIX: DeobfTier[] = [
  {
    level: "L1",
    title: "Symbol / String / AST",
    targets: "ProGuard/R8, DEX string encryption & reflection, .NET/Unity Mono, JS obfuscator.io / Webpack",
    pipeline: "jadx --deobf -> simplify (Dalvik virtual exec) · de4dot (.NET) · webcrack + synchrony (JS AST)",
    output: "Readable source, plaintext strings & API endpoints",
    toolIds: ["jadx", "simplify", "de4dot", "webcrack"],
    accent: "border-l-emerald-500",
    badgeClass: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300",
  },
  {
    level: "L2",
    title: "Control Flow & MBA (OLLVM)",
    targets: "OLLVM fla (CFF), bcf (bogus CFG), sub, opaque predicates, Mixed Boolean-Arithmetic (MBA)",
    pipeline: "IDA 9.5 gooMBA + d810-ng (Hex-Rays microcode) -> angr / Triton + Z3 · msynth AST oracle",
    output: "Recovered CFG & clean Hex-Rays pseudocode",
    toolIds: ["goomba", "d810-ng", "msynth", "angr", "triton", "z3"],
    accent: "border-l-amber-500",
    badgeClass: "bg-amber-500/15 text-amber-700 dark:text-amber-300",
  },
  {
    level: "L3",
    title: "VM / VMP Devirtualization",
    targets: "VMProtect 3.x (x64), custom ARM64 native VMP, JS-VMP",
    pipeline:
      "Path A: NoVmp + VTIL (x64 VMP) / Frida Stalker -> Triton & Miasm -> LLVM IR · Path B: Unidbg / Unicorn / Qiling black-box emulation",
    output: "Devirtualized IR / native CFG or runnable verification script",
    toolIds: ["novmp", "vtil", "triton", "miasm", "unidbg", "unicorn", "qiling", "frida"],
    accent: "border-l-violet-500",
    badgeClass: "bg-violet-500/15 text-violet-700 dark:text-violet-300",
  },
];

// Fallback catalog matching revlab/toolkit.go when server catalog has not loaded yet.
const FALLBACK_CATALOG: RevlabTool[] = [
  {
    id: "ida",
    name: "IDA Pro + Hex-Rays (idalib / ida-mcp)",
    class: "static",
    plane: "host_daemon",
    approval: "read_only",
    platforms: ["native", "android", "ios", "windows", "macos", "linux"],
    host_os: ["darwin", "windows", "linux"],
    phases: ["deep_static"],
    availability: "host_native",
    skill: "revlab-native-re",
    purpose:
      "Headless batch analysis via idalib/idat and interactive queries via ida-mcp on operator macOS/Windows IDA Pro.",
  },
  {
    id: "ghidra",
    name: "Ghidra (Native ARM64 / Sidecar)",
    class: "static",
    plane: "sidecar",
    approval: "read_only",
    platforms: ["native", "android", "ios", "windows", "macos", "linux"],
    phases: ["deep_static"],
    availability: "bundled",
    skill: "ghidra",
    purpose:
      "Decompile native binaries, resolve JNI_OnLoad/exports, rank attack surface and export native call graphs.",
  },
  {
    id: "jadx",
    name: "JADX / REA",
    class: "static",
    plane: "host_daemon",
    approval: "read_only",
    platforms: ["android"],
    phases: ["static_triage", "deep_static"],
    availability: "host_mcp",
    skill: "rea",
    purpose: "DEX->Java decompile (with --deobf), class/method graph, string and endpoint extraction via rea/jadx MCP.",
  },
  {
    id: "goomba",
    name: "Hex-Rays gooMBA",
    class: "deobfuscate",
    plane: "host_daemon",
    approval: "read_only",
    platforms: ["native", "android", "ios", "windows", "macos", "linux"],
    host_os: ["darwin", "windows"],
    phases: ["deep_static"],
    availability: "host_native",
    skill: "revlab-deobfuscate-vm",
    purpose: "Simplify Mixed Boolean-Arithmetic (MBA) expressions inside Hex-Rays decompiler (IDA Pro 9.5).",
  },
  {
    id: "d810-ng",
    name: "D-810 ng (Microcode Deobfuscator)",
    class: "deobfuscate",
    plane: "host_daemon",
    approval: "read_only",
    platforms: ["native", "android", "ios", "windows", "macos", "linux"],
    host_os: ["darwin", "windows"],
    phases: ["deep_static"],
    availability: "host_native",
    skill: "revlab-deobfuscate-vm",
    purpose:
      "IDA Hex-Rays microcode plugin that unflattens OLLVM CFF, eliminates opaque predicates and simplifies MBA with Z3.",
  },
  {
    id: "triton",
    name: "Triton DBA (Symbolic + Taint + LLVM)",
    class: "deobfuscate",
    plane: "sandbox_mcp",
    approval: "read_only",
    platforms: ["native", "android", "ios", "windows", "linux"],
    phases: ["deep_static", "hybrid"],
    availability: "bundled",
    skill: "revlab-deobfuscate-vm",
    purpose:
      "Dynamic binary analysis, taint tracking, symbolic execution and LLVM-IR lifting for trace-based VM devirtualization.",
  },
  {
    id: "novmp",
    name: "NoVmp (VMProtect x64 Devirtualizer)",
    class: "deobfuscate",
    plane: "host_daemon",
    approval: "read_only",
    platforms: ["windows"],
    host_os: ["windows", "linux"],
    phases: ["deep_static"],
    availability: "host_native",
    skill: "revlab-deobfuscate-vm",
    purpose:
      "VTIL-powered static devirtualizer for VMProtect 3.x x64 binaries: lifts VM handlers to optimized IR and native CFG.",
  },
  {
    id: "unidbg",
    name: "Unidbg (Android/iOS Native Emulator)",
    class: "emulation",
    plane: "host_daemon",
    approval: "read_only",
    platforms: ["android", "ios", "native"],
    host_os: ["darwin", "windows", "linux"],
    phases: ["deep_static", "dynamic", "hybrid"],
    availability: "host_native",
    skill: "revlab-emulate",
    purpose:
      "Emulate Android JNI .so libraries with full JNI/syscall shims to run or trace OLLVM/VMP-protected crypto functions without a device.",
  },
  {
    id: "unicorn",
    name: "Unicorn Engine",
    class: "emulation",
    plane: "host_daemon",
    approval: "read_only",
    platforms: ["native", "android", "ios", "windows", "macos", "linux"],
    host_os: ["darwin", "windows", "linux"],
    phases: ["deep_static", "dynamic"],
    availability: "host_native",
    skill: "revlab-emulate",
    purpose: "Emulate isolated ARM/ARM64/x86/x64 functions (crypto, string-mangling, anti-debug) without a device.",
  },
  {
    id: "frida",
    name: "Frida (Host Runtime)",
    class: "dynamic",
    plane: "host_daemon",
    approval: "mutating",
    platforms: ["android", "ios", "windows", "macos", "linux", "native"],
    host_os: ["darwin", "windows", "linux"],
    phases: ["dynamic", "hybrid"],
    availability: "host_native",
    skill: "revlab-dynamic-debug",
    purpose:
      "Attach/spawn instrumentation: hook Java/Obj-C/Swift/native/PE methods, log args/returns/stacks and feed Stalker traces.",
  },
  {
    id: "x64dbg",
    name: "x64dbg (Windows Debugger)",
    class: "dynamic",
    plane: "host_daemon",
    approval: "mutating",
    platforms: ["windows"],
    host_os: ["windows"],
    phases: ["dynamic", "hybrid"],
    availability: "host_native",
    skill: "revlab-dynamic-debug",
    purpose:
      "Interactive and scripted x86/x64 Windows PE debugging, Scylla IAT dump, hardware breakpoints and trace export.",
  },
  {
    id: "frida-dexdump",
    name: "frida-dexdump / BlackDex",
    class: "unpack",
    plane: "host_daemon",
    approval: "mutating",
    platforms: ["android"],
    host_os: ["darwin", "windows", "linux"],
    phases: ["dynamic", "hybrid"],
    availability: "host_native",
    skill: "revlab-unpack-traffic",
    purpose: "Dump decrypted DEX files from runtime memory to defeat Android packers/shells.",
  },
];

const PLANE_META: Record<
  RevlabExecutionPlane,
  { label: string; badge: string; icon: React.ComponentType<{ className?: string }> }
> = {
  sandbox_mcp: {
    label: "Sandbox MCP",
    badge: "bg-sky-500/15 text-sky-700 dark:text-sky-300",
    icon: BoxIcon,
  },
  host_daemon: {
    label: "Host Daemon",
    badge: "bg-violet-500/15 text-violet-700 dark:text-violet-300",
    icon: ServerIcon,
  },
  sidecar: {
    label: "Sidecar",
    badge: "bg-teal-500/15 text-teal-700 dark:text-teal-300",
    icon: LayersIcon,
  },
};

const CLASS_META: Record<RevlabToolClass, { label: string; color: string }> = {
  static: { label: "Static", color: "bg-slate-500/15 text-slate-700 dark:text-slate-300" },
  deobfuscate: { label: "Deobf / VM", color: "bg-purple-500/15 text-purple-700 dark:text-purple-300" },
  emulation: { label: "Emulation", color: "bg-indigo-500/15 text-indigo-700 dark:text-indigo-300" },
  dynamic: { label: "Dynamic", color: "bg-orange-500/15 text-orange-700 dark:text-orange-300" },
  unpack: { label: "Unpack", color: "bg-rose-500/15 text-rose-700 dark:text-rose-300" },
  provisioning: { label: "Provisioning", color: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300" },
  network: { label: "Network", color: "bg-cyan-500/15 text-cyan-700 dark:text-cyan-300" },
};

const PLANE_FILTERS: Array<{ value: RevlabExecutionPlane | "all"; label: string }> = [
  { value: "all", label: "All Planes" },
  { value: "sandbox_mcp", label: "sandbox_mcp" },
  { value: "host_daemon", label: "host_daemon" },
  { value: "sidecar", label: "sidecar" },
];

const CLASS_FILTERS: Array<{ value: RevlabToolClass | "all"; label: string }> = [
  { value: "all", label: "All Classes" },
  { value: "static", label: "static" },
  { value: "deobfuscate", label: "deobfuscate" },
  { value: "emulation", label: "emulation" },
  { value: "dynamic", label: "dynamic" },
  { value: "unpack", label: "unpack" },
  { value: "provisioning", label: "provisioning" },
  { value: "network", label: "network" },
];

const APPROVAL_FILTERS: Array<{ value: RevlabToolApprovalTier | "all"; label: string }> = [
  { value: "all", label: "All Approvals" },
  { value: "read_only", label: "read_only (allow)" },
  { value: "mutating", label: "mutating (ask)" },
];

export function ToolkitPanel({ tools, hosts = [], loading = false, className }: ToolkitPanelProps) {
  const [plane, setPlane] = React.useState<RevlabExecutionPlane | "all">("all");
  const [toolClass, setToolClass] = React.useState<RevlabToolClass | "all">("all");
  const [approval, setApproval] = React.useState<RevlabToolApprovalTier | "all">("all");
  const [activeTier, setActiveTier] = React.useState<"L1" | "L2" | "L3" | null>(null);
  const [query, setQuery] = React.useState("");

  const catalog = tools.length > 0 ? tools : FALLBACK_CATALOG;
  const usingFallback = tools.length === 0;

  // Map tool ID -> online host names where it was detected
  const detectedHostMap = React.useMemo(() => {
    const map = new Map<string, string[]>();
    for (const h of hosts) {
      if (!h.online) continue;
      for (const tid of h.tools ?? []) {
        const list = map.get(tid) ?? [];
        list.push(`${h.name || h.id} (${h.os})`);
        map.set(tid, list);
      }
    }
    return map;
  }, [hosts]);

  const activeTierToolIds = React.useMemo(() => {
    if (!activeTier) return null;
    const tier = DEOBF_MATRIX.find((x) => x.level === activeTier);
    return tier ? new Set(tier.toolIds) : null;
  }, [activeTier]);

  const filtered = React.useMemo(() => {
    const q = query.trim().toLowerCase();
    return catalog.filter((item) => {
      if (plane !== "all" && item.plane !== plane) return false;
      if (toolClass !== "all" && item.class !== toolClass) return false;
      if (approval !== "all" && item.approval !== approval) return false;
      if (activeTierToolIds && !activeTierToolIds.has(item.id)) return false;
      if (q) {
        const hay =
          `${item.id} ${item.name} ${item.purpose} ${item.skill ?? ""} ${item.platforms.join(" ")}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [catalog, plane, toolClass, approval, activeTierToolIds, query]);

  const clearFilters = () => {
    setPlane("all");
    setToolClass("all");
    setApproval("all");
    setActiveTier(null);
    setQuery("");
  };

  const hasFilters =
    plane !== "all" || toolClass !== "all" || approval !== "all" || activeTier !== null || query.trim() !== "";

  return (
    <div className={cn("flex flex-col gap-5", className)}>
      {/* L1 / L2 / L3 Deobfuscation & VM Devirtualization Matrix */}
      <section className="space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <SparklesIcon className="size-4 text-violet-500" />
            <h2 className="text-sm font-semibold">{t("L1 / L2 / L3 Deobfuscation & VM Devirtualization Matrix")}</h2>
          </div>
          {activeTier && (
            <Button size="xs" variant="ghost" onClick={() => setActiveTier(null)}>
              {t("Showing {tier} weapons — clear", { tier: activeTier })}
            </Button>
          )}
        </div>

        <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
          {DEOBF_MATRIX.map((tier) => {
            const selected = activeTier === tier.level;
            const onlineReady = tier.toolIds.filter((id) => detectedHostMap.has(id)).length;
            return (
              <button
                key={tier.level}
                type="button"
                onClick={() => setActiveTier((prev) => (prev === tier.level ? null : tier.level))}
                className={cn(
                  "flex flex-col gap-2 rounded-xl border border-l-4 bg-card p-3.5 text-left transition-all hover:bg-muted/30",
                  tier.accent,
                  selected && "ring-2 ring-primary/60 bg-primary/5",
                )}
              >
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Badge className={cn("font-mono text-xs", tier.badgeClass)}>{tier.level}</Badge>
                    <span className="text-xs font-semibold">{tier.title}</span>
                  </div>
                  {onlineReady > 0 && (
                    <span className="inline-flex items-center gap-1 font-mono text-[10px] text-emerald-600 dark:text-emerald-400">
                      <CheckCircle2Icon className="size-3" />
                      {onlineReady} host-ready
                    </span>
                  )}
                </div>
                <p className="text-[11px] text-muted-foreground">
                  <span className="font-medium text-foreground">{t("Targets")}:</span> {tier.targets}
                </p>
                <p className="font-mono text-[11px] leading-relaxed text-muted-foreground">{tier.pipeline}</p>
                <div className="mt-auto flex flex-wrap gap-1 pt-1">
                  {tier.toolIds.map((id) => {
                    const isReady = detectedHostMap.has(id);
                    return (
                      <span
                        key={id}
                        className={cn(
                          "rounded border px-1.5 py-0.5 font-mono text-[10px]",
                          isReady
                            ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                            : "border-border bg-muted/40 text-muted-foreground",
                        )}
                      >
                        {id}
                      </span>
                    );
                  })}
                </div>
              </button>
            );
          })}
        </div>
      </section>

      {/* Filter Bar */}
      <section className="flex flex-col gap-2.5 rounded-xl border bg-card p-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative min-w-52 flex-1">
            <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
            <Input
              className="h-8 pl-8 text-xs"
              value={query}
              placeholder={t("Search tools by name, ID, skill, platform, or capability…")}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>
          <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
            <FilterIcon className="size-3.5" />
            <span className="font-mono">
              {t("{shown}/{total} tools", { shown: filtered.length, total: catalog.length })}
            </span>
            {usingFallback && !loading && (
              <Badge variant="outline" className="text-[10px]">
                {t("Offline Catalog")}
              </Badge>
            )}
            {hasFilters && (
              <Button size="xs" variant="ghost" onClick={clearFilters}>
                {t("Reset")}
              </Button>
            )}
          </div>
        </div>

        {/* Plane + Approval filters */}
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2 text-xs">
          <div className="flex flex-wrap items-center gap-1">
            <span className="mr-1 text-[11px] font-medium text-muted-foreground">{t("Plane")}:</span>
            {PLANE_FILTERS.map((f) => (
              <Button
                key={f.value}
                size="xs"
                variant={plane === f.value ? "default" : "outline"}
                className="font-mono text-[11px]"
                onClick={() => setPlane(f.value)}
              >
                {f.label}
              </Button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-1">
            <span className="mr-1 text-[11px] font-medium text-muted-foreground">{t("Approval")}:</span>
            {APPROVAL_FILTERS.map((f) => (
              <Button
                key={f.value}
                size="xs"
                variant={approval === f.value ? "default" : "outline"}
                className="font-mono text-[11px]"
                onClick={() => setApproval(f.value)}
              >
                {f.label}
              </Button>
            ))}
          </div>
        </div>

        {/* Class filter pills */}
        <div className="flex flex-wrap items-center gap-1 text-xs">
          <span className="mr-1 text-[11px] font-medium text-muted-foreground">{t("Category")}:</span>
          {CLASS_FILTERS.map((f) => (
            <Button
              key={f.value}
              size="xs"
              variant={toolClass === f.value ? "secondary" : "ghost"}
              className={cn("font-mono text-[11px]", toolClass === f.value && "ring-1 ring-border")}
              onClick={() => setToolClass(f.value)}
            >
              {f.label}
            </Button>
          ))}
        </div>
      </section>

      {/* Catalog Grid */}
      {filtered.length === 0 ? (
        <div className="rounded-xl border border-dashed p-8 text-center text-sm text-muted-foreground">
          {t("No tools match the active filters.")}
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
          {filtered.map((tool) => {
            const planeMeta = PLANE_META[tool.plane];
            const PlaneIcon = planeMeta.icon;
            const classMeta = CLASS_META[tool.class];
            const onlineHosts = detectedHostMap.get(tool.id) ?? [];

            return (
              <Card key={tool.id} size="sm" className="flex flex-col justify-between">
                <CardHeader className="pb-2">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <CardTitle className="flex items-center gap-1.5 text-sm">
                        <span className="truncate">{tool.name}</span>
                      </CardTitle>
                      <CardDescription className="mt-0.5 flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
                        <span>{tool.id}</span>
                        {tool.skill && (
                          <>
                            <span>·</span>
                            <span>skill:{tool.skill}</span>
                          </>
                        )}
                      </CardDescription>
                    </div>

                    {tool.approval === "mutating" ? (
                      <Badge className="shrink-0 gap-1 bg-amber-500/15 text-amber-700 dark:text-amber-300">
                        <ShieldQuestionIcon className="size-3" />
                        ask
                      </Badge>
                    ) : (
                      <Badge variant="outline" className="shrink-0 gap-1 text-emerald-700 dark:text-emerald-400">
                        <ShieldCheckIcon className="size-3" />
                        allow
                      </Badge>
                    )}
                  </div>

                  <div className="mt-2 flex flex-wrap gap-1.5">
                    <Badge className={cn("h-5 gap-1 font-mono text-[10px]", planeMeta.badge)}>
                      <PlaneIcon className="size-2.5" />
                      {tool.plane}
                    </Badge>
                    <Badge className={cn("h-5 font-mono text-[10px]", classMeta.color)}>{classMeta.label}</Badge>
                    {onlineHosts.length > 0 && (
                      <Badge className="h-5 gap-1 bg-emerald-500/15 font-mono text-[10px] text-emerald-700 dark:text-emerald-300">
                        <CheckCircle2Icon className="size-2.5" />
                        {t("Detected ({n})", { n: onlineHosts.length })}
                      </Badge>
                    )}
                  </div>
                </CardHeader>

                <CardContent className="flex flex-1 flex-col justify-between gap-2.5 pt-0">
                  <p className="text-xs leading-relaxed text-muted-foreground">{tool.purpose}</p>

                  <div className="space-y-1.5 border-t pt-2">
                    <div className="flex flex-wrap items-center justify-between gap-1 text-[10px] text-muted-foreground">
                      <div className="flex flex-wrap gap-1">
                        {tool.platforms.map((p) => (
                          <span key={p} className="rounded bg-muted px-1.5 py-0.5 font-mono">
                            {p}
                          </span>
                        ))}
                      </div>
                      {tool.host_os && tool.host_os.length > 0 && (
                        <span className="font-mono">OS: {tool.host_os.join("/")}</span>
                      )}
                    </div>

                    {onlineHosts.length > 0 && (
                      <div className="truncate font-mono text-[10px] text-emerald-600 dark:text-emerald-400">
                        {t("Active on")}: {onlineHosts.join(", ")}
                      </div>
                    )}

                    {tool.license_note && (
                      <div className="flex items-start gap-1 text-[10px] text-muted-foreground">
                        <LockIcon className="mt-0.5 size-2.5 shrink-0" />
                        <span>{tool.license_note}</span>
                      </div>
                    )}

                    {tool.upstream && (
                      <a
                        href={tool.upstream}
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex items-center gap-1 text-[10px] text-primary hover:underline"
                      >
                        <ExternalLinkIcon className="size-2.5" />
                        {tool.upstream.replace(/^https?:\/\//, "")}
                      </a>
                    )}
                  </div>
                </CardContent>
              </Card>
            );
          })}
        </div>
      )}
    </div>
  );
}
