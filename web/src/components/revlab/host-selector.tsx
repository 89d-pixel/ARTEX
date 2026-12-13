"use client";

import * as React from "react";

import {
  CheckCircle2Icon,
  CpuIcon,
  LaptopIcon,
  Loader2Icon,
  MonitorIcon,
  PinIcon,
  RadioIcon,
  RefreshCwIcon,
  ServerIcon,
  SmartphoneIcon,
  TerminalIcon,
  WrenchIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";
import { cn } from "@/lib/utils";

import { probeHost } from "./api";
import type { RevlabDevice, RevlabEmulatorKind, RevlabHost, RevlabHostOS } from "./types";

interface HostSelectorProps {
  hosts: RevlabHost[];
  loading?: boolean;
  selectedHostId?: string;
  onSelectHost?: (hostId: string | undefined) => void;
  onHostUpdated?: (host: RevlabHost) => void;
  onRefreshAll?: () => void;
  onOpenDevice?: (hostId: string, device: RevlabDevice) => void;
  className?: string;
}

const OS_META: Record<
  RevlabHostOS,
  {
    label: string;
    short: string;
    badge: string;
    accent: string;
    icon: React.ComponentType<{ className?: string }>;
  }
> = {
  darwin: {
    label: "macOS",
    short: "Darwin",
    badge: "bg-slate-900/10 text-slate-800 dark:bg-slate-200/15 dark:text-slate-200",
    accent: "border-l-slate-600 dark:border-l-slate-400",
    icon: LaptopIcon,
  },
  windows: {
    label: "Windows",
    short: "Win64",
    badge: "bg-sky-500/15 text-sky-700 dark:text-sky-300",
    accent: "border-l-sky-500",
    icon: MonitorIcon,
  },
  linux: {
    label: "Linux",
    short: "Linux",
    badge: "bg-amber-500/15 text-amber-700 dark:text-amber-300",
    accent: "border-l-amber-500",
    icon: ServerIcon,
  },
};

const FEATURED_TOOL_META: Record<string, { label: string; tone: string }> = {
  ida: { label: "IDA Pro", tone: "bg-violet-500/15 text-violet-700 dark:text-violet-300 border-violet-500/30" },
  ghidra: { label: "Ghidra", tone: "bg-rose-500/15 text-rose-700 dark:text-rose-300 border-rose-500/30" },
  mumu: { label: "MuMu", tone: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30" },
  ldplayer: { label: "LDPlayer", tone: "bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-500/30" },
  avd: { label: "Android AVD", tone: "bg-lime-500/15 text-lime-700 dark:text-lime-300 border-lime-500/30" },
  redroid: { label: "redroid", tone: "bg-teal-500/15 text-teal-700 dark:text-teal-300 border-teal-500/30" },
  x64dbg: { label: "x64dbg", tone: "bg-sky-500/15 text-sky-700 dark:text-sky-300 border-sky-500/30" },
  windbg: { label: "WinDbg", tone: "bg-blue-500/15 text-blue-700 dark:text-blue-300 border-blue-500/30" },
  frida: { label: "Frida", tone: "bg-orange-500/15 text-orange-700 dark:text-orange-300 border-orange-500/30" },
  lldb: { label: "LLDB", tone: "bg-cyan-500/15 text-cyan-700 dark:text-cyan-300 border-cyan-500/30" },
  unidbg: { label: "Unidbg", tone: "bg-indigo-500/15 text-indigo-700 dark:text-indigo-300 border-indigo-500/30" },
  unicorn: { label: "Unicorn", tone: "bg-fuchsia-500/15 text-fuchsia-700 dark:text-fuchsia-300 border-fuchsia-500/30" },
  jadx: { label: "JADX", tone: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30" },
  scrcpy: { label: "scrcpy", tone: "bg-teal-500/15 text-teal-700 dark:text-teal-300 border-teal-500/30" },
  goomba: { label: "gooMBA", tone: "bg-purple-500/15 text-purple-700 dark:text-purple-300 border-purple-500/30" },
  "d810-ng": { label: "D-810 ng", tone: "bg-purple-500/15 text-purple-700 dark:text-purple-300 border-purple-500/30" },
  novmp: { label: "NoVmp", tone: "bg-pink-500/15 text-pink-700 dark:text-pink-300 border-pink-500/30" },
  radare2: { label: "radare2", tone: "bg-zinc-500/15 text-zinc-700 dark:text-zinc-300 border-zinc-500/30" },
};

const EMULATOR_LABELS: Record<RevlabEmulatorKind, string> = {
  mumu: "MuMu",
  ldplayer: "LDPlayer",
  avd: "AVD",
  redroid: "redroid",
  corellium: "Corellium",
  usb_android: "USB Android",
  usb_ios: "USB iOS",
};

function formatHeartbeat(lastSeen?: string | number): string {
  if (lastSeen === undefined || lastSeen === null || lastSeen === "") return t("No heartbeat yet");
  const ms = typeof lastSeen === "number" ? (lastSeen > 1e12 ? lastSeen : lastSeen * 1000) : Date.parse(lastSeen);
  if (Number.isNaN(ms)) return String(lastSeen);
  const diffSec = Math.max(0, Math.floor((Date.now() - ms) / 1000));
  if (diffSec < 5) return t("Just now");
  if (diffSec < 60) return t("{n}s ago", { n: diffSec });
  const mins = Math.floor(diffSec / 60);
  if (mins < 60) return t("{n}m ago", { n: mins });
  const hrs = Math.floor(mins / 60);
  return t("{n}h ago", { n: hrs });
}

function sortToolsForDisplay(tools: string[]): string[] {
  const priority = [
    "ida",
    "ghidra",
    "x64dbg",
    "frida",
    "mumu",
    "ldplayer",
    "avd",
    "redroid",
    "lldb",
    "jadx",
    "scrcpy",
    "unidbg",
    "unicorn",
    "goomba",
    "d810-ng",
    "novmp",
    "windbg",
    "radare2",
  ];
  return [...tools].sort((a, b) => {
    const ia = priority.indexOf(a);
    const ib = priority.indexOf(b);
    if (ia !== -1 && ib !== -1) return ia - ib;
    if (ia !== -1) return -1;
    if (ib !== -1) return 1;
    return a.localeCompare(b);
  });
}

export function HostSelector({
  hosts,
  loading = false,
  selectedHostId,
  onSelectHost,
  onHostUpdated,
  onRefreshAll,
  onOpenDevice,
  className,
}: HostSelectorProps) {
  const [probingId, setProbingId] = React.useState<string | null>(null);
  const [expandedTools, setExpandedTools] = React.useState<Record<string, boolean>>({});
  const [probeError, setProbeError] = React.useState<string | null>(null);

  const onlineCount = hosts.filter((h) => h.online).length;
  const totalDevices = hosts.reduce((acc, h) => acc + (h.devices?.filter((d) => d.online).length ?? 0), 0);

  const handleProbe = async (hostId: string) => {
    setProbingId(hostId);
    setProbeError(null);
    try {
      const updated = await probeHost(hostId);
      onHostUpdated?.(updated);
    } catch (err) {
      setProbeError(err instanceof Error ? err.message : String(err));
    } finally {
      setProbingId(null);
    }
  };

  return (
    <div className={cn("flex flex-col gap-4", className)}>
      {/* Summary header */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <h2 className="text-sm font-semibold">{t("Tri-Platform Host Daemons")}</h2>
          <Badge variant="outline" className="gap-1.5 font-mono text-xs">
            <span
              className={cn(
                "size-2 rounded-full",
                onlineCount > 0 ? "bg-emerald-500 animate-pulse" : "bg-muted-foreground/40",
              )}
            />
            {t("{online}/{total} online", { online: onlineCount, total: hosts.length })}
          </Badge>
          <Badge variant="secondary" className="gap-1 font-mono text-xs">
            <SmartphoneIcon className="size-3" />
            {t("{count} live devices", { count: totalDevices })}
          </Badge>
          {selectedHostId && onSelectHost && (
            <Button
              size="xs"
              variant="ghost"
              className="text-xs text-muted-foreground"
              onClick={() => onSelectHost(undefined)}
            >
              {t("Clear pinned host")}
            </Button>
          )}
        </div>
        {onRefreshAll && (
          <Button size="sm" variant="outline" disabled={loading} onClick={onRefreshAll}>
            <RefreshCwIcon className={cn("size-3.5", loading && "animate-spin")} />
            {t("Refresh nodes")}
          </Button>
        )}
      </div>

      {probeError && (
        <div className="rounded-lg border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive">
          {probeError}
        </div>
      )}

      {hosts.length === 0 ? (
        <Card>
          <CardContent className="flex flex-col items-center justify-center gap-3 py-10 text-center">
            <div className="flex size-11 items-center justify-center rounded-full bg-muted">
              <ServerIcon className="size-5 text-muted-foreground" />
            </div>
            <div className="space-y-1">
              <p className="text-sm font-medium">{t("No revlab-hostd nodes connected")}</p>
              <p className="max-w-lg text-xs text-muted-foreground">
                {t(
                  "Start the RevLab desktop app (macOS / Windows) or run revlab-hostd to automatically register local IDA Pro, Ghidra, MuMu, LDPlayer, x64dbg, and Frida runtimes.",
                )}
              </p>
            </div>
            <div className="mt-1 flex flex-wrap justify-center gap-2 font-mono text-[11px] text-muted-foreground">
              <span className="rounded-md border bg-muted/50 px-2 py-1">macOS (arm64): revlab-hostd --register</span>
              <span className="rounded-md border bg-muted/50 px-2 py-1">
                Windows (amd64): revlab-hostd.exe --register
              </span>
              <span className="rounded-md border bg-muted/50 px-2 py-1">
                Linux: docker compose -f docker-compose.revlab.yml up
              </span>
            </div>
          </CardContent>
        </Card>
      ) : (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2 xl:grid-cols-3">
          {hosts.map((host) => {
            const osMeta = OS_META[host.os] ?? OS_META.linux;
            const OsIcon = osMeta.icon;
            const isPinned = selectedHostId === host.id;
            const isProbing = probingId === host.id;
            const sortedTools = sortToolsForDisplay(host.tools ?? []);
            const showAllTools = Boolean(expandedTools[host.id]);
            const visibleTools = showAllTools ? sortedTools : sortedTools.slice(0, 8);
            const hiddenCount = Math.max(0, sortedTools.length - visibleTools.length);
            const devices = host.devices ?? [];
            const onlineDevices = devices.filter((d) => d.online);

            return (
              <Card
                key={host.id}
                size="sm"
                className={cn(
                  "border-l-4 transition-all",
                  osMeta.accent,
                  isPinned && "ring-2 ring-primary/60",
                  !host.online && "opacity-75",
                )}
              >
                <CardHeader className="border-b pb-3">
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex min-w-0 items-center gap-2.5">
                      <div className={cn("flex size-8 shrink-0 items-center justify-center rounded-lg", osMeta.badge)}>
                        <OsIcon className="size-4" />
                      </div>
                      <div className="min-w-0">
                        <CardTitle className="flex items-center gap-1.5 truncate text-sm">
                          <span className="truncate">{host.name || host.id}</span>
                          {isPinned && (
                            <Badge variant="default" className="h-4 px-1.5 text-[10px]">
                              {t("Pinned")}
                            </Badge>
                          )}
                        </CardTitle>
                        <CardDescription className="mt-0.5 flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
                          <span>{osMeta.label}</span>
                          <span>·</span>
                          <span className="inline-flex items-center gap-0.5">
                            <CpuIcon className="size-2.5" />
                            {host.arch}
                          </span>
                          {host.version && (
                            <>
                              <span>·</span>
                              <span>v{host.version}</span>
                            </>
                          )}
                        </CardDescription>
                      </div>
                    </div>

                    <div className="flex shrink-0 items-center gap-1">
                      {onSelectHost && (
                        <Button
                          size="icon-xs"
                          variant={isPinned ? "default" : "ghost"}
                          title={isPinned ? t("Unpin host") : t("Pin host for routing")}
                          onClick={() => onSelectHost(isPinned ? undefined : host.id)}
                        >
                          <PinIcon className="size-3" />
                        </Button>
                      )}
                      <Button
                        size="xs"
                        variant="outline"
                        disabled={isProbing}
                        onClick={() => void handleProbe(host.id)}
                        title={t("Re-probe installed tools and connected emulators")}
                      >
                        {isProbing ? (
                          <Loader2Icon className="size-3 animate-spin" />
                        ) : (
                          <RefreshCwIcon className="size-3" />
                        )}
                        {t("Probe")}
                      </Button>
                    </div>
                  </div>

                  {/* Heartbeat & Endpoint strip */}
                  <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-[11px] text-muted-foreground">
                    <span className="inline-flex items-center gap-1.5">
                      <span
                        className={cn(
                          "size-2 rounded-full",
                          host.online ? "bg-emerald-500 animate-pulse" : "bg-neutral-400 dark:bg-neutral-600",
                        )}
                      />
                      <span className={host.online ? "font-medium text-emerald-600 dark:text-emerald-400" : ""}>
                        {host.online ? t("Online") : t("Offline")}
                      </span>
                      <span>·</span>
                      <span>{formatHeartbeat(host.last_seen)}</span>
                      {typeof host.latency_ms === "number" && host.online && (
                        <span className="font-mono">({host.latency_ms}ms)</span>
                      )}
                    </span>
                    <span className="max-w-44 truncate font-mono text-[10px]" title={host.endpoint}>
                      {host.endpoint}
                    </span>
                  </div>
                </CardHeader>

                <CardContent className="flex flex-col gap-3 pt-3">
                  {/* Detected Tools */}
                  <div className="space-y-1.5">
                    <div className="flex items-center justify-between text-[11px] font-medium text-muted-foreground">
                      <span className="inline-flex items-center gap-1">
                        <WrenchIcon className="size-3" />
                        {t("Detected Toolchain ({count})", { count: sortedTools.length })}
                      </span>
                      {sortedTools.length > 8 && (
                        <button
                          type="button"
                          className="text-primary hover:underline"
                          onClick={() => setExpandedTools((prev) => ({ ...prev, [host.id]: !prev[host.id] }))}
                        >
                          {showAllTools ? t("Collapse") : t("+{count} more", { count: hiddenCount })}
                        </button>
                      )}
                    </div>
                    {sortedTools.length === 0 ? (
                      <p className="text-xs text-muted-foreground">{t("No tools reported — click Probe.")}</p>
                    ) : (
                      <div className="flex flex-wrap gap-1.5">
                        {visibleTools.map((toolId) => {
                          const meta = FEATURED_TOOL_META[toolId];
                          const probedVersion = host.tool_versions?.[toolId]?.trim();
                          const displayLabel = meta ? meta.label : toolId;
                          return (
                            <span
                              key={toolId}
                              className={cn(
                                "inline-flex items-center gap-1 rounded-md border px-1.5 py-0.5 font-mono text-[11px] font-medium",
                                meta ? meta.tone : "border-border bg-muted/50 text-muted-foreground",
                              )}
                            >
                              <CheckCircle2Icon className="size-2.5 shrink-0 opacity-75" />
                              {probedVersion ? `${displayLabel} ${probedVersion}` : displayLabel}
                            </span>
                          );
                        })}
                      </div>
                    )}
                  </div>

                  {/* Attached Devices / Emulators */}
                  <div className="space-y-1.5 border-t pt-2.5">
                    <div className="flex items-center justify-between text-[11px] font-medium text-muted-foreground">
                      <span className="inline-flex items-center gap-1">
                        <SmartphoneIcon className="size-3" />
                        {t("Emulators & Devices ({online}/{total})", {
                          online: onlineDevices.length,
                          total: devices.length,
                        })}
                      </span>
                    </div>
                    {devices.length === 0 ? (
                      <p className="text-xs text-muted-foreground">{t("No emulators or USB devices attached.")}</p>
                    ) : (
                      <div className="flex flex-col gap-1.5">
                        {devices.map((dev) => (
                          <div
                            key={dev.id}
                            className="flex items-center justify-between gap-2 rounded-md border bg-muted/30 px-2.5 py-1.5 text-xs"
                          >
                            <div className="flex min-w-0 items-center gap-2">
                              <span
                                className={cn(
                                  "size-2 shrink-0 rounded-full",
                                  dev.online ? "bg-emerald-500" : "bg-neutral-400",
                                )}
                              />
                              <div className="min-w-0">
                                <div className="flex items-center gap-1.5">
                                  <span className="truncate font-medium">{dev.name || dev.id}</span>
                                  <Badge variant="outline" className="h-4 px-1 font-mono text-[10px]">
                                    {EMULATOR_LABELS[dev.kind] ?? dev.kind}
                                  </Badge>
                                  {dev.abi && (
                                    <span className="font-mono text-[10px] text-muted-foreground">{dev.abi}</span>
                                  )}
                                </div>
                                {dev.adb_addr && (
                                  <div className="flex items-center gap-1 font-mono text-[10px] text-muted-foreground">
                                    <TerminalIcon className="size-2.5" />
                                    {dev.adb_addr}
                                  </div>
                                )}
                              </div>
                            </div>
                            {onOpenDevice && (
                              <Button
                                size="xs"
                                variant={dev.online ? "secondary" : "ghost"}
                                disabled={!dev.online}
                                onClick={() => onOpenDevice(host.id, dev)}
                                className="shrink-0"
                              >
                                <RadioIcon className="size-3" />
                                {t("Live view")}
                              </Button>
                            )}
                          </div>
                        ))}
                      </div>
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
