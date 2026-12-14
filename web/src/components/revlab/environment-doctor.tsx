"use client";

import * as React from "react";

import Link from "next/link";

import {
  ChevronDownIcon,
  CircleCheckIcon,
  CircleMinusIcon,
  CircleXIcon,
  ClipboardCopyIcon,
  ExternalLinkIcon,
  FileDownIcon,
  FolderCogIcon,
  InfoIcon,
  KeyRoundIcon,
  LaptopIcon,
  ListFilterIcon,
  Loader2Icon,
  LockIcon,
  PencilIcon,
  PlugIcon,
  PlusIcon,
  PuzzleIcon,
  RefreshCwIcon,
  RotateCcwIcon,
  SaveIcon,
  ServerIcon,
  StethoscopeIcon,
  Trash2Icon,
  TriangleAlertIcon,
  VariableIcon,
  WrenchIcon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { MOCK } from "@/lib/mock/enabled";
import { cn, copyText } from "@/lib/utils";

import { getDoctorReport, getHostToolConfig, isMissingRouteError, probeHost, updateHostToolConfig } from "./api";
import { hostOsLabel, present } from "./device-meta";
import {
  buildInstallScript,
  envVarLine,
  isServerEnvVar,
  normalizeCommand,
  scriptableChecks,
  scriptDialect,
  scriptFileName,
  serverEnvLine,
} from "./doctor-script";
import {
  buildHostdCommands,
  CopyBlock,
  isLoopbackOrigin,
  SERVER_ENV_SNIPPET,
  TOKEN_PLACEHOLDER,
  useServerOrigin,
} from "./readiness";
import type {
  DoctorCategory,
  DoctorCheckResult,
  DoctorCheckStatus,
  DoctorReport,
  DoctorTier,
  RevlabCustomToolSpec,
  RevlabHost,
  RevlabHostOS,
  RevlabHostToolConfig,
  RevlabHostToolConfigUpdate,
} from "./types";

// Environment Doctor: answers "what is missing on this machine, what does that
// break, and exactly how do I fix it" for any macOS / Windows / Linux box, so a
// new operator never has to ask. It can evaluate a connected host or, with no
// host at all, preview the install template for a chosen OS.

type DoctorTarget = { kind: "host"; hostId: string } | { kind: "os"; os: RevlabHostOS };

const PREVIEW_OS: Array<{ id: RevlabHostOS; label: string }> = [
  { id: "darwin", label: "macOS" },
  { id: "windows", label: "Windows" },
  { id: "linux", label: "Linux" },
];

const CATEGORY_ORDER: DoctorCategory[] = ["core", "android", "native", "deobfuscate", "ios", "windows_pe", "traffic"];

const CATEGORY_LABEL: Record<DoctorCategory, string> = {
  core: "Core",
  android: "Android",
  native: "Native",
  deobfuscate: "Deobfuscate & VM",
  ios: "iOS",
  windows_pe: "Windows PE",
  traffic: "Traffic",
};

const TIER_META: Record<DoctorTier, { label: string; className: string }> = {
  required: { label: "Required", className: "border-red-500/40 text-red-700 dark:text-red-400" },
  recommended: { label: "Recommended", className: "border-sky-500/40 text-sky-700 dark:text-sky-400" },
  optional: { label: "Optional", className: "text-muted-foreground" },
};

const STATUS_META: Record<
  DoctorCheckStatus,
  { label: string; icon: React.ComponentType<{ className?: string }>; iconClass: string; badgeClass: string }
> = {
  ok: {
    label: "Ready",
    icon: CircleCheckIcon,
    iconClass: "text-emerald-500",
    badgeClass: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300",
  },
  missing: {
    label: "Missing (required)",
    icon: CircleXIcon,
    iconClass: "text-red-500",
    badgeClass: "bg-red-500/15 text-red-700 dark:text-red-300",
  },
  optional_missing: {
    label: "Missing (optional)",
    icon: TriangleAlertIcon,
    iconClass: "text-amber-500",
    badgeClass: "bg-amber-500/15 text-amber-700 dark:text-amber-300",
  },
  not_applicable: {
    label: "Not applicable",
    icon: CircleMinusIcon,
    iconClass: "text-muted-foreground",
    badgeClass: "bg-muted text-muted-foreground",
  },
};

function statusMeta(status: string) {
  return STATUS_META[status as DoctorCheckStatus] ?? STATUS_META.not_applicable;
}

function tierMeta(tier: string) {
  return TIER_META[tier as DoctorTier] ?? TIER_META.optional;
}

function errText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function guessBrowserOS(): RevlabHostOS {
  const ua = window.navigator.userAgent;
  if (/Windows/i.test(ua)) return "windows";
  if (/Linux/i.test(ua) && !/Android/i.test(ua)) return "linux";
  return "darwin";
}

function targetKey(target: DoctorTarget): string {
  return target.kind === "host" ? `host:${target.hostId}` : `os:${target.os}`;
}

// Unknown categories from a newer server still render, after the known ones.
function groupByCategory(checks: DoctorCheckResult[]): Array<[string, DoctorCheckResult[]]> {
  const groups = new Map<string, DoctorCheckResult[]>();
  for (const c of checks) {
    const list = groups.get(c.category) ?? [];
    list.push(c);
    groups.set(c.category, list);
  }
  const rank = (cat: string) => {
    const i = CATEGORY_ORDER.indexOf(cat as DoctorCategory);
    return i === -1 ? CATEGORY_ORDER.length : i;
  };
  return [...groups.entries()].sort((a, b) => rank(a[0]) - rank(b[0]) || a[0].localeCompare(b[0]));
}

function scoreTone(report: DoctorReport): { bar: string; text: string } {
  if (report.missing_required > 0) return { bar: "bg-red-500", text: "text-red-600 dark:text-red-400" };
  if (report.score_percent < 80) return { bar: "bg-amber-500", text: "text-amber-600 dark:text-amber-400" };
  return { bar: "bg-emerald-500", text: "text-emerald-600 dark:text-emerald-400" };
}

function downloadText(filename: string, text: string) {
  const blob = new Blob([text], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  try {
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
  } finally {
    URL.revokeObjectURL(url);
  }
}

// ---------- Missing overview & filters ----------

type CheckFilter = "all" | "missing" | "required" | "recommended" | "optional" | "ready";

function isMissing(c: DoctorCheckResult): boolean {
  return c.status === "missing" || c.status === "optional_missing";
}

// Bucket by tier rather than status: "optional_missing" covers both recommended
// and optional tools, and operators triage by how much a gap hurts.
function missingTier(c: DoctorCheckResult): DoctorTier | null {
  if (!isMissing(c)) return null;
  return c.tier === "required" || c.tier === "recommended" ? c.tier : "optional";
}

function matchesFilter(c: DoctorCheckResult, filter: CheckFilter): boolean {
  if (filter === "all") return true;
  if (filter === "missing") return isMissing(c);
  if (filter === "ready") return c.status === "ok";
  return missingTier(c) === filter;
}

const FILTERS: Array<{ id: CheckFilter; label: string; tone: string; dot?: string }> = [
  {
    id: "required",
    label: "Missing required",
    tone: "border-red-500/50 bg-red-500/10 text-red-700 dark:text-red-300",
    dot: "bg-red-500",
  },
  {
    id: "recommended",
    label: "Missing recommended",
    tone: "border-amber-500/50 bg-amber-500/10 text-amber-700 dark:text-amber-300",
    dot: "bg-amber-500",
  },
  {
    id: "optional",
    label: "Missing optional",
    tone: "border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300",
    dot: "bg-sky-500",
  },
  {
    id: "ready",
    label: "Ready",
    tone: "border-emerald-500/50 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
    dot: "bg-emerald-500",
  },
  { id: "missing", label: "All missing", tone: "border-primary bg-primary/10" },
  { id: "all", label: "All", tone: "border-primary bg-primary/10" },
];

// ---------- Tool path sources ----------

const SOURCE_META: Record<string, { label: string; className: string }> = {
  override: { label: "Manual override", className: "border-violet-500/40 text-violet-700 dark:text-violet-300" },
  env: { label: "Environment variable", className: "border-sky-500/40 text-sky-700 dark:text-sky-300" },
  auto_probe: { label: "Auto-detected", className: "border-emerald-500/40 text-emerald-700 dark:text-emerald-300" },
};

const NOT_DETECTED = { label: "Not detected", className: "border-dashed text-muted-foreground" };

/** Overrides and sources are keyed by catalog tool id; checks without one fall back to their own id. */
function toolKeyOf(c: DoctorCheckResult): string {
  return present(c.tool_id) ?? c.id;
}

// A suggested value from the guide ("REVLAB_IDA_PATH=/Applications/...") makes a
// better placeholder than a generic hint; skip values that still need shell expansion.
function guideExample(c: DoctorCheckResult): string | undefined {
  for (const e of c.guide.env_vars ?? []) {
    const i = e.indexOf("=");
    const v = i > 0 ? e.slice(i + 1).trim() : "";
    if (v && !/[$%]/.test(v)) return v;
  }
  return undefined;
}

/** Path variables hostd honours (revlab/hostd/probe_env.go); examples are per OS. */
const KNOWN_ENV_VARS: Array<{ name: string; help: string; example: Record<RevlabHostOS, string> }> = [
  {
    name: "REVLAB_IDA_PATH",
    help: "IDA Pro: idat/idat64 binary, install directory or .app bundle",
    example: {
      darwin: "/Applications/IDA Professional 9.5.app",
      windows: "C:\\Program Files\\IDA Professional 9.1\\idat64.exe",
      linux: "/opt/idapro/idat64",
    },
  },
  {
    name: "REVLAB_NEVERD_PATH",
    help: "NeverD CLI binary or its build / install directory",
    example: {
      darwin: "/Users/<you>/tools/neverd/neverd",
      windows: "C:\\tools\\neverd\\neverd.exe",
      linux: "/opt/neverd/neverd",
    },
  },
  {
    name: "GHIDRA_INSTALL_DIR",
    help: "Ghidra root that contains support/analyzeHeadless",
    example: {
      darwin: "/Applications/ghidra_11.3_PUBLIC",
      windows: "C:\\ghidra_11.3_PUBLIC",
      linux: "/opt/ghidra",
    },
  },
  {
    name: "REVLAB_PYTHON",
    help: "Python interpreter with frida-tools, unicorn, capstone and androguard (e.g. a venv)",
    example: {
      darwin: "/Users/<you>/.venvs/revlab/bin/python3",
      windows: "C:\\Users\\<you>\\.venvs\\revlab\\Scripts\\python.exe",
      linux: "/home/<you>/.venvs/revlab/bin/python3",
    },
  },
  {
    name: "ANDROID_HOME",
    help: "Android SDK root (platform-tools, emulator)",
    example: {
      darwin: "/Users/<you>/Library/Android/sdk",
      windows: "C:\\Users\\<you>\\AppData\\Local\\Android\\Sdk",
      linux: "/home/<you>/Android/Sdk",
    },
  },
  {
    name: "REVLAB_X64DBG_PATH",
    help: "x64dbg.exe / x96dbg.exe or the x64dbg install directory",
    example: {
      darwin: "(Windows only)",
      windows: "C:\\x64dbg\\release\\x96dbg.exe",
      linux: "(Windows only)",
    },
  },
  {
    name: "UNIDBG_HOME",
    help: "unidbg checkout for Android native emulation",
    example: {
      darwin: "/Users/<you>/src/unidbg",
      windows: "C:\\src\\unidbg",
      linux: "/home/<you>/src/unidbg",
    },
  },
  {
    name: "IDAUSR",
    help: "IDA user directory for plugins; may be a path list",
    example: {
      darwin: "/Users/<you>/.idapro",
      windows: "C:\\Users\\<you>\\AppData\\Roaming\\Hex-Rays\\IDA Pro",
      linux: "/home/<you>/.idapro",
    },
  },
];

const ENV_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const CUSTOM_TOOL_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const CUSTOM_TOOL_CATEGORIES = [...CATEGORY_ORDER, "custom"] as const;

function categoryLabel(category: string): string {
  if (category === "custom") return t("Custom");
  return t(CATEGORY_LABEL[category as DoctorCategory] ?? category);
}

// Version args are edited as one line; quotes keep arguments that contain spaces together.
function parseArgs(line: string): string[] {
  return [...line.matchAll(/"([^"]*)"|'([^']*)'|(\S+)/g)].map((m) => m[1] ?? m[2] ?? m[3] ?? "");
}

function formatArgs(args?: string[]): string {
  return (args ?? []).map((a) => (a === "" || /\s/.test(a) ? JSON.stringify(a) : a)).join(" ");
}

// Order-insensitive comparison of two string maps after trimming and dropping blanks,
// so "dirty" matches what updateHostToolConfig would actually send.
function sameStringMap(a: Record<string, string>, b: Record<string, string>): boolean {
  const norm = (m: Record<string, string>) =>
    JSON.stringify(
      Object.entries(m)
        .map(([k, v]) => [k.trim(), v.trim()])
        .filter(([k, v]) => k && v)
        .sort((x, y) => x[0].localeCompare(y[0])),
    );
  return norm(a) === norm(b);
}

function toUpdate(config: RevlabHostToolConfig): RevlabHostToolConfigUpdate {
  return { overrides: { ...config.overrides }, env: { ...config.env }, custom_tools: [...config.custom_tools] };
}

// ---------- Component ----------

interface EnvironmentDoctorProps {
  hosts: RevlabHost[];
  /** Pre-select this host (e.g. coming from the Hosts tab). */
  initialHostId?: string;
  /** Called with the fresh host record after "Re-check" re-probes it. */
  onHostUpdated?: (host: RevlabHost) => void;
  /** Lets the page mirror the latest report (e.g. the tab's warning dot). */
  onReportChange?: (report: DoctorReport) => void;
  className?: string;
}

export function EnvironmentDoctor({
  hosts,
  initialHostId,
  onHostUpdated,
  onReportChange,
  className,
}: EnvironmentDoctorProps) {
  const [target, setTarget] = React.useState<DoctorTarget | null>(null);
  // Once the operator picks something, polling-driven host changes must not override it.
  const userPicked = React.useRef(false);
  // The report remembers which target it was fetched for, so a slow response for
  // the previous selection is never shown under the new one.
  const [fetched, setFetched] = React.useState<{ key: string; report: DoctorReport } | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [rechecking, setRechecking] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [unsupported, setUnsupported] = React.useState(false);
  const [filter, setFilter] = React.useState<CheckFilter>("all");
  const [reloadToken, setReloadToken] = React.useState(0);

  // Tool config is per host and remembers which host it belongs to, like the report.
  const [toolConfig, setToolConfig] = React.useState<{ hostId: string; config: RevlabHostToolConfig } | null>(null);
  const [configLoading, setConfigLoading] = React.useState(false);
  const [configError, setConfigError] = React.useState<{ hostId: string; message: string } | null>(null);
  // Host id whose hostd/server lacks the tool-config route; another host may well support it.
  const [unsupportedConfigHost, setUnsupportedConfigHost] = React.useState<string | null>(null);
  const [savingConfig, setSavingConfig] = React.useState(false);

  const onlineHosts = hosts.filter((h) => h.online);
  const firstOnlineId = onlineHosts[0]?.id;

  // Default target: the requested host, else the first online host, else an OS
  // template for the browser's platform (usually the machine the user will set up).
  // hosts is a fresh array on every 15 s poll; keying on ids keeps this from re-firing.
  const initialKnown = !!initialHostId && hosts.some((h) => h.id === initialHostId);
  React.useEffect(() => {
    if (userPicked.current) return;
    setTarget((cur) => {
      let next: DoctorTarget;
      if (initialKnown && initialHostId) next = { kind: "host", hostId: initialHostId };
      else if (firstOnlineId) next = { kind: "host", hostId: firstOnlineId };
      else if (cur?.kind === "os") return cur;
      else next = { kind: "os", os: guessBrowserOS() };
      // Same selection: keep the old object so the fetch effect does not re-run.
      return cur && targetKey(cur) === targetKey(next) ? cur : next;
    });
  }, [initialKnown, initialHostId, firstOnlineId]);

  // Parents usually pass an inline callback; a ref keeps it out of the fetch deps.
  const onReportChangeRef = React.useRef(onReportChange);
  React.useEffect(() => {
    onReportChangeRef.current = onReportChange;
  }, [onReportChange]);

  const pick = (next: DoctorTarget) => {
    userPicked.current = true;
    setTarget(next);
  };

  // biome-ignore lint/correctness/useExhaustiveDependencies: reloadToken is the "Re-check" trigger, not read inside
  React.useEffect(() => {
    if (!target || MOCK) return;
    let cancelled = false;
    setLoading(true);
    setError(null);
    const key = targetKey(target);
    getDoctorReport(target.kind === "host" ? { hostId: target.hostId } : { os: target.os })
      .then((r) => {
        if (cancelled) return;
        setFetched({ key, report: r });
        setUnsupported(false);
        onReportChangeRef.current?.(r);
      })
      .catch((e: unknown) => {
        if (cancelled) return;
        // Keep showing the previous report: a transient failure should not blank the guide.
        if (isMissingRouteError(e)) setUnsupported(true);
        else setError(errText(e));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
    // reloadToken is a deliberate trigger: "Re-check" bumps it to fetch again.
  }, [target, reloadToken]);

  const recheck = async () => {
    if (!target) return;
    setRechecking(true);
    try {
      if (target.kind === "host") {
        try {
          onHostUpdated?.(await probeHost(target.hostId));
        } catch (e) {
          // The stored probe is still worth evaluating; say why it may be stale.
          toast.warning(t("Host probe failed, showing the last known state: {error}", { error: errText(e) }));
        }
      }
      setReloadToken((n) => n + 1);
    } finally {
      setRechecking(false);
    }
  };

  // Only an online host can answer; offline hosts and OS templates get a read-only explanation.
  const selectedHost = hostOf(hosts, target);
  const configHostId = !MOCK && selectedHost?.online ? selectedHost.id : null;

  // biome-ignore lint/correctness/useExhaustiveDependencies: reloadToken re-reads sources after a re-check or save
  React.useEffect(() => {
    if (!configHostId) return;
    let cancelled = false;
    setConfigLoading(true);
    getHostToolConfig(configHostId)
      .then((config) => {
        if (cancelled) return;
        setToolConfig({ hostId: configHostId, config });
        setConfigError(null);
        setUnsupportedConfigHost((cur) => (cur === configHostId ? null : cur));
      })
      .catch((e: unknown) => {
        if (cancelled) return;
        if (isMissingRouteError(e)) setUnsupportedConfigHost(configHostId);
        else setConfigError({ hostId: configHostId, message: errText(e) });
      })
      .finally(() => {
        if (!cancelled) setConfigLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [configHostId, reloadToken]);

  const shownConfig = toolConfig && toolConfig.hostId === configHostId ? toolConfig.config : null;
  const shownConfigError = configError && configError.hostId === configHostId ? configError.message : null;
  const configUnsupported = !!configHostId && unsupportedConfigHost === configHostId;

  /**
   * Writes the whole config (hostd replaces it atomically and hot-reloads), then
   * re-probes the host and re-runs the Doctor so badges and paths reflect the change.
   * Resolves false on failure so editors keep the operator's draft.
   */
  const saveToolConfig = async (
    edit: (cur: RevlabHostToolConfigUpdate) => RevlabHostToolConfigUpdate,
    successMessage: string,
  ): Promise<boolean> => {
    const hostId = configHostId;
    if (!hostId || !shownConfig || savingConfig) return false;
    setSavingConfig(true);
    try {
      const saved = await updateHostToolConfig(hostId, edit(toUpdate(shownConfig)));
      setToolConfig({ hostId, config: saved });
      toast.success(successMessage);
      try {
        onHostUpdated?.(await probeHost(hostId));
      } catch (e) {
        toast.warning(t("Host probe failed, showing the last known state: {error}", { error: errText(e) }));
      }
      setReloadToken((n) => n + 1);
      return true;
    } catch (e) {
      if (isMissingRouteError(e)) {
        setUnsupportedConfigHost(hostId);
        toast.error(t("This server cannot save tool config yet. Upgrade ARTEX and revlab-hostd."));
      } else {
        toast.error(t("Saving tool config failed: {error}", { error: errText(e) }));
      }
      return false;
    } finally {
      setSavingConfig(false);
    }
  };

  const shownReport = fetched && target && fetched.key === targetKey(target) ? fetched.report : null;
  const os: RevlabHostOS = shownReport?.os ?? (target?.kind === "os" ? target.os : selectedHost?.os) ?? "darwin";
  const scriptable = shownReport ? scriptableChecks(shownReport) : [];

  const copyScript = async () => {
    if (!shownReport) return;
    const ok = await copyText(buildInstallScript(shownReport));
    if (ok) {
      // Pasting into an interactive shell is unsafe: macOS zsh treats every "#" line as a
      // command and `set -u` would stick in the user's session. Ask for a file instead.
      const file = scriptFileName(shownReport.os);
      toast.success(
        scriptDialect(shownReport.os) === "cmd"
          ? t("Copied a cmd.exe script with {n} items. Save it as {file} and double-click it, or use Download.", {
              n: scriptable.length,
              file,
            })
          : t("Copied a bash script with {n} items. Save it as {file} and run `bash {file}` on that machine.", {
              n: scriptable.length,
              file,
            }),
      );
    } else {
      toast.error(t("Copy failed; use Download instead."));
    }
  };

  return (
    <div className={cn("flex flex-col gap-4", className)}>
      <SummaryCard
        hosts={hosts}
        target={target}
        report={shownReport}
        loading={loading}
        rechecking={rechecking}
        scriptableCount={scriptable.length}
        onPick={pick}
        onRecheck={() => void recheck()}
        onCopyScript={() => void copyScript()}
        onDownloadScript={() =>
          shownReport && downloadText(scriptFileName(shownReport.os), buildInstallScript(shownReport))
        }
      />

      {MOCK && (
        <Notice tone="info">{t("Environment Doctor needs the ARTEX backend; mock mode has no host to check.")}</Notice>
      )}
      {unsupported && (
        <Notice tone="info">
          {t(
            "This ARTEX server does not expose /api/revlab/doctor yet. Update the server to get per-dependency checks; the setup steps below still apply.",
          )}
        </Notice>
      )}
      {error && <Notice tone="error">{t("Environment check failed: {error}", { error })}</Notice>}

      {shownReport ? (
        <ChecksList
          report={shownReport}
          filter={filter}
          onFilterChange={setFilter}
          showSource={target?.kind === "host"}
          config={shownConfig}
          canEdit={!!configHostId && !!shownConfig && !configUnsupported}
          saving={savingConfig}
          onSaveOverride={(toolKey, value, toolName) =>
            saveToolConfig(
              (cur) => {
                const overrides = { ...cur.overrides };
                if (value.trim()) overrides[toolKey] = value.trim();
                else delete overrides[toolKey];
                return { ...cur, overrides };
              },
              value.trim()
                ? t("Saved the path for {tool}; hostd reloaded and is re-checking.", { tool: toolName })
                : t("Cleared the path for {tool}; auto-detection is back on.", { tool: toolName }),
            )
          }
        />
      ) : (
        loading && (
          <div className="grid gap-2">
            {[0, 1, 2].map((i) => (
              <div key={i} className="bg-muted/40 h-20 animate-pulse rounded-xl border" />
            ))}
          </div>
        )
      )}

      <ToolConfigPanel
        os={os}
        target={target}
        host={selectedHost}
        config={shownConfig}
        loading={configLoading && !shownConfig}
        error={shownConfigError}
        unsupported={configUnsupported}
        saving={savingConfig}
        onRetry={() => setReloadToken((n) => n + 1)}
        onSaveEnv={(env) =>
          saveToolConfig(
            (cur) => ({ ...cur, env }),
            t("Saved environment variables; hostd reloaded and is re-checking."),
          )
        }
        onSaveCustomTools={(customTools, message) =>
          saveToolConfig((cur) => ({ ...cur, custom_tools: customTools }), message)
        }
      />

      <ConnectHostdGuide os={os} host={selectedHost} />
    </div>
  );
}

function hostOf(hosts: RevlabHost[], target: DoctorTarget | null): RevlabHost | undefined {
  return target?.kind === "host" ? hosts.find((h) => h.id === target.hostId) : undefined;
}

// ---------- Summary ----------

function SummaryCard({
  hosts,
  target,
  report,
  loading,
  rechecking,
  scriptableCount,
  onPick,
  onRecheck,
  onCopyScript,
  onDownloadScript,
}: {
  hosts: RevlabHost[];
  target: DoctorTarget | null;
  report: DoctorReport | null;
  loading: boolean;
  rechecking: boolean;
  scriptableCount: number;
  onPick: (t: DoctorTarget) => void;
  onRecheck: () => void;
  onCopyScript: () => void;
  onDownloadScript: () => void;
}) {
  const tone = report ? scoreTone(report) : null;
  const isTemplate = target?.kind === "os";
  const sortedHosts = [...hosts].sort((a, b) => Number(b.online) - Number(a.online) || a.name.localeCompare(b.name));

  return (
    <section className="bg-card flex flex-col gap-4 rounded-2xl border p-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 space-y-1">
          <h2 className="flex items-center gap-2 text-base font-semibold">
            <StethoscopeIcon className="size-4" />
            {t("Environment Doctor")}
          </h2>
          <p className="text-muted-foreground max-w-2xl text-xs">
            {t(
              "Checks every RE dependency RevLab can use on a host: what is ready, what is missing, what that breaks, and the exact command to fix it.",
            )}
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <Button size="sm" variant="outline" className="h-8" disabled={rechecking || !target} onClick={onRecheck}>
            <RefreshCwIcon className={cn(rechecking && "animate-spin")} />
            {target?.kind === "host" ? t("Re-check (probe host)") : t("Re-check")}
          </Button>
          <Button size="sm" className="h-8" disabled={!report || scriptableCount === 0} onClick={onCopyScript}>
            <ClipboardCopyIcon />
            {t("Copy install script for missing items")}
          </Button>
          <Button
            size="sm"
            variant="ghost"
            className="h-8"
            disabled={!report || scriptableCount === 0}
            onClick={onDownloadScript}
            title={report ? scriptFileName(report.os) : undefined}
          >
            <FileDownIcon />
            {t("Download")}
          </Button>
        </div>
      </div>

      {/* Target picker */}
      <div className="flex flex-col gap-2 text-xs">
        {hosts.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-muted-foreground w-24 shrink-0">{t("Connected host")}</span>
            {sortedHosts.map((h) => {
              const active = target?.kind === "host" && target.hostId === h.id;
              return (
                <button
                  key={h.id}
                  type="button"
                  aria-pressed={active}
                  onClick={() => onPick({ kind: "host", hostId: h.id })}
                  className={cn(
                    "inline-flex items-center gap-1.5 rounded-md border px-2 py-1 transition-colors",
                    active ? "border-primary bg-primary/10 font-medium" : "hover:bg-muted",
                  )}
                >
                  <span className={cn("size-1.5 rounded-full", h.online ? "bg-emerald-500" : "bg-neutral-400")} />
                  <ServerIcon className="size-3" />
                  {h.name}
                  <span className="text-muted-foreground">{hostOsLabel(h.os)}</span>
                </button>
              );
            })}
          </div>
        )}
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-muted-foreground w-24 shrink-0">{t("Preview a fresh")}</span>
          {PREVIEW_OS.map((o) => {
            const active = target?.kind === "os" && target.os === o.id;
            return (
              <button
                key={o.id}
                type="button"
                aria-pressed={active}
                onClick={() => onPick({ kind: "os", os: o.id })}
                className={cn(
                  "inline-flex items-center gap-1.5 rounded-md border px-2 py-1 transition-colors",
                  active ? "border-primary bg-primary/10 font-medium" : "hover:bg-muted",
                )}
              >
                <LaptopIcon className="size-3" />
                {o.label}
              </button>
            );
          })}
          <span className="text-muted-foreground">{t("machine (no host needed)")}</span>
        </div>
      </div>

      {/* Score */}
      {report && tone ? (
        <div className="grid gap-3 md:grid-cols-[minmax(0,1fr)_auto] md:items-end">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
              <span className={cn("text-3xl font-semibold tabular-nums", tone.text)}>{report.score_percent}%</span>
              <span className="text-muted-foreground text-xs">
                {isTemplate
                  ? t("{os} template: nothing is detected until revlab-hostd runs there", {
                      os: hostOsLabel(report.os),
                    })
                  : t("{host} · {os}{arch} · {state}", {
                      host: present(report.host_name) ?? report.host_id,
                      os: hostOsLabel(report.os),
                      arch: report.arch ? `/${report.arch}` : "",
                      state: report.online ? t("online") : t("offline (last probe)"),
                    })}
              </span>
              {loading && <Loader2Icon className="text-muted-foreground size-3.5 animate-spin" />}
            </div>
            <div
              className="bg-muted h-2 w-full overflow-hidden rounded-full"
              role="progressbar"
              aria-valuemin={0}
              aria-valuemax={100}
              aria-valuenow={report.score_percent}
              aria-label={t("Environment readiness")}
            >
              <div
                className={cn("h-full rounded-full transition-all", tone.bar)}
                style={{ width: `${Math.max(0, Math.min(100, report.score_percent))}%` }}
              />
            </div>
          </div>
          <dl className="grid grid-cols-4 gap-2 text-center">
            <Counter label={t("Ready")} value={report.ready_count} className="text-emerald-600 dark:text-emerald-400" />
            <Counter
              label={t("Required missing")}
              value={report.missing_required}
              className={report.missing_required > 0 ? "text-red-600 dark:text-red-400" : undefined}
            />
            <Counter
              label={t("Optional missing")}
              value={report.missing_optional}
              className={report.missing_optional > 0 ? "text-amber-600 dark:text-amber-400" : undefined}
            />
            <Counter label={t("Checked")} value={report.total_applicable} />
          </dl>
        </div>
      ) : (
        !loading && <p className="text-muted-foreground text-xs">{t("Pick a host or an OS above to run the check.")}</p>
      )}
    </section>
  );
}

function Counter({ label, value, className }: { label: string; value: number; className?: string }) {
  return (
    <div className="bg-muted/40 min-w-20 rounded-lg px-2 py-1.5">
      <dd className={cn("text-lg font-semibold tabular-nums", className)}>{value}</dd>
      <dt className="text-muted-foreground text-[10.5px] leading-tight">{label}</dt>
    </div>
  );
}

// ---------- Checks ----------

interface PathEditProps {
  override: string;
  resolvedPath?: string;
  example?: string;
  saving: boolean;
  onSave: (value: string) => Promise<boolean>;
}

function ChecksList({
  report,
  filter,
  onFilterChange,
  showSource,
  config,
  canEdit,
  saving,
  onSaveOverride,
}: {
  report: DoctorReport;
  filter: CheckFilter;
  onFilterChange: (f: CheckFilter) => void;
  /** Templates have nothing detected, so a "Not detected" badge on every row would be noise. */
  showSource: boolean;
  config: RevlabHostToolConfig | null;
  canEdit: boolean;
  saving: boolean;
  onSaveOverride: (toolKey: string, value: string, toolName: string) => Promise<boolean>;
}) {
  const [collapsed, setCollapsed] = React.useState<Set<string>>(() => new Set());
  const applicable = report.checks.filter((c) => c.status !== "not_applicable");
  const counts: Record<CheckFilter, number> = {
    all: applicable.length,
    missing: applicable.filter(isMissing).length,
    required: applicable.filter((c) => missingTier(c) === "required").length,
    recommended: applicable.filter((c) => missingTier(c) === "recommended").length,
    optional: applicable.filter((c) => missingTier(c) === "optional").length,
    ready: applicable.filter((c) => c.status === "ok").length,
  };
  const visible = applicable.filter((c) => matchesFilter(c, filter));
  const groups = groupByCategory(visible);
  const dialect = scriptDialect(report.os);
  // Most painful gaps first, so the overview reads as a to-do list.
  const tierRank: Record<DoctorTier, number> = { required: 0, recommended: 1, optional: 2 };
  const missingList = applicable
    .filter(isMissing)
    .sort((a, b) => tierRank[missingTier(a) ?? "optional"] - tierRank[missingTier(b) ?? "optional"]);

  const jumpTo = (c: DoctorCheckResult) => {
    if (!matchesFilter(c, filter)) onFilterChange("missing");
    setCollapsed((cur) => {
      if (!cur.has(c.category)) return cur;
      const next = new Set(cur);
      next.delete(c.category);
      return next;
    });
    // Wait for the filter/expand render before scrolling.
    window.requestAnimationFrame(() =>
      document.getElementById(`revlab-doctor-row-${c.id}`)?.scrollIntoView({ behavior: "smooth", block: "center" }),
    );
  };

  const toggleCategory = (category: string) =>
    setCollapsed((cur) => {
      const next = new Set(cur);
      if (next.has(category)) next.delete(category);
      else next.add(category);
      return next;
    });

  return (
    <section className="flex flex-col gap-3">
      <div className="bg-card flex flex-col gap-2.5 rounded-xl border p-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="flex items-center gap-1.5 text-sm font-semibold">
            <ListFilterIcon className="size-3.5" />
            {t("Checks by capability")}
          </h3>
          {canEdit ? (
            <span className="text-muted-foreground text-[11px]">
              {t("Use “Configure path” on any row to point hostd at a tool installed in a custom location.")}
            </span>
          ) : null}
        </div>
        <div className="flex flex-wrap gap-1.5" role="toolbar" aria-label={t("Filter checks")}>
          {FILTERS.map((f) => {
            const active = filter === f.id;
            const n = counts[f.id];
            return (
              <button
                key={f.id}
                type="button"
                aria-pressed={active}
                onClick={() => onFilterChange(f.id)}
                className={cn(
                  "inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1 text-xs transition-colors",
                  active ? cn(f.tone, "font-medium") : "hover:bg-muted",
                  !active && n === 0 && f.dot && "text-muted-foreground",
                )}
              >
                {f.dot && <span className={cn("size-1.5 rounded-full", n > 0 ? f.dot : "bg-neutral-300")} />}
                {t(f.label)}
                <span className="tabular-nums opacity-80">{n}</span>
              </button>
            );
          })}
        </div>
        {missingList.length > 0 ? (
          <div className="flex flex-wrap items-center gap-1 text-[11.5px]">
            <span className="text-muted-foreground mr-1 shrink-0">{t("Missing on this machine:")}</span>
            {missingList.map((c) => {
              const tier = missingTier(c);
              return (
                <button
                  key={c.id}
                  type="button"
                  onClick={() => jumpTo(c)}
                  title={c.impact_missing}
                  className={cn(
                    "rounded border px-1.5 py-0.5 transition-colors hover:underline",
                    MISSING_CHIP_CLASS[tier ?? "optional"],
                  )}
                >
                  {c.name}
                </button>
              );
            })}
          </div>
        ) : (
          applicable.length > 0 && (
            <p className="text-[11.5px] text-emerald-700 dark:text-emerald-400">
              {t("Nothing is missing. This host is fully set up.")}
            </p>
          )
        )}
      </div>

      {groups.length === 0 && (
        <p className="text-muted-foreground rounded-xl border border-dashed px-4 py-6 text-center text-xs">
          {emptyChecksMessage(applicable.length, filter)}
        </p>
      )}

      {groups.map(([category, checks]) => {
        const missing = checks.filter((c) => c.status !== "ok").length;
        const isCollapsed = collapsed.has(category);
        const bodyId = `revlab-doctor-cat-${category}`;
        return (
          <div key={category} className="overflow-hidden rounded-xl border">
            <button
              type="button"
              aria-expanded={!isCollapsed}
              aria-controls={bodyId}
              onClick={() => toggleCategory(category)}
              className={cn(
                "bg-muted/40 hover:bg-muted/70 flex w-full items-center justify-between gap-2 px-3 py-2 text-left transition-colors",
                !isCollapsed && "border-b",
              )}
            >
              <span className="flex items-center gap-1.5 text-xs font-semibold tracking-wide uppercase">
                <ChevronDownIcon className={cn("size-3.5 transition-transform", isCollapsed && "-rotate-90")} />
                {categoryLabel(category)}
              </span>
              <span className="text-muted-foreground text-[11px]">
                {missing > 0
                  ? t("{n} missing of {total}", { n: missing, total: checks.length })
                  : t("All {total} ready", { total: checks.length })}
              </span>
            </button>
            {!isCollapsed && (
              <ul id={bodyId} className="divide-y">
                {checks.map((c) => {
                  const key = toolKeyOf(c);
                  return (
                    <CheckRow
                      key={c.id}
                      check={c}
                      dialect={dialect}
                      showSource={showSource}
                      source={config?.sources?.[key]}
                      override={config?.overrides[key]}
                      pathEdit={
                        canEdit
                          ? {
                              override: config?.overrides[key] ?? "",
                              resolvedPath: present(config?.tool_paths?.[key]) ?? present(c.detected_path),
                              example: guideExample(c),
                              saving,
                              onSave: (value) => onSaveOverride(key, value, c.name),
                            }
                          : undefined
                      }
                    />
                  );
                })}
              </ul>
            )}
          </div>
        );
      })}
    </section>
  );
}

const MISSING_CHIP_CLASS: Record<DoctorTier, string> = {
  required: "border-red-500/40 text-red-700 dark:text-red-300",
  recommended: "border-amber-500/40 text-amber-700 dark:text-amber-300",
  optional: "text-muted-foreground",
};

function emptyChecksMessage(applicableCount: number, filter: CheckFilter): string {
  if (applicableCount === 0) return t("The server returned no checks.");
  // Only "All missing" being empty proves the host is complete; a tier filter can be empty while others are not.
  if (filter === "missing") return t("Nothing is missing. This host is fully set up.");
  return t("No checks match this filter.");
}

function SourceBadge({ source, ok }: { source?: string; ok: boolean }) {
  const s = present(source);
  // A found tool without a reported source comes from an older hostd: say nothing rather than guess.
  if (!s && ok) return null;
  const meta = s ? (SOURCE_META[s] ?? { label: s, className: "text-muted-foreground" }) : NOT_DETECTED;
  return (
    <Badge variant="outline" className={cn("h-5 px-1.5 text-[10.5px]", meta.className)} title={t("Path source")}>
      {t(meta.label)}
    </Badge>
  );
}

function CheckRow({
  check: c,
  dialect,
  showSource,
  source,
  override,
  pathEdit,
}: {
  check: DoctorCheckResult;
  dialect: "bash" | "cmd";
  showSource: boolean;
  source?: string;
  override?: string;
  pathEdit?: PathEditProps;
}) {
  const st = statusMeta(c.status);
  const tier = tierMeta(c.tier);
  const ok = c.status === "ok";
  // Required gaps open by default: they block core workflows, so the fix should be visible.
  const [open, setOpen] = React.useState(c.status === "missing");
  const [pathOpen, setPathOpen] = React.useState(false);
  const Icon = st.icon;
  const guide = c.guide;
  const hasGuide =
    !!guide.command?.trim() ||
    !!guide.env_vars?.length ||
    !!guide.verify_cmd?.trim() ||
    !!guide.docs_url?.trim() ||
    !!guide.notes?.trim();
  const panelId = `revlab-doctor-${c.id}`;
  const pathPanelId = `revlab-doctor-path-${c.id}`;
  const hostEnvs = (guide.env_vars ?? []).filter((e) => !isServerEnvVar(e));
  const serverEnvs = (guide.env_vars ?? []).filter(isServerEnvVar);
  const detectedPath = present(c.detected_path) ?? pathEdit?.resolvedPath;
  const brokenOverride = !ok ? present(override) : undefined;

  return (
    <li id={`revlab-doctor-row-${c.id}`} className="flex scroll-mt-24 flex-col gap-2 px-3 py-2.5">
      <div className="flex items-start gap-2.5">
        <Icon className={cn("mt-0.5 size-4 shrink-0", st.iconClass)} />
        <div className="min-w-0 flex-1 space-y-1">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-sm font-medium">{c.name}</span>
            <Badge className={cn("h-5 border-transparent px-1.5 text-[10.5px]", st.badgeClass)}>{t(st.label)}</Badge>
            <Badge variant="outline" className={cn("h-5 px-1.5 text-[10.5px]", tier.className)}>
              {t(tier.label)}
            </Badge>
            {showSource && <SourceBadge source={source} ok={ok} />}
          </div>
          {ok ? (
            detectedPath && (
              <p className="text-muted-foreground flex min-w-0 items-center gap-1 text-[11.5px]">
                <span className="shrink-0">{t("Detected at")}</span>
                <code className="truncate font-mono" title={detectedPath}>
                  {detectedPath}
                </code>
              </p>
            )
          ) : (
            <dl className="grid gap-0.5 text-[12px]">
              <div className="flex gap-1.5">
                <dt className="text-muted-foreground shrink-0">{t("Impact:")}</dt>
                <dd>{c.impact_missing}</dd>
              </div>
              {present(c.fallback) && (
                <div className="flex gap-1.5">
                  <dt className="text-muted-foreground shrink-0">{t("Fallback:")}</dt>
                  <dd className="text-muted-foreground">{c.fallback}</dd>
                </div>
              )}
              {brokenOverride && (
                <div className="flex min-w-0 gap-1.5 text-amber-700 dark:text-amber-400">
                  <dt className="shrink-0">{t("Configured path is not usable:")}</dt>
                  <dd className="truncate font-mono" title={brokenOverride}>
                    {brokenOverride}
                  </dd>
                </div>
              )}
            </dl>
          )}
        </div>
        <div className="flex shrink-0 flex-wrap justify-end gap-1">
          {pathEdit && (
            <Button
              size="xs"
              variant={pathOpen ? "secondary" : "ghost"}
              aria-expanded={pathOpen}
              aria-controls={pathPanelId}
              onClick={() => setPathOpen((v) => !v)}
            >
              <FolderCogIcon />
              {t("Configure path")}
            </Button>
          )}
          {!ok && hasGuide && (
            <Button
              size="xs"
              variant={open ? "secondary" : "outline"}
              aria-expanded={open}
              aria-controls={panelId}
              onClick={() => setOpen((v) => !v)}
            >
              {t("How to fix")}
              <ChevronDownIcon className={cn("transition-transform", open && "rotate-180")} />
            </Button>
          )}
        </div>
      </div>

      {pathEdit && pathOpen && (
        <PathEditor id={pathPanelId} toolName={c.name} edit={pathEdit} onDone={() => setPathOpen(false)} />
      )}

      {!ok && hasGuide && open && (
        <div id={panelId} className="ml-6.5 flex flex-col gap-2">
          {guide.command?.trim() && (
            <CopyBlock
              code={normalizeCommand(guide.command, dialect)}
              label={dialect === "cmd" ? t("Install (cmd.exe, not PowerShell)") : t("Install")}
            />
          )}
          {hostEnvs.length > 0 && (
            <CopyBlock
              code={hostEnvs.map((e) => envVarLine(e, dialect)).join("\n")}
              label={dialect === "cmd" ? t("Environment variables (cmd.exe)") : t("Environment variables (shell rc)")}
            />
          )}
          {serverEnvs.length > 0 && (
            <CopyBlock
              code={serverEnvs.map(serverEnvLine).join("\n")}
              label={t("ARTEX server .env (not this machine)")}
            />
          )}
          {guide.verify_cmd?.trim() && (
            <CopyBlock code={guide.verify_cmd.trim()} label={dialect === "cmd" ? t("Verify (cmd.exe)") : t("Verify")} />
          )}
          {(present(guide.notes) !== undefined || present(guide.docs_url) !== undefined) && (
            <div className="text-muted-foreground flex flex-wrap items-start gap-x-3 gap-y-1 text-[11.5px]">
              {present(guide.notes) && (
                <span className="flex items-start gap-1">
                  <InfoIcon className="mt-0.5 size-3 shrink-0" />
                  {guide.notes}
                </span>
              )}
              {present(guide.docs_url) && (
                <a
                  href={guide.docs_url}
                  target="_blank"
                  rel="noreferrer noopener"
                  className="text-primary inline-flex items-center gap-1 hover:underline"
                >
                  <ExternalLinkIcon className="size-3" />
                  {t("Official docs")}
                </a>
              )}
            </div>
          )}
        </div>
      )}
    </li>
  );
}

function PathEditor({
  id,
  toolName,
  edit,
  onDone,
}: {
  id: string;
  toolName: string;
  edit: PathEditProps;
  onDone: () => void;
}) {
  const [draft, setDraft] = React.useState(edit.override);
  // A save elsewhere (or a reload) changes the stored override; follow it.
  React.useEffect(() => setDraft(edit.override), [edit.override]);
  const inputId = `${id}-input`;
  const changed = draft.trim() !== edit.override.trim();

  const save = async (value: string) => {
    if (await edit.onSave(value)) onDone();
  };

  return (
    <div id={id} className="bg-muted/30 ml-6.5 flex flex-col gap-1.5 rounded-lg border p-2.5">
      <label htmlFor={inputId} className="text-[11.5px] font-medium">
        {t("Path to {tool} on this host", { tool: toolName })}
      </label>
      <div className="flex flex-wrap items-center gap-1.5">
        <Input
          id={inputId}
          value={draft}
          spellCheck={false}
          autoComplete="off"
          disabled={edit.saving}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && changed && !edit.saving) void save(draft);
            if (e.key === "Escape") onDone();
          }}
          placeholder={edit.resolvedPath ?? edit.example ?? t("Absolute path to the binary or install directory")}
          className="h-7 min-w-60 flex-1 font-mono text-xs"
        />
        <Button size="xs" disabled={edit.saving || !changed || !draft.trim()} onClick={() => void save(draft)}>
          {edit.saving ? <Loader2Icon className="animate-spin" /> : <SaveIcon />}
          {t("Save & re-check")}
        </Button>
        {edit.override.trim() && (
          <Button size="xs" variant="outline" disabled={edit.saving} onClick={() => void save("")}>
            <RotateCcwIcon />
            {t("Clear (auto-detect)")}
          </Button>
        )}
        <Button size="icon-xs" variant="ghost" aria-label={t("Close")} onClick={onDone}>
          <XIcon />
        </Button>
      </div>
      <p className="text-muted-foreground text-[11px]">
        {t(
          "A binary, install directory or .app bundle. It takes precedence over environment variables; clear it to fall back to auto-detection.",
        )}
      </p>
      {edit.resolvedPath && (
        <p className="text-muted-foreground flex min-w-0 items-center gap-1 text-[11px]">
          <span className="shrink-0">{t("Currently in use:")}</span>
          <code className="truncate font-mono" title={edit.resolvedPath}>
            {edit.resolvedPath}
          </code>
        </p>
      )}
    </div>
  );
}

// ---------- Tool configuration (paths, env vars, custom tools) ----------

function ToolConfigPanel({
  os,
  target,
  host,
  config,
  loading,
  error,
  unsupported,
  saving,
  onRetry,
  onSaveEnv,
  onSaveCustomTools,
}: {
  os: RevlabHostOS;
  target: DoctorTarget | null;
  host?: RevlabHost;
  config: RevlabHostToolConfig | null;
  loading: boolean;
  error: string | null;
  unsupported: boolean;
  saving: boolean;
  onRetry: () => void;
  onSaveEnv: (env: Record<string, string>) => Promise<boolean>;
  onSaveCustomTools: (tools: RevlabCustomToolSpec[], message: string) => Promise<boolean>;
}) {
  // Every non-live case explains itself and never calls the API.
  let readOnlyReason: string | null = null;
  if (MOCK) readOnlyReason = t("Mock mode has no hostd, so tool configuration is read-only.");
  else if (target?.kind !== "host" || !host)
    readOnlyReason = t(
      "Select an online host above to configure tool paths, environment variables and custom tools. hostd keeps them in its own config file, so nothing is hard-coded here.",
    );
  else if (!host.online)
    readOnlyReason = t("{host} is offline. Start revlab-hostd there to edit its tool configuration.", {
      host: host.name,
    });

  return (
    <section className="flex flex-col gap-4 rounded-2xl border p-4">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0 space-y-1">
          <h3 className="flex items-center gap-2 text-sm font-semibold">
            <WrenchIcon className="size-4" />
            {t("Tool paths & extensions")}
            {loading && <Loader2Icon className="text-muted-foreground size-3.5 animate-spin" />}
          </h3>
          <p className="text-muted-foreground max-w-3xl text-xs">
            {t(
              "Resolution order on the host: manual override → environment variable → auto-detection. Saving hot-reloads revlab-hostd and re-runs the check.",
            )}
          </p>
        </div>
        {config?.config_path && (
          <span className="text-muted-foreground flex min-w-0 items-center gap-1 text-[11px]">
            {t("Config file")}
            <code className="max-w-80 truncate font-mono" title={config.config_path}>
              {config.config_path}
            </code>
          </span>
        )}
      </div>

      {readOnlyReason && <Notice tone="info">{readOnlyReason}</Notice>}
      {!readOnlyReason && unsupported && (
        <Notice tone="info">
          {t(
            "This ARTEX server or its hostd does not support online tool configuration (/api/revlab/hosts/{id}/tool-config). Upgrade both, or set the environment variables below before starting revlab-hostd.",
          )}
        </Notice>
      )}
      {!readOnlyReason && !unsupported && error && (
        <div className="flex flex-wrap items-center gap-2">
          <Notice tone="error">{t("Loading tool config failed: {error}", { error })}</Notice>
          <Button size="xs" variant="outline" onClick={onRetry}>
            <RefreshCwIcon />
            {t("Retry")}
          </Button>
        </div>
      )}

      {config && !readOnlyReason && !unsupported ? (
        <>
          <EnvVarsForm os={os} env={config.env} saving={saving} onSave={onSaveEnv} />
          <CustomToolsManager tools={config.custom_tools} saving={saving} onSave={onSaveCustomTools} />
        </>
      ) : (
        !loading && <EnvVarsReference os={os} />
      )}
    </section>
  );
}

/** Read-only list for offline hosts and templates: which variables to export before starting hostd. */
function EnvVarsReference({ os }: { os: RevlabHostOS }) {
  return (
    <div className="flex flex-col gap-2">
      <h4 className="flex items-center gap-1.5 text-xs font-semibold">
        <VariableIcon className="size-3.5" />
        {t("Path environment variables hostd honours")}
      </h4>
      <dl className="grid gap-x-4 gap-y-1.5 text-[11.5px] md:grid-cols-2">
        {KNOWN_ENV_VARS.map((v) => (
          <div key={v.name} className="min-w-0">
            <dt className="font-mono font-medium">{v.name}</dt>
            <dd className="text-muted-foreground">
              {t(v.help)} · <code className="font-mono break-all">{v.example[os]}</code>
            </dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

function EnvVarsForm({
  os,
  env,
  saving,
  onSave,
}: {
  os: RevlabHostOS;
  env: Record<string, string>;
  saving: boolean;
  onSave: (env: Record<string, string>) => Promise<boolean>;
}) {
  const [draft, setDraft] = React.useState<Record<string, string>>(env);
  // Every re-check refetches the config as a new object. Only reset the draft when hostd's
  // values actually changed (a save, or an edit elsewhere), so unsaved edits survive a re-check.
  const syncedEnv = React.useRef(env);
  React.useEffect(() => {
    if (sameStringMap(syncedEnv.current, env)) return;
    syncedEnv.current = env;
    setDraft(env);
  }, [env]);
  const [newName, setNewName] = React.useState("");
  const [newValue, setNewValue] = React.useState("");
  const [newError, setNewError] = React.useState<string | null>(null);

  const known = new Set(KNOWN_ENV_VARS.map((v) => v.name));
  const extraNames = Object.keys(draft)
    .filter((k) => !known.has(k))
    .sort();
  const dirty = !sameStringMap(draft, env);

  const setVar = (name: string, value: string) => setDraft((cur) => ({ ...cur, [name]: value }));
  const removeVar = (name: string) =>
    setDraft((cur) => {
      const next = { ...cur };
      delete next[name];
      return next;
    });

  const addVar = () => {
    const name = newName.trim();
    if (!ENV_NAME_RE.test(name)) {
      setNewError(t("Use letters, digits and underscores, not starting with a digit."));
      return;
    }
    if (!newValue.trim()) {
      setNewError(t("Enter a value for {name}.", { name }));
      return;
    }
    setVar(name, newValue);
    setNewName("");
    setNewValue("");
    setNewError(null);
  };

  return (
    <div className="flex flex-col gap-2.5 rounded-xl border p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h4 className="flex items-center gap-1.5 text-xs font-semibold">
          <VariableIcon className="size-3.5" />
          {t("Environment variables")}
        </h4>
        <div className="flex gap-1.5">
          <Button size="xs" variant="ghost" disabled={!dirty || saving} onClick={() => setDraft(env)}>
            {t("Discard changes")}
          </Button>
          <Button size="xs" disabled={!dirty || saving} onClick={() => void onSave(draft)}>
            {saving ? <Loader2Icon className="animate-spin" /> : <SaveIcon />}
            {t("Save & re-check")}
          </Button>
        </div>
      </div>
      <p className="text-muted-foreground text-[11px]">
        {t(
          "Applied to revlab-hostd only. Store paths here, never tokens or passwords. Leave a field empty to unset it.",
        )}
      </p>
      <div className="grid gap-2 md:grid-cols-2">
        {KNOWN_ENV_VARS.map((v) => {
          const id = `revlab-env-${v.name}`;
          return (
            <div key={v.name} className="flex min-w-0 flex-col gap-1">
              <label htmlFor={id} className="flex flex-wrap items-baseline gap-x-1.5 text-[11.5px]">
                <span className="font-mono font-medium">{v.name}</span>
                <span className="text-muted-foreground">{t(v.help)}</span>
              </label>
              <Input
                id={id}
                value={draft[v.name] ?? ""}
                spellCheck={false}
                autoComplete="off"
                disabled={saving}
                placeholder={v.example[os]}
                onChange={(e) => setVar(v.name, e.target.value)}
                className="h-7 font-mono text-xs"
              />
            </div>
          );
        })}
        {extraNames.map((name) => {
          const id = `revlab-env-${name}`;
          return (
            <div key={name} className="flex min-w-0 flex-col gap-1">
              <label htmlFor={id} className="font-mono text-[11.5px] font-medium">
                {name}
              </label>
              <div className="flex gap-1">
                <Input
                  id={id}
                  value={draft[name] ?? ""}
                  spellCheck={false}
                  autoComplete="off"
                  disabled={saving}
                  onChange={(e) => setVar(name, e.target.value)}
                  className="h-7 font-mono text-xs"
                />
                <Button
                  size="icon-sm"
                  variant="ghost"
                  disabled={saving}
                  aria-label={t("Remove {name}", { name })}
                  onClick={() => removeVar(name)}
                >
                  <Trash2Icon />
                </Button>
              </div>
            </div>
          );
        })}
      </div>
      <div className="flex flex-col gap-1">
        <div className="flex flex-wrap items-center gap-1.5">
          <Input
            value={newName}
            spellCheck={false}
            autoComplete="off"
            disabled={saving}
            aria-label={t("Variable name")}
            placeholder={t("Variable name")}
            onChange={(e) => setNewName(e.target.value)}
            className="h-7 w-56 font-mono text-xs"
          />
          <Input
            value={newValue}
            spellCheck={false}
            autoComplete="off"
            disabled={saving}
            aria-label={t("Value")}
            placeholder={t("Value")}
            onChange={(e) => setNewValue(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") addVar();
            }}
            className="h-7 min-w-60 flex-1 font-mono text-xs"
          />
          <Button size="xs" variant="outline" disabled={saving || !newName.trim()} onClick={addVar}>
            <PlusIcon />
            {t("Add variable")}
          </Button>
        </div>
        {newError && <p className="text-[11px] text-red-600 dark:text-red-400">{newError}</p>}
      </div>
    </div>
  );
}

interface CustomToolDraft {
  id: string;
  name: string;
  category: string;
  binary: string;
  versionArgs: string;
  purpose: string;
  readOnly: boolean;
  /** Not editable here; kept so editing a tool does not drop its platform filter. */
  platforms?: string[];
}

const EMPTY_TOOL_DRAFT: CustomToolDraft = {
  id: "",
  name: "",
  category: "custom",
  binary: "",
  versionArgs: "--version",
  purpose: "",
  readOnly: true,
};

function draftFromSpec(spec: RevlabCustomToolSpec): CustomToolDraft {
  return {
    id: spec.id,
    name: spec.name,
    category: spec.category || "custom",
    binary: spec.binary,
    versionArgs: formatArgs(spec.version_args),
    purpose: spec.purpose ?? "",
    readOnly: spec.read_only,
    platforms: spec.platforms,
  };
}

function CustomToolsManager({
  tools,
  saving,
  onSave,
}: {
  tools: RevlabCustomToolSpec[];
  saving: boolean;
  onSave: (tools: RevlabCustomToolSpec[], message: string) => Promise<boolean>;
}) {
  // originalId null = adding a new tool.
  const [editing, setEditing] = React.useState<{ originalId: string | null; draft: CustomToolDraft } | null>(null);
  const [formError, setFormError] = React.useState<string | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = React.useState<string | null>(null);

  const startEdit = (originalId: string | null, draft: CustomToolDraft) => {
    setEditing({ originalId, draft });
    setFormError(null);
    setConfirmDeleteId(null);
  };

  const patchDraft = (patch: Partial<CustomToolDraft>) =>
    setEditing((cur) => (cur ? { ...cur, draft: { ...cur.draft, ...patch } } : cur));

  const submit = async () => {
    if (!editing) return;
    const d = editing.draft;
    const id = d.id.trim();
    if (!CUSTOM_TOOL_ID_RE.test(id)) {
      setFormError(t("ID must start with a letter or digit and contain only letters, digits, “.”, “_” or “-”."));
      return;
    }
    if (tools.some((x) => x.id === id && x.id !== editing.originalId)) {
      setFormError(t("A custom tool with ID {id} already exists.", { id }));
      return;
    }
    if (!d.binary.trim()) {
      setFormError(t("Executable path is required."));
      return;
    }
    const spec: RevlabCustomToolSpec = {
      id,
      name: d.name.trim() || id,
      category: d.category,
      binary: d.binary.trim(),
      version_args: parseArgs(d.versionArgs),
      platforms: d.platforms,
      read_only: d.readOnly,
      purpose: d.purpose.trim() || undefined,
    };
    const next = editing.originalId ? tools.map((x) => (x.id === editing.originalId ? spec : x)) : [...tools, spec];
    setFormError(null);
    const message = editing.originalId
      ? t("Updated {name}; hostd reloaded and is re-checking.", { name: spec.name })
      : t("Added {name}; hostd reloaded and is re-checking.", { name: spec.name });
    if (await onSave(next, message)) setEditing(null);
  };

  const remove = async (spec: RevlabCustomToolSpec) => {
    const ok = await onSave(
      tools.filter((x) => x.id !== spec.id),
      t("Removed {name}; hostd reloaded and is re-checking.", { name: spec.name || spec.id }),
    );
    if (ok) setConfirmDeleteId(null);
  };

  return (
    <div className="flex flex-col gap-2.5 rounded-xl border p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="space-y-0.5">
          <h4 className="flex items-center gap-1.5 text-xs font-semibold">
            <PuzzleIcon className="size-3.5" />
            {t("Custom RE tools")}
            <span className="text-muted-foreground font-normal tabular-nums">{tools.length}</span>
          </h4>
          <p className="text-muted-foreground text-[11px]">
            {t(
              "Register any CLI (unpacker, deobfuscator, emulator, debugger bridge…). hostd probes it like a built-in tool and agents can call it.",
            )}
          </p>
        </div>
        {!editing && (
          <Button size="xs" variant="outline" disabled={saving} onClick={() => startEdit(null, EMPTY_TOOL_DRAFT)}>
            <PlusIcon />
            {t("Add custom tool")}
          </Button>
        )}
      </div>

      {tools.length === 0 && !editing && (
        <p className="text-muted-foreground rounded-lg border border-dashed px-3 py-4 text-center text-[11.5px]">
          {t("No custom tools yet.")}
        </p>
      )}

      {tools.length > 0 && (
        <ul className="divide-y rounded-lg border">
          {tools.map((tool) => (
            <li key={tool.id} className="flex items-start gap-2.5 px-3 py-2">
              <CustomToolStatusIcon tool={tool} />
              <div className="min-w-0 flex-1 space-y-0.5">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-sm font-medium">{tool.name || tool.id}</span>
                  <code className="text-muted-foreground font-mono text-[11px]">{tool.id}</code>
                  <CustomToolStatusBadge tool={tool} />
                  <Badge variant="outline" className="h-5 px-1.5 text-[10.5px]">
                    {categoryLabel(tool.category)}
                  </Badge>
                  <Badge
                    variant="outline"
                    className={cn(
                      "h-5 px-1.5 text-[10.5px]",
                      tool.read_only
                        ? "border-emerald-500/40 text-emerald-700 dark:text-emerald-300"
                        : "border-amber-500/40 text-amber-700 dark:text-amber-300",
                    )}
                  >
                    {tool.read_only ? <LockIcon className="size-3" /> : <PencilIcon className="size-3" />}
                    {tool.read_only ? t("Read-only") : t("Modifies target")}
                  </Badge>
                </div>
                <p className="text-muted-foreground flex min-w-0 items-center gap-1 text-[11.5px]">
                  <code className="truncate font-mono" title={tool.resolved_path || tool.binary}>
                    {present(tool.resolved_path) ?? tool.binary}
                  </code>
                  {tool.version_args?.length ? (
                    <code className="shrink-0 font-mono opacity-70">{formatArgs(tool.version_args)}</code>
                  ) : null}
                </p>
                {present(tool.purpose) && <p className="text-[12px]">{tool.purpose}</p>}
                {tool.available === false && present(tool.error) && (
                  <p className="text-[11.5px] break-all text-red-700 dark:text-red-400">{tool.error}</p>
                )}
              </div>
              <div className="flex shrink-0 gap-1">
                <Button
                  size="icon-xs"
                  variant="ghost"
                  disabled={saving}
                  aria-label={t("Edit {name}", { name: tool.name || tool.id })}
                  onClick={() => startEdit(tool.id, draftFromSpec(tool))}
                >
                  <PencilIcon />
                </Button>
                {confirmDeleteId === tool.id ? (
                  <>
                    <Button size="xs" variant="destructive" disabled={saving} onClick={() => void remove(tool)}>
                      {saving ? <Loader2Icon className="animate-spin" /> : <Trash2Icon />}
                      {t("Confirm delete")}
                    </Button>
                    <Button
                      size="icon-xs"
                      variant="ghost"
                      aria-label={t("Cancel")}
                      onClick={() => setConfirmDeleteId(null)}
                    >
                      <XIcon />
                    </Button>
                  </>
                ) : (
                  <Button
                    size="icon-xs"
                    variant="ghost"
                    disabled={saving}
                    aria-label={t("Delete {name}", { name: tool.name || tool.id })}
                    onClick={() => setConfirmDeleteId(tool.id)}
                  >
                    <Trash2Icon />
                  </Button>
                )}
              </div>
            </li>
          ))}
        </ul>
      )}

      {editing && (
        <CustomToolForm
          draft={editing.draft}
          isNew={editing.originalId === null}
          saving={saving}
          error={formError}
          onChange={patchDraft}
          onSubmit={() => void submit()}
          onCancel={() => {
            setEditing(null);
            setFormError(null);
          }}
        />
      )}
    </div>
  );
}

// available is undefined until hostd has probed the tool (e.g. an older hostd that only stores the spec).
function CustomToolStatusIcon({ tool }: { tool: RevlabCustomToolSpec }) {
  if (tool.available === true) return <CircleCheckIcon className="mt-0.5 size-4 shrink-0 text-emerald-500" />;
  if (tool.available === false) return <CircleXIcon className="mt-0.5 size-4 shrink-0 text-red-500" />;
  return <CircleMinusIcon className="text-muted-foreground mt-0.5 size-4 shrink-0" />;
}

function CustomToolStatusBadge({ tool }: { tool: RevlabCustomToolSpec }) {
  const base = "h-5 border-transparent px-1.5 text-[10.5px]";
  if (tool.available === true) {
    const version = present(tool.detected_version);
    return (
      <Badge className={cn(base, "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300")}>
        {version ? t("Ready · {version}", { version }) : t("Ready")}
      </Badge>
    );
  }
  if (tool.available === false) {
    return <Badge className={cn(base, "bg-red-500/15 text-red-700 dark:text-red-300")}>{t("Unavailable")}</Badge>;
  }
  return <Badge className={cn(base, "bg-muted text-muted-foreground")}>{t("Not probed yet")}</Badge>;
}

function CustomToolForm({
  draft,
  isNew,
  saving,
  error,
  onChange,
  onSubmit,
  onCancel,
}: {
  draft: CustomToolDraft;
  isNew: boolean;
  saving: boolean;
  error: string | null;
  onChange: (patch: Partial<CustomToolDraft>) => void;
  onSubmit: () => void;
  onCancel: () => void;
}) {
  const field = "flex min-w-0 flex-col gap-1 text-[11.5px]";
  const uid = React.useId();
  return (
    <form
      className="bg-muted/30 flex flex-col gap-2.5 rounded-lg border p-3"
      onSubmit={(e) => {
        e.preventDefault();
        onSubmit();
      }}
    >
      <h5 className="text-xs font-semibold">{isNew ? t("Add custom tool") : t("Edit custom tool")}</h5>
      <div className="grid gap-2 md:grid-cols-3">
        <div className={field}>
          <label htmlFor={`${uid}-id`} className="font-medium">
            {t("ID")}
          </label>
          <Input
            id={`${uid}-id`}
            value={draft.id}
            spellCheck={false}
            autoComplete="off"
            disabled={saving}
            placeholder="blutter"
            onChange={(e) => onChange({ id: e.target.value })}
            className="h-7 font-mono text-xs"
          />
        </div>
        <div className={field}>
          <label htmlFor={`${uid}-name`} className="font-medium">
            {t("Display name")}
          </label>
          <Input
            id={`${uid}-name`}
            value={draft.name}
            disabled={saving}
            placeholder="Blutter (Flutter AOT)"
            onChange={(e) => onChange({ name: e.target.value })}
            className="h-7 text-xs"
          />
        </div>
        <div className={field}>
          <label htmlFor={`${uid}-category`} className="font-medium">
            {t("Category")}
          </label>
          <NativeSelect
            id={`${uid}-category`}
            size="sm"
            className="w-full"
            value={draft.category}
            disabled={saving}
            onChange={(e) => onChange({ category: e.target.value })}
          >
            {/* Keep an unknown category from a newer hostd selectable instead of silently rewriting it. */}
            {!(CUSTOM_TOOL_CATEGORIES as readonly string[]).includes(draft.category) && (
              <NativeSelectOption value={draft.category}>{draft.category}</NativeSelectOption>
            )}
            {CUSTOM_TOOL_CATEGORIES.map((c) => (
              <NativeSelectOption key={c} value={c}>
                {categoryLabel(c)}
              </NativeSelectOption>
            ))}
          </NativeSelect>
        </div>
        <div className={cn(field, "md:col-span-2")}>
          <label htmlFor={`${uid}-binary`} className="font-medium">
            {t("Executable path")}
          </label>
          <Input
            id={`${uid}-binary`}
            value={draft.binary}
            spellCheck={false}
            autoComplete="off"
            disabled={saving}
            placeholder="/opt/blutter/blutter.py"
            onChange={(e) => onChange({ binary: e.target.value })}
            className="h-7 font-mono text-xs"
          />
        </div>
        <div className={field}>
          <label htmlFor={`${uid}-version`} className="font-medium">
            {t("Version probe arguments")}
          </label>
          <Input
            id={`${uid}-version`}
            value={draft.versionArgs}
            spellCheck={false}
            autoComplete="off"
            disabled={saving}
            placeholder="--version"
            onChange={(e) => onChange({ versionArgs: e.target.value })}
            className="h-7 font-mono text-xs"
          />
        </div>
        <div className={cn(field, "md:col-span-3")}>
          <label htmlFor={`${uid}-purpose`} className="font-medium">
            {t("Purpose")}
          </label>
          <Input
            id={`${uid}-purpose`}
            value={draft.purpose}
            disabled={saving}
            placeholder={t("e.g. Recover Dart symbols from libapp.so")}
            onChange={(e) => onChange({ purpose: e.target.value })}
            className="h-7 text-xs"
          />
        </div>
      </div>
      <label htmlFor={`${uid}-readonly`} className="flex items-center gap-2 text-[11.5px]">
        <Switch
          id={`${uid}-readonly`}
          size="sm"
          checked={draft.readOnly}
          disabled={saving}
          onCheckedChange={(v) => onChange({ readOnly: v })}
        />
        <span>
          {draft.readOnly
            ? t("Read-only: only inspects samples")
            : t("Modifies target: patches, writes or installs, so agents ask before running it")}
        </span>
      </label>
      {error && <p className="text-[11.5px] text-red-600 dark:text-red-400">{error}</p>}
      <div className="flex gap-1.5">
        <Button type="submit" size="xs" disabled={saving}>
          {saving ? <Loader2Icon className="animate-spin" /> : <SaveIcon />}
          {t("Save & re-check")}
        </Button>
        <Button type="button" size="xs" variant="ghost" disabled={saving} onClick={onCancel}>
          {t("Cancel")}
        </Button>
      </div>
    </form>
  );
}

// ---------- Connect hostd to ARTEX ----------

function ConnectHostdGuide({ os, host }: { os: RevlabHostOS; host?: RevlabHost }) {
  const origin = useServerOrigin();
  const cmds = buildHostdCommands(os, origin);
  // ARTEX connects to hostd's /mcp; inside Docker, 127.0.0.1 is the container, not the host.
  const endpoint = present(host?.endpoint)?.replace(/\/+$/, "");
  const mcpURL = endpoint ? `${endpoint}/mcp` : "http://host.docker.internal:9100/mcp";
  const loopbackEndpoint = endpoint ? isLoopbackOrigin(endpoint) : false;
  const mcpName = `revlab-hostd-${(present(host?.name) ?? hostOsLabel(os)).toLowerCase().replace(/[^a-z0-9-]+/g, "-")}`;

  return (
    <section className="flex flex-col gap-4 rounded-2xl border p-4">
      <div className="space-y-1">
        <h3 className="flex items-center gap-2 text-sm font-semibold">
          <PlugIcon className="size-4" />
          {t("Connect revlab-hostd to ARTEX in 3 steps")}
        </h3>
        <p className="text-muted-foreground text-xs">
          {t("Commands below are for {os}. Switch the OS above to see another platform.", { os: hostOsLabel(os) })}
        </p>
      </div>
      <ol className="grid gap-4 xl:grid-cols-3">
        <li className="flex min-w-0 flex-col gap-2">
          <Step n={1} title={t("Start hostd with a token")} />
          <p className="text-muted-foreground text-xs">
            <KeyRoundIcon className="mr-1 inline size-3 align-[-2px]" />
            {t(
              "Set REVLAB_HOSTD_TOKEN (matching ARTEX_REVLAB_HOSTD_TOKEN on the server) and REVLAB_REGISTER_TOKEN (your ARTEX session/API token for heartbeat registration). Pass --endpoint http://host.docker.internal:9100 when ARTEX runs in Docker on the same machine.",
            )}
          </p>
          <CopyBlock code={cmds.run} label={os === "windows" ? "PowerShell" : "zsh / bash"} />
        </li>
        <li className="flex min-w-0 flex-col gap-2">
          <Step n={2} title={t("Give the server the same token")} />
          <p className="text-muted-foreground text-xs">
            {t(
              "ARTEX only sends its hostd token to allow-listed addresses, and hostd rejects calls without it. Restart ARTEX after.",
            )}
          </p>
          <CopyBlock code={SERVER_ENV_SNIPPET} label={t("ARTEX server")} />
        </li>
        <li className="flex min-w-0 flex-col gap-2">
          <Step n={3} title={t("Register hostd as an MCP server")} />
          <p className="text-muted-foreground text-xs">
            {t("In MCP management choose transport HTTP and paste these values.")}
          </p>
          <CopyBlock code={mcpName} label={t("Name")} />
          <CopyBlock code={mcpURL} label={t("URL (transport: HTTP)")} />
          <CopyBlock code={`Authorization=Bearer ${TOKEN_PLACEHOLDER}`} label={t("Request headers")} />
          {loopbackEndpoint && (
            <p className="text-[11px] text-amber-700 dark:text-amber-400">
              {t(
                "This host reports a loopback endpoint. If ARTEX runs in Docker, use http://host.docker.internal:9100/mcp instead.",
              )}
            </p>
          )}
          <Button size="sm" variant="outline" className="self-start" asChild>
            <Link href="/system/mcp">
              <ExternalLinkIcon />
              {t("Open MCP management")}
            </Link>
          </Button>
        </li>
      </ol>
    </section>
  );
}

function Step({ n, title }: { n: number; title: string }) {
  return (
    <h4 className="flex items-center gap-2 text-sm font-semibold">
      <span className="bg-primary text-primary-foreground flex size-5 items-center justify-center rounded-full text-[11px]">
        {n}
      </span>
      {title}
    </h4>
  );
}

function Notice({ tone, children }: { tone: "info" | "error"; children: React.ReactNode }) {
  return (
    <div
      className={cn(
        "flex items-start gap-2 rounded-lg border px-3 py-2 text-xs",
        tone === "error"
          ? "border-red-500/40 bg-red-500/5 text-red-700 dark:text-red-400"
          : "bg-muted/40 text-muted-foreground",
      )}
    >
      {tone === "error" ? (
        <TriangleAlertIcon className="mt-0.5 size-3.5 shrink-0" />
      ) : (
        <InfoIcon className="mt-0.5 size-3.5 shrink-0" />
      )}
      <span>{children}</span>
    </div>
  );
}
