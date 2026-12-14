"use client";

import * as React from "react";

import {
  BugIcon,
  BugPlayIcon,
  CheckCircle2Icon,
  CheckIcon,
  ChevronDownIcon,
  CopyIcon,
  FolderDownIcon,
  Loader2Icon,
  MonitorSmartphoneIcon,
  OctagonXIcon,
  RefreshCwIcon,
  SearchIcon,
  SmartphoneIcon,
  SparklesIcon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { MOCK } from "@/lib/mock/enabled";
import { cn, copyText } from "@/lib/utils";

import { getAppDebugInfo, isMissingRouteError, listDevicePackages, pullApkFromDevice, runAppAction } from "./api";
import { adbSerial, deviceKey, isAppPickableDevice, kindMeta, present, targetLabel } from "./device-meta";
import { LaunchTaskDialog, type LaunchTaskRequest, requestLaunchTask } from "./launch-task-dialog";
import type { RevlabAppDebugInfo, RevlabDevice, RevlabDevicePackage, RevlabTarget } from "./types";

// Device App Picker: list the apps installed on a live Android device and turn
// one into a RevLab sample (pull-apk) or a debugging session (launch + debug_info)
// without the operator ever touching `adb pull` or a local file.
// Used from the workbench sample sheet, Device Center cards and the task RevLab tab.

export interface DeviceAppLaunch {
  device: RevlabDevice;
  package: string;
  /** Absent when pulling failed but the launch itself went through. */
  target?: RevlabTarget;
  debugInfo?: RevlabAppDebugInfo;
}

interface DeviceAppPickerProps {
  devices: RevlabDevice[];
  /** deviceKey() to preselect, e.g. the Device Center card the operator clicked. */
  initialDeviceKey?: string;
  /** Hide the device dropdown when the caller already pinned one device. */
  lockDevice?: boolean;
  /** Bind pulled APKs to this task so the task's agents analyse the same sample. */
  taskId?: string;
  /** APK pulled and registered; the caller adds it to its sample list and opens the analysis view. */
  onPulled?: (target: RevlabTarget) => void;
  /** App started for debugging; the caller switches to Live Screen on this device. */
  onLaunched?: (launch: DeviceAppLaunch) => void;
  /** Re-fetch the device list in the caller (the picker only owns the package list). */
  onRefreshDevices?: () => void | Promise<void>;
  /** Offered in the empty state when no Android device is online. */
  onOpenDeviceCenter?: () => void;
  listClassName?: string;
  className?: string;
}

type RowBusy = "pull" | "debug" | "stop";

interface DebugState {
  loading: boolean;
  data?: RevlabAppDebugInfo;
  error?: string;
}

// `am start` returns before the process is forked; asking for debug_info right away
// reports running=false and no PID, which is exactly what the operator came for.
const LAUNCH_SETTLE_MS = 1_200;

function errText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Android 11+ paths look like /data/app/~~Kx3w==/com.foo-9aQ==/base.apk; the random
 * segments say nothing, so keep the root and the last two segments.
 */
export function shortApkPath(path: string): string {
  const parts = path.split("/").filter(Boolean);
  if (parts.length <= 4) return path;
  return `/${parts.slice(0, 2).join("/")}/…/${parts.slice(-2).join("/")}`;
}

// Running apps first (that's usually what is being debugged), then third-party before system.
function comparePackages(a: RevlabDevicePackage, b: RevlabDevicePackage): number {
  return (
    Number(b.running) - Number(a.running) ||
    Number(a.is_system) - Number(b.is_system) ||
    a.package.localeCompare(b.package)
  );
}

export function DeviceAppPicker({
  devices,
  initialDeviceKey,
  lockDevice = false,
  taskId,
  onPulled,
  onLaunched,
  onRefreshDevices,
  onOpenDeviceCenter,
  listClassName,
  className,
}: DeviceAppPickerProps) {
  const pickable = React.useMemo(() => devices.filter(isAppPickableDevice), [devices]);
  const [selectedKey, setSelectedKey] = React.useState<string | undefined>(initialDeviceKey);
  const [includeSystem, setIncludeSystem] = React.useState(false);
  const [query, setQuery] = React.useState("");
  const [packages, setPackages] = React.useState<RevlabDevicePackage[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [unsupported, setUnsupported] = React.useState(false);
  const [busy, setBusy] = React.useState<Record<string, RowBusy>>({});
  const [expanded, setExpanded] = React.useState<string | null>(null);
  const [debug, setDebug] = React.useState<Record<string, DebugState>>({});
  // Packages pulled in this session, so the row can show "already a sample" instead of re-pulling blindly.
  const [pulled, setPulled] = React.useState<Record<string, RevlabTarget>>({});
  // Local AI-task dialog, used only when no page-level dialog takes the request.
  const [launchReq, setLaunchReq] = React.useState<LaunchTaskRequest | null>(null);

  // Follow the caller's preselection, and fall back to the first device when the
  // selected one goes offline between polls.
  // Applied once per key: `pickable` changes identity on every parent poll, and
  // re-applying would yank the dropdown back after the operator picked another device.
  const appliedInitialKey = React.useRef<string | undefined>(undefined);
  React.useEffect(() => {
    if (!initialDeviceKey || appliedInitialKey.current === initialDeviceKey) return;
    if (pickable.some((d) => deviceKey(d) === initialDeviceKey)) {
      appliedInitialKey.current = initialDeviceKey;
      setSelectedKey(initialDeviceKey);
    }
  }, [initialDeviceKey, pickable]);
  React.useEffect(() => {
    if (!selectedKey || !pickable.some((d) => deviceKey(d) === selectedKey)) {
      setSelectedKey(pickable[0] ? deviceKey(pickable[0]) : undefined);
    }
  }, [pickable, selectedKey]);

  const device = pickable.find((d) => deviceKey(d) === selectedKey);
  // Primitives, not the device object: the parent rebuilds device objects on every poll.
  const hostId = device?.host_id ?? "";
  const deviceId = device?.id;

  // Per-device state must not leak into the next device's list.
  // biome-ignore lint/correctness/useExhaustiveDependencies: reset is keyed on the device identity only
  React.useEffect(() => {
    setPackages([]);
    setBusy({});
    setExpanded(null);
    setDebug({});
    setPulled({});
    setError(null);
  }, [hostId, deviceId]);

  // Drops responses from an older device / toggle state that resolve after a newer request.
  const requestSeq = React.useRef(0);
  const loadPackages = React.useCallback(async () => {
    if (!deviceId || MOCK) return;
    const seq = ++requestSeq.current;
    setLoading(true);
    try {
      const res = await listDevicePackages(hostId, deviceId, { includeSystem });
      if (seq !== requestSeq.current) return;
      setPackages(res.packages);
      setError(null);
      setUnsupported(false);
    } catch (e) {
      if (seq !== requestSeq.current) return;
      setPackages([]);
      if (isMissingRouteError(e)) setUnsupported(true);
      else setError(errText(e));
    } finally {
      if (seq === requestSeq.current) setLoading(false);
    }
  }, [hostId, deviceId, includeSystem]);

  React.useEffect(() => {
    void loadPackages();
  }, [loadPackages]);

  const refresh = () => {
    void loadPackages();
    void onRefreshDevices?.();
  };

  const setRowBusy = (pkg: string, state: RowBusy | null) =>
    setBusy((prev) => {
      const next = { ...prev };
      if (state) next[pkg] = state;
      else delete next[pkg];
      return next;
    });

  const patchPackage = (pkg: string, patch: Partial<RevlabDevicePackage>) =>
    setPackages((prev) => prev.map((p) => (p.package === pkg ? { ...p, ...patch } : p)));

  const fetchDebugInfo = async (pkg: string): Promise<RevlabAppDebugInfo | undefined> => {
    if (!deviceId) return undefined;
    setDebug((prev) => ({ ...prev, [pkg]: { ...prev[pkg], loading: true, error: undefined } }));
    try {
      const info = await getAppDebugInfo(hostId, deviceId, pkg);
      setDebug((prev) => ({ ...prev, [pkg]: { loading: false, data: info } }));
      // debug_info is fresher than the list; keep the row's dot and PID in step with it.
      patchPackage(pkg, { running: info.running, pid: info.running ? info.pid : undefined });
      return info;
    } catch (e) {
      const msg = isMissingRouteError(e)
        ? t("This ARTEX server has no /devices/{id}/app-action yet; update the server.")
        : errText(e);
      setDebug((prev) => ({ ...prev, [pkg]: { ...prev[pkg], loading: false, error: msg } }));
      return undefined;
    }
  };

  const toggleDetails = (pkg: string) => {
    if (expanded === pkg) {
      setExpanded(null);
      return;
    }
    setExpanded(pkg);
    if (!debug[pkg]?.data) void fetchDebugInfo(pkg);
  };

  // The picker usually sits in a sheet that closes right after a pull, so the
  // page's dialog is asked first; the local one covers standalone use.
  const launchAiTask = (target: RevlabTarget) => {
    const req: LaunchTaskRequest = { target, devices, deviceKey: device ? deviceKey(device) : undefined };
    if (!requestLaunchTask(req)) setLaunchReq(req);
  };

  const pullAndAnalyze = async (pkg: RevlabDevicePackage) => {
    if (!deviceId) return;
    setRowBusy(pkg.package, "pull");
    try {
      const target = await pullApkFromDevice(hostId, deviceId, pkg.package, { taskId });
      setPulled((prev) => ({ ...prev, [pkg.package]: target }));
      toast.success(t("Pulled {pkg} as sample {label}", { pkg: pkg.package, label: targetLabel(target) }), {
        action: { label: t("Launch AI reverse-engineering task"), onClick: () => launchAiTask(target) },
      });
      onPulled?.(target);
    } catch (e) {
      toast.error(
        isMissingRouteError(e)
          ? t("This ARTEX server has no /devices/{id}/pull-apk yet; update the server.")
          : t("Pulling {pkg} failed: {error}", { pkg: pkg.package, error: errText(e) }),
      );
    } finally {
      setRowBusy(pkg.package, null);
    }
  };

  const launchForDebug = async (pkg: RevlabDevicePackage) => {
    if (!device || !deviceId) return;
    setRowBusy(pkg.package, "debug");
    let target: RevlabTarget | undefined;
    let launched = false;
    try {
      const res = await pullApkFromDevice(hostId, deviceId, pkg.package, { taskId, launch: true });
      target = res;
      launched = res.launched === true;
      setPulled((prev) => ({ ...prev, [pkg.package]: res }));
    } catch (e) {
      // Pulling can fail (split APKs on a locked /data/app, disk quota) while the app
      // itself runs fine; debugging should not be blocked on getting a static copy.
      toast.warning(
        t("Could not pull {pkg} ({error}); launching it without a sample.", {
          pkg: pkg.package,
          error: errText(e),
        }),
      );
    }
    if (!launched) {
      try {
        await runAppAction(hostId, deviceId, pkg.package, "launch");
      } catch (e) {
        toast.error(t("Launching {pkg} failed: {error}", { pkg: pkg.package, error: errText(e) }));
        setRowBusy(pkg.package, null);
        // The pull may still have succeeded; it is a usable sample either way.
        if (target) onPulled?.(target);
        return;
      }
    }
    patchPackage(pkg.package, { running: true });
    setExpanded(pkg.package);
    await sleep(LAUNCH_SETTLE_MS);
    const info = await fetchDebugInfo(pkg.package);
    setRowBusy(pkg.package, null);
    toast.success(
      info?.pid
        ? t("{pkg} is running (PID {pid}); opening Live Screen.", { pkg: pkg.package, pid: info.pid })
        : t("{pkg} launched; opening Live Screen.", { pkg: pkg.package }),
    );
    onLaunched?.({ device, package: pkg.package, target, debugInfo: info });
  };

  const forceStop = async (pkg: RevlabDevicePackage) => {
    if (!deviceId) return;
    setRowBusy(pkg.package, "stop");
    try {
      const res = await runAppAction(hostId, deviceId, pkg.package, "stop");
      if (res.ok === false) throw new Error(res.message || t("host reported failure"));
      patchPackage(pkg.package, { running: false, pid: undefined });
      setDebug((prev) => {
        const cur = prev[pkg.package];
        if (!cur?.data) return prev;
        return { ...prev, [pkg.package]: { ...cur, data: { ...cur.data, running: false, pid: undefined } } };
      });
      toast.success(res.message || t("Force-stopped {pkg}", { pkg: pkg.package }));
    } catch (e) {
      toast.error(
        isMissingRouteError(e)
          ? t("This ARTEX server has no /devices/{id}/app-action yet; update the server.")
          : t("Stopping {pkg} failed: {error}", { pkg: pkg.package, error: errText(e) }),
      );
    } finally {
      setRowBusy(pkg.package, null);
    }
  };

  const q = query.trim().toLowerCase();
  const visible = React.useMemo(
    () =>
      packages
        .filter((p) => !q || p.package.toLowerCase().includes(q) || p.apk_path.toLowerCase().includes(q))
        .sort(comparePackages),
    [packages, q],
  );
  const runningCount = packages.filter((p) => p.running).length;

  if (pickable.length === 0) {
    return (
      <div
        className={cn(
          "bg-muted/20 text-muted-foreground flex flex-col items-center gap-3 rounded-xl border border-dashed px-6 py-8 text-center text-sm",
          className,
        )}
      >
        <MonitorSmartphoneIcon className="size-8 opacity-50" />
        <p className="max-w-sm">
          {t(
            "No online Android device. Boot an emulator (MuMu / AVD / LDPlayer) or plug in a phone with USB debugging, then refresh.",
          )}
        </p>
        <div className="flex flex-wrap justify-center gap-2">
          {onRefreshDevices && (
            <Button size="sm" variant="outline" onClick={() => void onRefreshDevices()}>
              <RefreshCwIcon />
              {t("Refresh")}
            </Button>
          )}
          {onOpenDeviceCenter && (
            <Button size="sm" onClick={onOpenDeviceCenter}>
              <MonitorSmartphoneIcon />
              {t("Open Device Center")}
            </Button>
          )}
        </div>
      </div>
    );
  }

  return (
    <div className={cn("flex min-w-0 flex-col gap-2.5", className)}>
      {/* Toolbar */}
      <div className="flex flex-wrap items-center gap-2">
        {!lockDevice && (
          <Select value={selectedKey ?? ""} onValueChange={(v) => v && setSelectedKey(v)}>
            <SelectTrigger className="h-8 w-full text-xs sm:w-60" aria-label={t("Device")}>
              <SelectValue placeholder={t("Select a device")} />
            </SelectTrigger>
            <SelectContent>
              {pickable.map((d) => (
                <SelectItem key={deviceKey(d)} value={deviceKey(d)} className="text-xs">
                  <span className="size-1.5 shrink-0 rounded-full bg-emerald-500" />
                  <span className="truncate">{d.name}</span>
                  <span className="text-muted-foreground ml-1">
                    {kindMeta(d.kind).label} · {present(d.host_name) ?? d.host_id}
                  </span>
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        )}
        <div className="relative min-w-44 flex-1">
          <SearchIcon className="text-muted-foreground pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2" />
          <Input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t("Search package name or APK path…")}
            className="h-8 pr-7 pl-8 font-mono text-xs"
            aria-label={t("Search packages")}
          />
          {query && (
            <button
              type="button"
              aria-label={t("Clear search")}
              onClick={() => setQuery("")}
              className="text-muted-foreground hover:text-foreground absolute top-1/2 right-2 -translate-y-1/2"
            >
              <XIcon className="size-3.5" />
            </button>
          )}
        </div>
        {/* biome-ignore lint/a11y/noLabelWithoutControl: the Switch rendered inside is the labelled control */}
        <label className="text-muted-foreground hover:text-foreground flex h-8 cursor-pointer items-center gap-1.5 rounded-lg border px-2.5 text-xs select-none">
          <Switch size="sm" checked={includeSystem} onCheckedChange={setIncludeSystem} />
          {includeSystem ? t("Including system apps") : t("Third-party only")}
        </label>
        <Button
          size="icon-sm"
          variant="outline"
          className="size-8"
          disabled={loading}
          onClick={refresh}
          title={t("Refresh app list")}
          aria-label={t("Refresh app list")}
        >
          <RefreshCwIcon className={cn(loading && "animate-spin")} />
        </Button>
      </div>

      {/* Device summary */}
      {device && (
        <div className="text-muted-foreground flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px]">
          <SmartphoneIcon className="size-3.5" />
          <span className="text-foreground font-medium">{device.name}</span>
          <Badge className={cn("h-4 px-1 text-[10px]", kindMeta(device.kind).className)}>
            {kindMeta(device.kind).label}
          </Badge>
          <span className="font-mono">{adbSerial(device)}</span>
          {present(device.abi) && <span className="font-mono">· {device.abi}</span>}
          <span className="ml-auto tabular-nums">
            {q
              ? t("{shown}/{total} apps", { shown: visible.length, total: packages.length })
              : t("{total} apps", { total: packages.length })}
            {runningCount > 0 && (
              <span className="ml-1.5 text-emerald-700 dark:text-emerald-400">
                · {t("{n} running", { n: runningCount })}
              </span>
            )}
          </span>
        </div>
      )}

      {unsupported && (
        <div className="bg-muted/40 text-muted-foreground rounded-lg border px-3 py-2 text-xs">
          {t("This ARTEX server has no /devices/{id}/packages yet; update the server to list and pull installed apps.")}
        </div>
      )}
      {error && (
        <div className="border-destructive/40 bg-destructive/10 text-destructive flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3 py-2 text-xs">
          <span className="min-w-0 break-words">{t("Could not list apps: {error}", { error })}</span>
          <Button size="xs" variant="outline" onClick={() => void loadPackages()}>
            <RefreshCwIcon />
            {t("Retry")}
          </Button>
        </div>
      )}

      {/* App list */}
      <div
        className={cn(
          "bg-card divide-border min-h-32 divide-y overflow-y-auto rounded-xl border",
          listClassName ?? "max-h-[min(60vh,560px)]",
        )}
      >
        {visible.length > 0 &&
          visible.map((p) => (
            <PackageRow
              key={p.package}
              pkg={p}
              busy={busy[p.package]}
              expanded={expanded === p.package}
              debug={debug[p.package]}
              pulledTarget={pulled[p.package]}
              serial={device ? adbSerial(device) : ""}
              onPull={() => void pullAndAnalyze(p)}
              onLaunchTask={pulled[p.package] ? () => launchAiTask(pulled[p.package]) : undefined}
              onDebug={() => void launchForDebug(p)}
              onStop={() => void forceStop(p)}
              onToggleDetails={() => toggleDetails(p.package)}
              onRefreshDetails={() => void fetchDebugInfo(p.package)}
            />
          ))}
        {visible.length === 0 && loading && (
          <div className="text-muted-foreground flex items-center justify-center gap-2 px-4 py-10 text-xs">
            <Loader2Icon className="size-4 animate-spin" />
            {t("Reading installed packages from the device…")}
          </div>
        )}
        {visible.length === 0 && !loading && !unsupported && !error && (
          <div className="text-muted-foreground px-4 py-10 text-center text-xs">
            {emptyListHint(query.trim(), includeSystem)}
          </div>
        )}
      </div>

      <p className="text-muted-foreground text-[11px]">
        {taskId
          ? t("Pulled APKs are bound to Task #{id} and analysed like uploaded samples.", { id: taskId })
          : t("Pulled APKs become RevLab samples, same as uploads: static triage, call graph, install elsewhere.")}
      </p>
      {launchReq && (
        <LaunchTaskDialog
          {...launchReq}
          open
          onOpenChange={(o) => {
            if (!o) setLaunchReq(null);
          }}
        />
      )}
    </div>
  );
}

function emptyListHint(query: string, includeSystem: boolean): string {
  if (query) return t("No package matches “{q}”.", { q: query });
  if (includeSystem) return t("The device reported no installed packages.");
  return t("No third-party app installed. Turn on system apps or install an APK first.");
}

// ---------- Row ----------

function PackageRow({
  pkg,
  busy,
  expanded,
  debug,
  pulledTarget,
  serial,
  onPull,
  onLaunchTask,
  onDebug,
  onStop,
  onToggleDetails,
  onRefreshDetails,
}: {
  pkg: RevlabDevicePackage;
  busy?: RowBusy;
  expanded: boolean;
  debug?: DebugState;
  pulledTarget?: RevlabTarget;
  serial: string;
  onPull: () => void;
  /** Present once the APK is a sample: hand it to an AI agent. */
  onLaunchTask?: () => void;
  onDebug: () => void;
  onStop: () => void;
  onToggleDetails: () => void;
  onRefreshDetails: () => void;
}) {
  const anyBusy = busy !== undefined;
  return (
    <div className={cn("group/row transition-colors", expanded ? "bg-muted/40" : "hover:bg-muted/30")}>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 px-3 py-2">
        <span
          role="img"
          aria-label={pkg.running ? t("Running") : t("Not running")}
          title={pkg.running ? t("Running") : t("Not running")}
          className={cn(
            "size-2 shrink-0 rounded-full",
            pkg.running ? "bg-emerald-500 ring-2 ring-emerald-500/25" : "bg-muted-foreground/30",
          )}
        />
        <div className="min-w-0 flex-1 basis-56">
          <div className="flex min-w-0 items-center gap-1.5">
            <span className="text-foreground truncate font-mono text-xs font-semibold" title={pkg.package}>
              {pkg.package}
            </span>
            {pkg.running && pkg.pid !== undefined && (
              <span className="shrink-0 rounded bg-emerald-500/15 px-1 font-mono text-[10px] text-emerald-700 tabular-nums dark:text-emerald-300">
                PID {pkg.pid}
              </span>
            )}
            {pkg.is_system && (
              <Badge variant="outline" className="h-4 shrink-0 px-1 text-[10px] font-normal">
                {t("System")}
              </Badge>
            )}
            {pulledTarget && (
              <Badge
                className="h-4 shrink-0 gap-0.5 bg-sky-500/15 px-1 text-[10px] text-sky-700 dark:text-sky-300"
                title={`sha256:${pulledTarget.sha256}`}
              >
                <CheckCircle2Icon className="size-2.5" />
                {t("Pulled")}
              </Badge>
            )}
          </div>
          <p className="text-muted-foreground truncate font-mono text-[10.5px]" title={pkg.apk_path}>
            {present(pkg.apk_path) ? shortApkPath(pkg.apk_path) : "—"}
          </p>
        </div>
        <div className="flex shrink-0 flex-wrap items-center gap-1">
          <Button
            size="xs"
            variant="outline"
            disabled={anyBusy}
            onClick={onPull}
            title={t("adb pull base.apk, then open static analysis")}
          >
            {busy === "pull" ? <Loader2Icon className="animate-spin" /> : <FolderDownIcon />}
            {t("Pull & analyze")}
          </Button>
          {onLaunchTask && (
            <Button
              size="xs"
              variant="outline"
              className="border-indigo-500/40 text-indigo-700 hover:bg-indigo-500/10 dark:text-indigo-300"
              onClick={onLaunchTask}
              title={t("Launch AI reverse-engineering task")}
            >
              <SparklesIcon />
              {t("AI reverse")}
            </Button>
          )}
          <Button
            size="xs"
            disabled={anyBusy}
            onClick={onDebug}
            title={t("Pull, launch the app and open its live screen")}
          >
            {busy === "debug" ? <Loader2Icon className="animate-spin" /> : <BugPlayIcon />}
            {t("Launch & debug")}
          </Button>
          {pkg.running && (
            <Button size="xs" variant="destructive" disabled={anyBusy} onClick={onStop} title="am force-stop">
              {busy === "stop" ? <Loader2Icon className="animate-spin" /> : <OctagonXIcon />}
              {t("Force stop")}
            </Button>
          )}
          <Button
            size="xs"
            variant={expanded ? "secondary" : "ghost"}
            aria-expanded={expanded}
            onClick={onToggleDetails}
            title={t("Debug details")}
          >
            <BugIcon />
            <span className="hidden sm:inline">{t("Details")}</span>
            <ChevronDownIcon className={cn("transition-transform", expanded && "rotate-180")} />
          </Button>
        </div>
      </div>
      {expanded && <DebugDetails pkg={pkg} state={debug} serial={serial} onRefresh={onRefreshDetails} />}
    </div>
  );
}

// ---------- Debug details ----------

function DebugDetails({
  pkg,
  state,
  serial,
  onRefresh,
}: {
  pkg: RevlabDevicePackage;
  state?: DebugState;
  serial: string;
  onRefresh: () => void;
}) {
  const info = state?.data;
  const pid = info?.running ? info.pid : undefined;
  const apkPath = present(info?.apk_path) ?? present(pkg.apk_path);

  // The next step depends on two facts: JDWP needs android:debuggable, Frida needs its server.
  const commands: Array<{ label: string; cmd: string }> = [];
  if (info?.debuggable && pid !== undefined) {
    commands.push({
      label: t("JDWP attach (debuggable)"),
      cmd: `adb -s ${serial} forward tcp:8700 jdwp:${pid} && jdb -attach localhost:8700`,
    });
  }
  if (info?.frida_server_running) {
    commands.push({
      label: pid !== undefined ? t("Frida attach") : t("Frida spawn"),
      cmd: pid !== undefined ? `frida -D ${serial} -p ${pid}` : `frida -D ${serial} -f ${pkg.package}`,
    });
  }
  if (apkPath) commands.push({ label: t("Pull APK manually"), cmd: `adb -s ${serial} pull ${apkPath}` });

  return (
    <div className="border-border/60 bg-background/60 mx-3 mb-2.5 rounded-lg border px-3 py-2.5">
      <div className="mb-2 flex items-center justify-between gap-2">
        <span className="text-foreground text-[11px] font-semibold">{t("Debug details")}</span>
        <Button size="icon-xs" variant="ghost" disabled={state?.loading} onClick={onRefresh} aria-label={t("Refresh")}>
          <RefreshCwIcon className={cn(state?.loading && "animate-spin")} />
        </Button>
      </div>
      {state?.error && <p className="text-destructive mb-2 text-xs">{state.error}</p>}
      {!info && state?.loading ? (
        <div className="text-muted-foreground flex items-center gap-2 text-xs">
          <Loader2Icon className="size-3.5 animate-spin" />
          {t("Querying the device…")}
        </div>
      ) : (
        info && (
          <>
            <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1 text-xs sm:grid-cols-[auto_minmax(0,1fr)_auto_minmax(0,1fr)]">
              <dt className="text-muted-foreground">PID</dt>
              <dd className="font-mono tabular-nums">
                {pid ?? <span className="text-muted-foreground">{t("not running")}</span>}
              </dd>
              <dt className="text-muted-foreground">ABI</dt>
              <dd className="font-mono">{present(info.abi) ?? "—"}</dd>
              <dt className="text-muted-foreground">debuggable</dt>
              <dd>
                <Flag value={info.debuggable} on={t("yes — JDWP works")} off={t("no — use Frida / Xposed")} />
              </dd>
              <dt className="text-muted-foreground">frida-server</dt>
              <dd>
                <Flag
                  value={info.frida_server_running}
                  on={t("running")}
                  off={t("not running — start it (root) or embed frida-gadget")}
                />
              </dd>
              <dt className="text-muted-foreground">APK</dt>
              <dd className="flex min-w-0 items-center gap-1 sm:col-span-3">
                <span className="truncate font-mono" title={apkPath}>
                  {apkPath ?? "—"}
                </span>
                {apkPath && <CopyButton value={apkPath} />}
              </dd>
            </dl>
            {commands.length > 0 && (
              <div className="mt-2.5 flex flex-col gap-1">
                {commands.map((c) => (
                  <div key={c.label} className="flex min-w-0 items-center gap-2 text-[11px]">
                    <span className="text-muted-foreground w-32 shrink-0 truncate">{c.label}</span>
                    <code
                      className="bg-muted text-foreground min-w-0 flex-1 truncate rounded px-1.5 py-0.5 font-mono"
                      title={c.cmd}
                    >
                      {c.cmd}
                    </code>
                    <CopyButton value={c.cmd} />
                  </div>
                ))}
              </div>
            )}
          </>
        )
      )}
    </div>
  );
}

function Flag({ value, on, off }: { value?: boolean; on: string; off: string }) {
  if (value === undefined) return <span className="text-muted-foreground">{t("unknown")}</span>;
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1",
        value ? "text-emerald-700 dark:text-emerald-400" : "text-amber-700 dark:text-amber-400",
      )}
    >
      <span className={cn("size-1.5 rounded-full", value ? "bg-emerald-500" : "bg-amber-500")} />
      {value ? on : off}
    </span>
  );
}

function CopyButton({ value }: { value: string }) {
  const [copied, setCopied] = React.useState(false);
  return (
    <Button
      size="icon-xs"
      variant="ghost"
      className="shrink-0"
      aria-label={t("Copy")}
      title={t("Copy")}
      onClick={() => {
        void copyText(value).then((ok) => {
          if (!ok) return;
          setCopied(true);
          setTimeout(() => setCopied(false), 1200);
        });
      }}
    >
      {copied ? <CheckIcon className="text-emerald-600 dark:text-emerald-400" /> : <CopyIcon />}
    </Button>
  );
}
