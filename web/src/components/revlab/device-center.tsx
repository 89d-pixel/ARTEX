"use client";

import * as React from "react";

import {
  AlertTriangleIcon,
  CableIcon,
  CheckIcon,
  CircleStopIcon,
  CopyIcon,
  CpuIcon,
  HandIcon,
  InfoIcon,
  LaptopIcon,
  Loader2Icon,
  MonitorPlayIcon,
  MonitorSmartphoneIcon,
  NetworkIcon,
  PackageIcon,
  PackageSearchIcon,
  PlayIcon,
  PlugZapIcon,
  RefreshCwIcon,
  SearchIcon,
  ServerIcon,
  SmartphoneIcon,
  SyringeIcon,
  UnplugIcon,
  UploadIcon,
  UsbIcon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { t } from "@/i18n";
import { MOCK } from "@/lib/mock/enabled";
import { cn, copyText } from "@/lib/utils";

import {
  connectADBDevice,
  disconnectADBDevice,
  emulatorAction,
  ensureDeviceFrida,
  installSampleOnDevice,
  isMissingRouteError,
  listEmulatorsWithErrors,
  sampleRelPath,
  setDeviceProxy,
} from "./api";
import { type DeviceAppLaunch, DeviceAppPicker } from "./device-app-picker";
import {
  controlHolder,
  deviceKey,
  deviceProxyEnabled,
  hostOsLabel,
  installableTargets,
  isIOSDevice,
  isPhysicalDevice,
  kindMeta,
  present,
  targetLabel,
} from "./device-meta";
import type {
  RevlabDevice,
  RevlabEmulator,
  RevlabEmulatorAction,
  RevlabEmulatorHostError,
  RevlabEmulatorState,
  RevlabHost,
  RevlabTarget,
} from "./types";

// Device Center: the "what can I drive right now" view.
//   1. Online devices (adb / usbmuxd sees them) with one-click screen, install, proxy.
//      Devices the hosts list as offline sit below in a grey list, with `adb disconnect` for TCP links.
//   2. Emulator instances found on disk by each host but not booted, with start/stop.
// Everything is keyed by host_id + device id because two hosts can both expose
// "emulator-5554".

type DeviceFilter = "all" | "android" | "ios" | "physical" | "emulator";

const FILTERS: Array<{ id: DeviceFilter; label: string }> = [
  { id: "all", label: "All" },
  { id: "android", label: "Android" },
  { id: "ios", label: "iOS" },
  { id: "physical", label: "Physical" },
  { id: "emulator", label: "Emulator" },
];

// A booting AVD takes 20-60 s before adb reports it; poll fast meanwhile, then give up
// and let the regular page refresh take over.
const TRANSITION_POLL_MS = 3_000;
const TRANSITION_TIMEOUT_MS = 90_000;
// hostd pushes adb state on its own cadence, so the refresh fired right after a start /
// stop / disconnect often still sees the old state; one more pass this much later catches it.
const FOLLOW_UP_REFRESH_MS = 1_500;

// host:port, IPv4 / hostname / [IPv6]; adb itself accepts nothing else for `connect`.
const ADB_ADDRESS_RE = /^(\[[0-9a-fA-F:.]+\]|[A-Za-z0-9][A-Za-z0-9.-]*):(\d{1,5})$/;

// Ports the common Android emulators expose for `adb connect` on the host itself.
const ADB_PRESETS: Array<{ label: string; address: string }> = [
  { label: "MuMu 12", address: "127.0.0.1:16384" },
  { label: "MuMu 6", address: "127.0.0.1:7555" },
  { label: "LDPlayer", address: "127.0.0.1:5555" },
  { label: "Nox", address: "127.0.0.1:62001" },
  { label: "BlueStacks", address: "127.0.0.1:5555" },
];

export function validateADBAddress(raw: string): string | null {
  const value = raw.trim();
  if (!value) return t("Enter an address such as 192.168.1.23:5555");
  const m = ADB_ADDRESS_RE.exec(value);
  if (!m) return t("Use ip:port, e.g. 192.168.1.23:5555 or 127.0.0.1:16384");
  const port = Number(m[2]);
  if (port < 1 || port > 65535) return t("Port must be between 1 and 65535");
  return null;
}

function errText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

const isMissingRoute = isMissingRouteError;

/**
 * The ip:port serial `adb disconnect` accepts, or undefined for links it cannot drop:
 * "emulator-5554" (console-attached AVD), USB serials and iOS (usbmuxd) devices.
 */
function tcpAdbAddress(d: RevlabDevice): string | undefined {
  if (isIOSDevice(d)) return undefined;
  for (const candidate of [present(d.adb_addr), present(d.id)]) {
    if (candidate && !candidate.startsWith("emulator-") && ADB_ADDRESS_RE.test(candidate)) return candidate;
  }
  return undefined;
}

function hostHasAdb(host: RevlabHost | undefined): boolean {
  return (host?.tools ?? []).some((tool) => tool.toLowerCase() === "adb");
}

function matchesFilter(d: Pick<RevlabDevice, "kind" | "platform">, filter: DeviceFilter): boolean {
  switch (filter) {
    case "all":
      return true;
    case "android":
      return !isIOSDevice(d);
    case "ios":
      return isIOSDevice(d);
    case "physical":
      return isPhysicalDevice(d);
    case "emulator":
      return !isPhysicalDevice(d);
  }
}

function matchesSearch(haystack: Array<string | undefined>, q: string): boolean {
  if (!q) return true;
  const needle = q.toLowerCase();
  return haystack.some((s) => s?.toLowerCase().includes(needle));
}

// ---------- Launchable emulator rows ----------

interface LaunchableRow {
  key: string;
  host_id: string;
  host_name?: string;
  host_os?: string;
  kind: RevlabEmulator["kind"];
  /** Identifier sent to /emulators/action. */
  name: string;
  label: string;
  abi?: string;
  api_level?: number;
  adb_addr?: string;
  state: RevlabEmulatorState;
  /** Start/stop cannot work: the host is offline or lacks the emulator CLI. */
  disabledReason?: string;
  error?: string;
}

const KNOWN_STATES = new Set<string>(["running", "stopped", "starting", "stopping", "unknown"]);

function emulatorState(e: RevlabEmulator): RevlabEmulatorState {
  // A newer hostd may report states this UI does not know; "unknown" keeps the row renderable.
  if (e.state) return KNOWN_STATES.has(e.state) ? e.state : "unknown";
  if (e.running === true) return "running";
  if (e.running === false) return "stopped";
  return "unknown";
}

// /emulators is the source of truth. Hosts that predate it still report booted-then-
// stopped emulators as offline devices in their heartbeat, so those are folded in too:
// the operator sees them and gets a clear error if the server cannot start them.
function buildLaunchableRows(
  emulators: RevlabEmulator[],
  devices: RevlabDevice[],
  hosts: RevlabHost[],
): LaunchableRow[] {
  const hostById = new Map(hosts.map((h) => [h.id, h]));
  const hostOnline = (id: string) => hostById.get(id)?.online === true;
  const onlineByHost = new Map<string, RevlabDevice[]>();
  for (const d of devices) {
    if (d.online !== true || !d.host_id) continue;
    const list = onlineByHost.get(d.host_id) ?? [];
    list.push(d);
    onlineByHost.set(d.host_id, list);
  }
  const rows = new Map<string, LaunchableRow>();
  for (const e of emulators) {
    const host = hostById.get(e.host_id);
    const online = onlineByHost.get(e.host_id) ?? [];
    // Hosts that only report "running" via adb: treat a matching online device as running.
    const booted = online.some(
      (d) =>
        (!!e.device_id && d.id === e.device_id) ||
        (!!e.adb_addr && d.adb_addr === e.adb_addr) ||
        (d.kind === e.kind && d.name === (present(e.display_name) ?? e.name)),
    );
    let state = emulatorState(e);
    if (booted && state !== "stopping") state = "running";
    const key = `${e.host_id}/${e.kind}/${e.name}`;
    let disabledReason: string | undefined;
    if (host && !host.online) disabledReason = t("Host is offline");
    else if (e.controllable === false) {
      // controllable=false only means no emulator CLI claimed this instance. When the host has
      // adb, or adb already sees it booted, it is an externally started instance (e.g. MuMu
      // launched by hand), not a missing-adb problem; blaming adb sent operators hunting for
      // an install that was already there.
      const externalAdb = hostHasAdb(host) || (state === "running" && !!e.device_id);
      disabledReason = externalAdb
        ? t("Unmanaged / external ADB instance; operate or disconnect it under Online devices above.")
        : t("The host cannot drive this emulator (CLI or adb not found)");
    }
    rows.set(key, {
      key,
      host_id: e.host_id,
      host_name: e.host_name ?? host?.name,
      host_os: e.host_os ?? host?.os,
      kind: e.kind,
      name: e.name,
      label: present(e.display_name) ?? e.name,
      abi: e.abi,
      api_level: e.api_level,
      adb_addr: e.adb_addr,
      state,
      disabledReason,
      error: e.error,
    });
  }
  for (const d of devices) {
    // An offline host's devices are all "offline" too, but they cannot be started from
    // here; listing them as launchable would only produce failing Start clicks.
    if (d.online === true || isPhysicalDevice(d) || !d.host_id || !hostOnline(d.host_id)) continue;
    const key = `${d.host_id}/${d.kind}/${d.name}`;
    const dup = [...rows.values()].some(
      (r) => r.host_id === d.host_id && r.kind === d.kind && (r.name === d.name || r.label === d.name),
    );
    if (dup) continue;
    rows.set(key, {
      key,
      host_id: d.host_id,
      host_name: d.host_name,
      host_os: d.host_os,
      kind: d.kind,
      name: d.name,
      label: d.name,
      abi: d.abi,
      adb_addr: d.adb_addr,
      state: "stopped",
    });
  }
  const order: Record<RevlabEmulatorState, number> = { starting: 0, stopping: 1, stopped: 2, unknown: 3, running: 4 };
  return [...rows.values()].sort(
    (a, b) =>
      (order[a.state] ?? 3) - (order[b.state] ?? 3) ||
      (a.host_name ?? a.host_id).localeCompare(b.host_name ?? b.host_id) ||
      a.label.localeCompare(b.label),
  );
}

// ---------- Component ----------

interface DeviceCenterProps {
  devices: RevlabDevice[];
  hosts: RevlabHost[];
  targets: RevlabTarget[];
  loading?: boolean;
  refreshing?: boolean;
  proxyAddr?: string;
  /** Reload devices / hosts in the parent (the page owns that polling). */
  onRefresh?: () => void | Promise<void>;
  /** Switch to the Live Screen tab with this device selected. */
  onOpenScreen?: (device: RevlabDevice) => void;
  /** Patch a device in the parent list (e.g. after toggling its proxy). */
  onDeviceUpdated?: (device: RevlabDevice) => void;
  onRequestUpload?: () => void;
  onShowQuickStart?: () => void;
  /** An APK pulled from a device's app picker; the parent adds it to the sample list. */
  onSamplePulled?: (target: RevlabTarget) => void;
  /** An app launched from the picker; defaults to opening that device's Live Screen. */
  onAppLaunched?: (launch: DeviceAppLaunch) => void;
  className?: string;
}

export function DeviceCenter({
  devices,
  hosts,
  targets,
  loading = false,
  refreshing = false,
  proxyAddr = ":8788",
  onRefresh,
  onOpenScreen,
  onDeviceUpdated,
  onRequestUpload,
  onShowQuickStart,
  onSamplePulled,
  onAppLaunched,
  className,
}: DeviceCenterProps) {
  const [filter, setFilter] = React.useState<DeviceFilter>("all");
  const [query, setQuery] = React.useState("");
  const [emulators, setEmulators] = React.useState<RevlabEmulator[]>([]);
  const [emuLoading, setEmuLoading] = React.useState(true);
  const [emuError, setEmuError] = React.useState<string | null>(null);
  // Per-host failures from the fan-out (host unreachable, list truncated); others still list.
  const [emuHostErrors, setEmuHostErrors] = React.useState<RevlabEmulatorHostError[]>([]);
  const [emuUnsupported, setEmuUnsupported] = React.useState(false);
  // Optimistic state while a start/stop is in flight, keyed by LaunchableRow.key.
  const [transitions, setTransitions] = React.useState<Record<string, { state: RevlabEmulatorState; since: number }>>(
    {},
  );
  const [connectOpen, setConnectOpen] = React.useState(false);
  // deviceKey()s with an `adb disconnect` in flight.
  const [disconnecting, setDisconnecting] = React.useState<Record<string, boolean>>({});
  // deviceKey() of the card whose "Pick APK to debug" dialog is open.
  const [pickerKey, setPickerKey] = React.useState<string | null>(null);
  const pickerDevice = pickerKey ? devices.find((d) => deviceKey(d) === pickerKey) : undefined;

  const loadEmulators = React.useCallback(async () => {
    if (MOCK) {
      setEmuLoading(false);
      return;
    }
    try {
      const res = await listEmulatorsWithErrors();
      setEmulators(res.emulators);
      setEmuHostErrors(res.errors);
      setEmuError(null);
      setEmuUnsupported(false);
    } catch (e) {
      if (isMissingRoute(e)) setEmuUnsupported(true);
      else setEmuError(errText(e));
    } finally {
      setEmuLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void loadEmulators();
  }, [loadEmulators]);

  const refreshAll = React.useCallback(async () => {
    await Promise.all([loadEmulators(), onRefresh?.()]);
  }, [loadEmulators, onRefresh]);

  // The delayed pass must use the newest refreshAll: the parent may hand down a new onRefresh
  // between the click and the timer firing.
  const refreshAllRef = React.useRef(refreshAll);
  React.useEffect(() => {
    refreshAllRef.current = refreshAll;
  }, [refreshAll]);
  const followUpTimerRef = React.useRef<ReturnType<typeof setTimeout> | null>(null);
  React.useEffect(
    () => () => {
      if (followUpTimerRef.current) clearTimeout(followUpTimerRef.current);
    },
    [],
  );

  // Refresh now, then once more after FOLLOW_UP_REFRESH_MS. Back-to-back actions restart the
  // timer instead of stacking extra refreshes.
  const refreshNowAndSoon = React.useCallback(() => {
    void refreshAllRef.current();
    if (followUpTimerRef.current) clearTimeout(followUpTimerRef.current);
    followUpTimerRef.current = setTimeout(() => {
      followUpTimerRef.current = null;
      void refreshAllRef.current();
    }, FOLLOW_UP_REFRESH_MS);
  }, []);

  const pendingTransitions = Object.keys(transitions).length > 0;
  React.useEffect(() => {
    if (!pendingTransitions) return;
    const id = setInterval(() => void refreshAll(), TRANSITION_POLL_MS);
    return () => clearInterval(id);
  }, [pendingTransitions, refreshAll]);

  const rawRows = React.useMemo(() => buildLaunchableRows(emulators, devices, hosts), [emulators, devices, hosts]);

  // Drop an optimistic transition once the server agrees, or after the timeout.
  React.useEffect(() => {
    setTransitions((prev) => {
      const now = Date.now();
      let changed = false;
      const next = { ...prev };
      for (const [key, tr] of Object.entries(prev)) {
        const row = rawRows.find((r) => r.key === key);
        const settled =
          // A row folded from an offline heartbeat device disappears once it boots.
          (tr.state === "starting" && (row?.state === "running" || !row)) ||
          (tr.state === "stopping" && (row?.state === "stopped" || !row));
        if (settled || now - tr.since > TRANSITION_TIMEOUT_MS) {
          delete next[key];
          changed = true;
        }
      }
      return changed ? next : prev;
    });
  }, [rawRows]);

  const rows = rawRows.map((r) => (transitions[r.key] ? { ...r, state: transitions[r.key].state } : r));

  const q = query.trim();
  // Strict === true: anything else (false, missing, a stale heartbeat entry) must not be
  // counted or rendered as drivable.
  const onlineDevices = devices.filter(
    (d) =>
      d.online === true &&
      matchesFilter(d, filter) &&
      matchesSearch([d.name, d.id, d.adb_addr, d.host_name, d.abi, kindMeta(d.kind).label], q),
  );
  const offlineDevices = devices.filter(
    (d) =>
      d.online !== true &&
      matchesFilter(d, filter) &&
      matchesSearch([d.name, d.id, d.adb_addr, d.host_name, kindMeta(d.kind).label], q),
  );
  const launchable = rows.filter(
    (r) =>
      matchesFilter({ kind: r.kind, platform: r.kind === "corellium" ? "ios" : "android" }, filter) &&
      matchesSearch([r.label, r.name, r.host_name, r.abi, r.adb_addr, kindMeta(r.kind).label], q),
  );
  const stoppedCount = rows.filter((r) => r.state === "stopped" && !r.disabledReason).length;
  const onlineHosts = hosts.filter((h) => h.online);

  const runEmulatorAction = async (row: LaunchableRow, action: RevlabEmulatorAction) => {
    setTransitions((prev) => ({
      ...prev,
      [row.key]: { state: action === "start" ? "starting" : "stopping", since: Date.now() },
    }));
    try {
      const res = await emulatorAction(row.host_id, row.kind, row.name, action);
      toast.success(
        res.message ||
          (action === "start"
            ? t("Starting {name}; it appears under Online devices once adb sees it.", { name: row.label })
            : t("Stopping {name}", { name: row.label })),
      );
      refreshNowAndSoon();
    } catch (e) {
      setTransitions((prev) => {
        const next = { ...prev };
        delete next[row.key];
        return next;
      });
      toast.error(
        isMissingRoute(e)
          ? t("This ARTEX server has no /api/revlab/emulators/action yet; update the server.")
          : t("Could not {action} {name}: {error}", { action, name: row.label, error: errText(e) }),
      );
    }
  };

  const disconnectDevice = async (d: RevlabDevice) => {
    const address = tcpAdbAddress(d);
    if (!address || !d.host_id) return;
    const key = deviceKey(d);
    setDisconnecting((prev) => ({ ...prev, [key]: true }));
    try {
      // 204 from the server leaves res undefined; that is a success.
      const res = await disconnectADBDevice(d.host_id, address);
      if (res?.disconnected === false || res?.ok === false) {
        toast.error(res.message || t("adb could not disconnect {addr}", { addr: address }));
      } else {
        toast.success(res?.message || t("Disconnected {addr}", { addr: address }));
      }
    } catch (e) {
      toast.error(t("Could not disconnect {addr}: {error}", { addr: address, error: errText(e) }));
    } finally {
      setDisconnecting((prev) => {
        const next = { ...prev };
        delete next[key];
        return next;
      });
      // Even a failed disconnect may have raced with the device going away; re-read either way.
      refreshNowAndSoon();
    }
  };

  return (
    <div className={cn("flex flex-col gap-4", className)}>
      {/* Toolbar */}
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative min-w-56 flex-1 sm:max-w-80">
          <SearchIcon className="text-muted-foreground pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2" />
          <Input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t("Search name, ADB address, host, ABI…")}
            className="h-8 pr-7 pl-8 text-xs"
            aria-label={t("Search devices")}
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
        <fieldset className="bg-muted inline-flex min-w-0 rounded-lg p-0.5" aria-label={t("Device filter")}>
          {FILTERS.map((f) => (
            <button
              key={f.id}
              type="button"
              aria-pressed={filter === f.id}
              onClick={() => setFilter(f.id)}
              className={cn(
                "rounded-md px-2.5 py-1 text-xs font-medium transition-colors",
                filter === f.id ? "bg-background shadow-sm" : "text-muted-foreground hover:text-foreground",
              )}
            >
              {t(f.label)}
            </button>
          ))}
        </fieldset>
        <div className="ml-auto flex items-center gap-2">
          <Button size="sm" variant="outline" className="h-8" disabled={refreshing} onClick={() => void refreshAll()}>
            <RefreshCwIcon className={cn(refreshing && "animate-spin")} />
            {t("Refresh")}
          </Button>
          <Button size="sm" className="h-8" onClick={() => setConnectOpen(true)}>
            <PlugZapIcon />
            {t("Connect remote ADB")}
          </Button>
        </div>
      </div>

      {/* Section 1: online devices */}
      <section className="flex flex-col gap-2">
        <SectionHeader
          icon={SmartphoneIcon}
          title={t("Online devices")}
          hint={t("Connected and reachable through adb / usbmuxd")}
          count={onlineDevices.length}
          busy={loading}
        />
        {onlineDevices.length > 0 ? (
          <div className="grid gap-3 md:grid-cols-2 2xl:grid-cols-3">
            {onlineDevices.map((d) => (
              <OnlineDeviceCard
                key={deviceKey(d)}
                device={d}
                targets={targets}
                proxyAddr={proxyAddr}
                onOpenScreen={onOpenScreen}
                onDeviceUpdated={onDeviceUpdated}
                onRequestUpload={onRequestUpload}
                onPickApp={(dev) => setPickerKey(deviceKey(dev))}
                disconnecting={!!disconnecting[deviceKey(d)]}
                onDisconnect={(dev) => void disconnectDevice(dev)}
              />
            ))}
          </div>
        ) : (
          <EmptyOnline
            loading={loading}
            filtered={filter !== "all" || q !== ""}
            hasHosts={onlineHosts.length > 0}
            stoppedCount={stoppedCount}
            onConnect={() => setConnectOpen(true)}
            onShowQuickStart={onShowQuickStart}
          />
        )}
        {offlineDevices.length > 0 && (
          <OfflineDeviceList
            devices={offlineDevices}
            disconnecting={disconnecting}
            onDisconnect={(dev) => void disconnectDevice(dev)}
          />
        )}
      </section>

      {/* Section 2: launchable emulators */}
      {filter !== "physical" && (
        <section className="flex flex-col gap-2">
          <SectionHeader
            icon={MonitorSmartphoneIcon}
            title={t("Launchable emulators")}
            hint={t("Instances found on host disks (AVD / MuMu / LDPlayer / redroid); boot or shut them down here")}
            count={launchable.length}
            busy={emuLoading}
          />
          {emuUnsupported && (
            <Notice tone="info">
              {t(
                "This ARTEX server does not expose /api/revlab/emulators yet, so only emulators that hosts reported as offline are listed. Update the server to scan and start AVD / MuMu / LDPlayer / redroid instances.",
              )}
            </Notice>
          )}
          {emuError && <Notice tone="error">{t("Emulator scan failed: {error}", { error: emuError })}</Notice>}
          {emuHostErrors.length > 0 && (
            <Notice tone="error">
              <span className="flex flex-col gap-0.5">
                {emuHostErrors.map((e) => (
                  <span key={`${e.host_id}:${e.error}`}>
                    <span className="font-semibold">{present(e.host_name) ?? e.host_id}</span>: {e.error}
                  </span>
                ))}
              </span>
            </Notice>
          )}
          {launchable.length > 0 ? (
            <div className="grid gap-2 md:grid-cols-2 2xl:grid-cols-3">
              {launchable.map((row) => (
                <EmulatorRow key={row.key} row={row} onAction={(a) => void runEmulatorAction(row, a)} />
              ))}
            </div>
          ) : (
            !emuLoading && (
              <p className="text-muted-foreground rounded-xl border border-dashed px-4 py-6 text-center text-xs">
                {emptyEmulatorHint(q !== "" || filter !== "all", onlineHosts.length > 0)}
              </p>
            )
          )}
        </section>
      )}

      <Dialog open={pickerKey !== null} onOpenChange={(open) => !open && setPickerKey(null)}>
        <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-3xl">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <PackageSearchIcon className="size-4" />
              {pickerDevice ? t("Pick an app on {device}", { device: pickerDevice.name }) : t("Pick an installed app")}
            </DialogTitle>
            <DialogDescription>
              {t("Pull its APK for static analysis, or launch it for debugging and watch it on the Live Screen.")}
            </DialogDescription>
          </DialogHeader>
          {pickerKey && (
            <DeviceAppPicker
              devices={devices}
              initialDeviceKey={pickerKey}
              onRefreshDevices={onRefresh}
              listClassName="max-h-[min(55vh,520px)]"
              onPulled={(target) => {
                setPickerKey(null);
                onSamplePulled?.(target);
              }}
              onLaunched={(launch) => {
                setPickerKey(null);
                if (onAppLaunched) onAppLaunched(launch);
                else onOpenScreen?.(launch.device);
              }}
            />
          )}
        </DialogContent>
      </Dialog>

      <ConnectADBDialog
        open={connectOpen}
        onOpenChange={setConnectOpen}
        hosts={hosts}
        onConnected={refreshNowAndSoon}
        onShowQuickStart={onShowQuickStart}
      />
    </div>
  );
}

// ---------- Pieces ----------

function emptyEmulatorHint(filtered: boolean, hasHosts: boolean): string {
  if (filtered) return t("No emulator matches the current filter.");
  if (!hasHosts) return t("Emulators are discovered by revlab-hostd; start one on a macOS / Windows host first.");
  return t(
    "No emulator profiles found. Create an AVD (avdmanager create avd …) or install MuMu / LDPlayer on a host, then refresh.",
  );
}

function emptyOnlineHint(hasHosts: boolean, stoppedCount: number): string {
  if (!hasHosts) return t("Devices are reported by revlab-hostd. Start it on the machine that runs your emulators.");
  if (stoppedCount > 0) {
    return t("Start one of the {n} emulators below, plug in a USB phone, or connect a device over ADB.", {
      n: stoppedCount,
    });
  }
  return t("Plug in a USB phone with USB debugging on, or connect an emulator / LAN phone over ADB.");
}

// adb cannot set an iOS proxy, so the button explains the manual step instead.
function proxyButtonTitle(ios: boolean, proxyOn: boolean, proxyAddr: string): string {
  if (ios) return t("iOS: set the Wi-Fi HTTP proxy to {addr} on the device manually", { addr: proxyAddr });
  if (proxyOn) return t("Remove the HTTP proxy from this device");
  return t("Route this device's HTTP(S) through the {addr} recording proxy", { addr: proxyAddr });
}

function SectionHeader({
  icon: Icon,
  title,
  hint,
  count,
  busy,
}: {
  icon: React.ComponentType<{ className?: string }>;
  title: string;
  hint: string;
  count: number;
  busy?: boolean;
}) {
  return (
    <div className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
      <h2 className="flex items-center gap-1.5 text-sm font-semibold">
        <Icon className="size-4" />
        {title}
        <Badge variant="secondary" className="h-4 px-1.5 text-[10px] tabular-nums">
          {count}
        </Badge>
        {busy && <Loader2Icon className="text-muted-foreground size-3.5 animate-spin" />}
      </h2>
      <span className="text-muted-foreground text-xs">{hint}</span>
    </div>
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
        <AlertTriangleIcon className="mt-0.5 size-3.5 shrink-0" />
      ) : (
        <InfoIcon className="mt-0.5 size-3.5 shrink-0" />
      )}
      <span>{children}</span>
    </div>
  );
}

function KindBadge({ kind }: { kind: string }) {
  const meta = kindMeta(kind);
  return (
    <Badge className={cn("h-5 border-transparent px-1.5 text-[10.5px] font-semibold", meta.className)}>
      {meta.physical ? <UsbIcon className="size-3" /> : <MonitorSmartphoneIcon className="size-3" />}
      {meta.label}
    </Badge>
  );
}

const HOLDER_META = {
  idle: { label: "Idle", className: "text-muted-foreground", icon: CheckIcon },
  agent: { label: "Agent", className: "text-sky-700 dark:text-sky-300", icon: CpuIcon },
  operator: { label: "Operator", className: "text-amber-700 dark:text-amber-300", icon: HandIcon },
} as const;

function OnlineDeviceCard({
  device: d,
  targets,
  proxyAddr,
  onOpenScreen,
  onDeviceUpdated,
  onRequestUpload,
  onPickApp,
  disconnecting = false,
  onDisconnect,
}: {
  device: RevlabDevice;
  targets: RevlabTarget[];
  proxyAddr: string;
  onOpenScreen?: (device: RevlabDevice) => void;
  onDeviceUpdated?: (device: RevlabDevice) => void;
  onRequestUpload?: () => void;
  /** Android only: open the installed-app picker for this device. */
  onPickApp?: (device: RevlabDevice) => void;
  disconnecting?: boolean;
  /** Only offered for TCP (ip:port) adb links; see tcpAdbAddress(). */
  onDisconnect?: (device: RevlabDevice) => void;
}) {
  const [busy, setBusy] = React.useState<"proxy" | "install" | "frida" | null>(null);
  const [installOpen, setInstallOpen] = React.useState(false);
  const installable = React.useMemo(() => installableTargets(targets, d), [targets, d]);
  const [targetId, setTargetId] = React.useState<string | undefined>(installable[0]?.id);
  const ios = isIOSDevice(d);
  const proxyOn = deviceProxyEnabled(d);
  const holder = controlHolder(d);
  const holderMeta = HOLDER_META[holder] ?? HOLDER_META.idle;
  const HolderIcon = holderMeta.icon;
  const hostId = d.host_id ?? "";
  const tcpAddr = hostId ? tcpAdbAddress(d) : undefined;

  // A newly uploaded sample should become the default without clobbering a choice.
  React.useEffect(() => {
    if (!targetId || !installable.some((x) => x.id === targetId)) setTargetId(installable[0]?.id);
  }, [installable, targetId]);

  const toggleProxy = async () => {
    setBusy("proxy");
    try {
      const res = await setDeviceProxy(hostId, d.id, !proxyOn);
      onDeviceUpdated?.({ ...d, proxy_enabled: res.proxy_enabled });
      toast.success(
        res.message ||
          (res.proxy_enabled
            ? t("{name} now routes HTTP(S) through {addr}", { name: d.name, addr: res.proxy_addr || proxyAddr })
            : t("Proxy removed from {name}", { name: d.name })),
      );
      if (res.proxy_enabled && res.ca_installed === false) {
        toast.warning(t("Proxy is set but the CA is not trusted on the device yet; HTTPS will fail until it is."));
      }
    } catch (e) {
      toast.error(t("Proxy change failed: {error}", { error: errText(e) }));
    } finally {
      setBusy(null);
    }
  };

  const ensureFrida = async () => {
    setBusy("frida");
    try {
      const res = await ensureDeviceFrida(d.id, d.host_id);
      const pid = res.pid ?? "?";
      // Version/ABI are raw facts, not prose; surfacing them catches the classic
      // host-frida vs frida-server version mismatch before a hook silently fails.
      const description = [res.host_frida_version && `frida ${res.host_frida_version}`, res.device_abi]
        .filter(Boolean)
        .join(" · ");
      if (!res.ok || !res.running) {
        toast.error(res.message || t("frida-server is still not running on {device}", { device: d.name }));
      } else if (res.started) {
        toast.success(t("Started frida-server on {device} (PID {pid})", { device: d.name, pid }), {
          description: description || undefined,
        });
      } else {
        toast.success(t("frida-server is already running on {device} (PID {pid})", { device: d.name, pid }), {
          description: description || undefined,
        });
      }
    } catch (e) {
      toast.error(
        isMissingRoute(e)
          ? t("This ARTEX server has no /devices/{id}/frida/ensure yet; update the server.")
          : t("Could not start frida-server: {error}", { error: errText(e) }),
      );
    } finally {
      setBusy(null);
    }
  };

  const install = async () => {
    const target = installable.find((x) => x.id === targetId);
    if (!target) return;
    const rel = sampleRelPath(target);
    if (!rel) {
      toast.error(t("This sample has no stored file name; re-upload it."));
      return;
    }
    setBusy("install");
    try {
      const res = await installSampleOnDevice(hostId, d.id, target.task_id, rel);
      toast.success(
        res.message ||
          t("Installed {sample} on {device}{pkg}", {
            sample: targetLabel(target),
            device: d.name,
            pkg: res.package ? ` (${res.package})` : "",
          }),
      );
      setInstallOpen(false);
    } catch (e) {
      toast.error(
        isMissingRoute(e)
          ? t("This ARTEX server has no /devices/{id}/install yet; update the server.")
          : t("Install failed: {error}", { error: errText(e) }),
      );
    } finally {
      setBusy(null);
    }
  };

  return (
    <article className="bg-card flex flex-col gap-3 rounded-xl border p-3.5 shadow-xs">
      <header className="flex items-start gap-2.5">
        <span className="bg-muted relative flex size-9 shrink-0 items-center justify-center rounded-lg">
          <SmartphoneIcon className="size-4.5" />
          <span className="border-card absolute -right-0.5 -bottom-0.5 size-2.5 rounded-full border-2 bg-emerald-500" />
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-1.5">
            <h3 className="truncate text-sm font-semibold" title={d.name}>
              {d.name}
            </h3>
            <KindBadge kind={d.kind} />
          </div>
          <p className="text-muted-foreground truncate font-mono text-[11px]" title={d.id}>
            {d.id}
          </p>
        </div>
        <span className={cn("flex shrink-0 items-center gap-1 text-[11px] font-medium", holderMeta.className)}>
          <HolderIcon className="size-3.5" />
          {t(holderMeta.label)}
        </span>
      </header>

      {d.control?.reason && (
        <div className="flex items-start gap-1.5 rounded-md bg-amber-500/10 px-2 py-1.5 text-[11.5px] text-amber-800 dark:text-amber-300">
          <HandIcon className="mt-0.5 size-3.5 shrink-0" />
          <span>{t("Agent is waiting for a human: {reason}", { reason: d.control.reason })}</span>
        </div>
      )}

      <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-1 text-xs">
        <dt className="text-muted-foreground">{t("ABI")}</dt>
        <dd className="truncate font-mono">{present(d.abi) ?? "—"}</dd>
        <dt className="text-muted-foreground">{t("ADB")}</dt>
        <dd className="flex min-w-0 items-center gap-1">
          <span className="truncate font-mono">{present(d.adb_addr) ?? (ios ? "usbmuxd" : "—")}</span>
          {d.adb_addr && <CopyInline value={d.adb_addr} />}
        </dd>
        <dt className="text-muted-foreground">{t("Host")}</dt>
        <dd className="flex min-w-0 items-center gap-1 truncate">
          <LaptopIcon className="text-muted-foreground size-3 shrink-0" />
          <span className="truncate">{d.host_name ?? d.host_id ?? t("unknown host")}</span>
          <span className="text-muted-foreground shrink-0">· {hostOsLabel(d.host_os)}</span>
        </dd>
        <dt className="text-muted-foreground">{t("Proxy")}</dt>
        <dd className="flex items-center gap-1">
          <span className={cn("size-1.5 rounded-full", proxyOn ? "bg-emerald-500" : "bg-neutral-400")} />
          {proxyOn ? (
            <span className="font-mono">{present(d.control?.proxy_addr) ?? proxyAddr}</span>
          ) : (
            <span className="text-muted-foreground">
              {ios
                ? t("Set the Wi-Fi HTTP proxy to {addr} on the device", { addr: proxyAddr })
                : t("Direct (not recorded)")}
            </span>
          )}
        </dd>
      </dl>

      {!ios && onPickApp && (
        <Button
          className="mt-auto h-8 w-full justify-center"
          onClick={() => onPickApp(d)}
          title={t("List installed apps, pull an APK or launch one for debugging")}
        >
          <PackageSearchIcon />
          {t("Pick APK to debug")}
        </Button>
      )}

      <div className={cn("flex flex-wrap gap-1.5", (ios || !onPickApp) && "mt-auto")}>
        <Button
          size="sm"
          variant={!ios && onPickApp ? "outline" : "default"}
          className="h-7"
          onClick={() => onOpenScreen?.(d)}
        >
          <MonitorPlayIcon />
          {t("Open screen")}
        </Button>
        <Button
          size="sm"
          variant={installOpen ? "secondary" : "outline"}
          className="h-7"
          aria-expanded={installOpen}
          onClick={() => setInstallOpen((v) => !v)}
        >
          <PackageIcon />
          {ios ? t("Install IPA") : t("Install APK")}
        </Button>
        <Button
          size="sm"
          variant={proxyOn ? "secondary" : "outline"}
          className="h-7"
          disabled={busy === "proxy" || ios}
          title={proxyButtonTitle(ios, proxyOn, proxyAddr)}
          onClick={() => void toggleProxy()}
        >
          {busy === "proxy" ? <Loader2Icon className="animate-spin" /> : <NetworkIcon />}
          {proxyOn ? t("Disable proxy") : t("Set {addr} proxy", { addr: proxyAddr })}
        </Button>
        {!ios && (
          <Button
            size="sm"
            variant="outline"
            className="h-7"
            disabled={busy === "frida"}
            title={t("Push frida-server if missing and start it; does nothing when it is already running")}
            onClick={() => void ensureFrida()}
          >
            {busy === "frida" ? <Loader2Icon className="animate-spin" /> : <SyringeIcon />}
            {t("Start Frida")}
          </Button>
        )}
        {tcpAddr && onDisconnect && (
          <Button
            size="sm"
            variant="ghost"
            className="text-muted-foreground h-7"
            disabled={disconnecting}
            title={t("Run adb disconnect {addr} on {host}", { addr: tcpAddr, host: d.host_name ?? hostId })}
            onClick={() => onDisconnect(d)}
          >
            {disconnecting ? <Loader2Icon className="animate-spin" /> : <UnplugIcon />}
            {t("Disconnect")}
          </Button>
        )}
      </div>

      {installOpen && (
        <div className="bg-muted/40 flex flex-col gap-2 rounded-lg border p-2.5">
          {installable.length > 0 ? (
            <div className="flex items-center gap-2">
              <Select value={targetId ?? ""} onValueChange={(v) => v && setTargetId(v)}>
                <SelectTrigger className="h-7 min-w-0 flex-1 text-xs">
                  <SelectValue placeholder={t("Choose a sample")} />
                </SelectTrigger>
                <SelectContent>
                  {installable.map((x) => (
                    <SelectItem key={x.id} value={x.id} className="text-xs">
                      <span className="font-mono">{targetLabel(x)}</span>
                      <span className="text-muted-foreground ml-2 font-mono">{x.sha256.slice(0, 8)}</span>
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Button
                size="sm"
                className="h-7"
                disabled={!targetId || busy === "install"}
                onClick={() => void install()}
              >
                {busy === "install" ? <Loader2Icon className="animate-spin" /> : <PackageIcon />}
                {t("Install")}
              </Button>
            </div>
          ) : (
            <div className="text-muted-foreground flex flex-wrap items-center justify-between gap-2 text-xs">
              {ios ? t("No IPA uploaded yet.") : t("No APK uploaded yet.")}
              {onRequestUpload && (
                <Button size="xs" variant="outline" onClick={onRequestUpload}>
                  <UploadIcon />
                  {t("Upload sample")}
                </Button>
              )}
            </div>
          )}
        </div>
      )}
    </article>
  );
}

// Devices the hosts still list but adb / usbmuxd cannot reach: unplugged phones, stopped
// emulators, and dead TCP links adb keeps as "offline" until someone disconnects them.
// Kept compact and grey so they never read as drivable.
function OfflineDeviceList({
  devices,
  disconnecting,
  onDisconnect,
}: {
  devices: RevlabDevice[];
  disconnecting: Record<string, boolean>;
  onDisconnect: (device: RevlabDevice) => void;
}) {
  return (
    <div className="bg-muted/30 flex flex-col gap-1.5 rounded-lg border border-dashed px-3 py-2">
      <div className="text-muted-foreground flex items-center gap-1.5 text-xs font-medium">
        <UnplugIcon className="size-3.5" />
        {t("Offline / stale ADB connections")}
        <Badge variant="outline" className="h-4 px-1.5 text-[10px] tabular-nums">
          {devices.length}
        </Badge>
      </div>
      <ul className="flex flex-col gap-1">
        {devices.map((d) => {
          const key = deviceKey(d);
          const tcpAddr = d.host_id ? tcpAdbAddress(d) : undefined;
          const busy = !!disconnecting[key];
          return (
            <li key={key} className="text-muted-foreground flex min-h-6 min-w-0 items-center gap-2 text-xs">
              <span className="size-1.5 shrink-0 rounded-full bg-neutral-400" />
              <span className="truncate font-medium" title={d.name}>
                {d.name}
              </span>
              <Badge variant="outline" className="text-muted-foreground h-4 shrink-0 px-1.5 text-[10px] font-normal">
                {t("Offline")}
              </Badge>
              <span className="shrink-0">{kindMeta(d.kind).label}</span>
              <span className="min-w-0 truncate font-mono" title={tcpAddr ?? present(d.adb_addr) ?? d.id}>
                {tcpAddr ?? present(d.adb_addr) ?? d.id}
              </span>
              <span className="shrink-0">@{d.host_name ?? d.host_id ?? t("unknown host")}</span>
              {tcpAddr && (
                <Button
                  size="xs"
                  variant="outline"
                  className="ml-auto shrink-0"
                  disabled={busy}
                  title={t("Run adb disconnect {addr} on {host}", {
                    addr: tcpAddr,
                    host: d.host_name ?? d.host_id ?? "",
                  })}
                  onClick={() => onDisconnect(d)}
                >
                  {busy ? <Loader2Icon className="animate-spin" /> : <UnplugIcon />}
                  {t("Disconnect ADB")}
                </Button>
              )}
            </li>
          );
        })}
      </ul>
    </div>
  );
}

function CopyInline({ value }: { value: string }) {
  const [copied, setCopied] = React.useState(false);
  return (
    <button
      type="button"
      aria-label={t("Copy {value}", { value })}
      className="text-muted-foreground hover:text-foreground shrink-0"
      onClick={async () => {
        if (await copyText(value)) {
          setCopied(true);
          setTimeout(() => setCopied(false), 1200);
        }
      }}
    >
      {copied ? <CheckIcon className="size-3" /> : <CopyIcon className="size-3" />}
    </button>
  );
}

const STATE_META: Record<RevlabEmulatorState, { label: string; dot: string }> = {
  running: { label: "Running", dot: "bg-emerald-500" },
  stopped: { label: "Stopped", dot: "bg-neutral-400" },
  starting: { label: "Starting…", dot: "bg-amber-500 animate-pulse" },
  stopping: { label: "Stopping…", dot: "bg-amber-500 animate-pulse" },
  unknown: { label: "Unknown", dot: "bg-neutral-300" },
};

function EmulatorRow({ row, onAction }: { row: LaunchableRow; onAction: (a: RevlabEmulatorAction) => void }) {
  const st = STATE_META[row.state] ?? STATE_META.unknown;
  const transitioning = row.state === "starting" || row.state === "stopping";
  const canStop = row.state === "running";
  return (
    <div className="bg-card flex items-center gap-3 rounded-xl border px-3 py-2.5">
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="truncate text-sm font-medium" title={row.name}>
            {row.label}
          </span>
          <KindBadge kind={row.kind} />
        </div>
        <div className="text-muted-foreground mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[11px]">
          <span className="inline-flex items-center gap-1">
            <span className={cn("size-1.5 rounded-full", st.dot)} />
            {t(st.label)}
          </span>
          <span className="inline-flex items-center gap-1">
            <ServerIcon className="size-3" />
            {row.host_name ?? row.host_id}
            {row.host_os ? ` · ${hostOsLabel(row.host_os)}` : ""}
          </span>
          {row.abi && <span className="font-mono">{row.abi}</span>}
          {row.api_level ? <span className="font-mono">API {row.api_level}</span> : null}
          {row.adb_addr && <span className="font-mono">{row.adb_addr}</span>}
        </div>
        {row.error && <p className="mt-0.5 truncate text-[11px] text-red-600 dark:text-red-400">{row.error}</p>}
        {row.disabledReason && (
          <p id={`${row.key}-why`} className="mt-0.5 text-[11px] text-amber-700 dark:text-amber-400">
            {row.disabledReason}
          </p>
        )}
      </div>
      {canStop ? (
        <Button
          size="sm"
          variant="outline"
          className="h-7"
          disabled={!!row.disabledReason}
          aria-describedby={row.disabledReason ? `${row.key}-why` : undefined}
          onClick={() => onAction("stop")}
        >
          <CircleStopIcon />
          {t("Stop")}
        </Button>
      ) : (
        <Button
          size="sm"
          className="h-7"
          disabled={transitioning || !!row.disabledReason}
          aria-describedby={row.disabledReason ? `${row.key}-why` : undefined}
          onClick={() => onAction("start")}
        >
          {transitioning ? <Loader2Icon className="animate-spin" /> : <PlayIcon />}
          {transitioning ? t(st.label) : t("Start")}
        </Button>
      )}
    </div>
  );
}

function EmptyOnline({
  loading,
  filtered,
  hasHosts,
  stoppedCount,
  onConnect,
  onShowQuickStart,
}: {
  loading: boolean;
  filtered: boolean;
  hasHosts: boolean;
  stoppedCount: number;
  onConnect: () => void;
  onShowQuickStart?: () => void;
}) {
  if (loading) {
    return (
      <div className="grid gap-3 md:grid-cols-2 2xl:grid-cols-3">
        {[0, 1].map((i) => (
          <div key={i} className="bg-muted/40 h-44 animate-pulse rounded-xl border" />
        ))}
      </div>
    );
  }
  if (filtered) {
    return (
      <p className="text-muted-foreground rounded-xl border border-dashed px-4 py-6 text-center text-xs">
        {t("No online device matches the current filter.")}
      </p>
    );
  }
  return (
    <div className="flex flex-col items-center gap-3 rounded-xl border border-dashed px-4 py-8 text-center">
      <SmartphoneIcon className="text-muted-foreground size-8 opacity-50" />
      <div className="space-y-1">
        <p className="text-sm font-medium">{t("No device online yet")}</p>
        <p className="text-muted-foreground max-w-md text-xs">{emptyOnlineHint(hasHosts, stoppedCount)}</p>
      </div>
      <div className="flex flex-wrap justify-center gap-2">
        {hasHosts ? (
          <Button size="sm" onClick={onConnect}>
            <CableIcon />
            {t("Connect remote ADB")}
          </Button>
        ) : (
          onShowQuickStart && (
            <Button size="sm" onClick={onShowQuickStart}>
              <ServerIcon />
              {t("How to start a host")}
            </Button>
          )
        )}
      </div>
    </div>
  );
}

// ---------- Connect remote ADB ----------

function ConnectADBDialog({
  open,
  onOpenChange,
  hosts,
  onConnected,
  onShowQuickStart,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  hosts: RevlabHost[];
  onConnected: () => void;
  onShowQuickStart?: () => void;
}) {
  const onlineHosts = hosts.filter((h) => h.online);
  const [hostId, setHostId] = React.useState<string | undefined>();
  const [address, setAddress] = React.useState("");
  const [touched, setTouched] = React.useState(false);
  const [submitting, setSubmitting] = React.useState(false);
  const [serverError, setServerError] = React.useState<string | null>(null);

  // Joined ids keep the effect from re-running on every poll that returns equal hosts.
  const onlineIds = onlineHosts.map((h) => h.id).join("\n");

  React.useEffect(() => {
    if (!open) return;
    setServerError(null);
    setTouched(false);
  }, [open]);

  // Keep the operator's host choice while it stays online; otherwise fall back to the first.
  React.useEffect(() => {
    const ids = onlineIds ? onlineIds.split("\n") : [];
    setHostId((cur) => (cur && ids.includes(cur) ? cur : ids[0]));
  }, [onlineIds]);

  const validation = validateADBAddress(address);
  const showValidation = touched && validation !== null;

  const submit = async (e?: React.FormEvent) => {
    e?.preventDefault();
    setTouched(true);
    if (validation || !hostId) return;
    setSubmitting(true);
    setServerError(null);
    try {
      const res = await connectADBDevice(hostId, address);
      if (res.connected === false || res.ok === false) {
        setServerError(res.message || t("adb could not connect to {addr}", { addr: address.trim() }));
        return;
      }
      toast.success(res.message || t("Connected {addr}", { addr: address.trim() }));
      setAddress("");
      onOpenChange(false);
      onConnected();
    } catch (err) {
      setServerError(
        isMissingRoute(err)
          ? t("This ARTEX server has no /api/revlab/devices/connect yet; update the server.")
          : errText(err),
      );
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <PlugZapIcon className="size-4" />
            {t("Connect remote ADB")}
          </DialogTitle>
          <DialogDescription>
            {t(
              "Runs adb connect on the chosen host. Use it for LAN phones with wireless debugging, or an emulator port that hostd did not auto-detect.",
            )}
          </DialogDescription>
        </DialogHeader>

        {onlineHosts.length === 0 ? (
          <div className="flex flex-col items-start gap-2 text-sm">
            <Notice tone="info">{t("No host is online. adb runs on a revlab-hostd node, so start one first.")}</Notice>
            {onShowQuickStart && (
              <Button
                size="sm"
                variant="outline"
                onClick={() => {
                  onOpenChange(false);
                  onShowQuickStart();
                }}
              >
                <ServerIcon />
                {t("How to start a host")}
              </Button>
            )}
          </div>
        ) : (
          <form id="revlab-adb-connect" className="flex flex-col gap-3" onSubmit={(e) => void submit(e)}>
            <div className="flex flex-col gap-1 text-xs font-medium">
              <label htmlFor="revlab-adb-host">{t("Run on host")}</label>
              <Select value={hostId ?? ""} onValueChange={(v) => v && setHostId(v)}>
                <SelectTrigger id="revlab-adb-host" className="h-8 text-xs">
                  <SelectValue placeholder={t("Choose a host")} />
                </SelectTrigger>
                <SelectContent>
                  {onlineHosts.map((h) => (
                    <SelectItem key={h.id} value={h.id} className="text-xs">
                      {h.name}
                      <span className="text-muted-foreground ml-2">{hostOsLabel(h.os)}</span>
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="flex flex-col gap-1 text-xs font-medium">
              <label htmlFor="revlab-adb-address">{t("Device address")}</label>
              <Input
                id="revlab-adb-address"
                autoFocus
                value={address}
                onChange={(e) => {
                  setAddress(e.target.value);
                  setServerError(null);
                }}
                onBlur={() => setTouched(true)}
                placeholder="192.168.1.23:5555"
                className="h-8 font-mono text-xs"
                aria-invalid={showValidation || undefined}
                inputMode="url"
                spellCheck={false}
              />
              {showValidation && <span className="text-[11px] font-normal text-red-600">{validation}</span>}
            </div>
            <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
              <span className="text-muted-foreground">{t("Common ports:")}</span>
              {ADB_PRESETS.map((p) => (
                <button
                  key={p.label}
                  type="button"
                  onClick={() => {
                    setAddress(p.address);
                    setServerError(null);
                  }}
                  className="hover:bg-muted rounded-md border px-1.5 py-0.5 font-mono"
                  title={p.label}
                >
                  {p.label} <span className="text-muted-foreground">{p.address.split(":")[1]}</span>
                </button>
              ))}
            </div>
            {serverError && <Notice tone="error">{serverError}</Notice>}
          </form>
        )}

        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {t("Cancel")}
          </Button>
          <Button type="submit" form="revlab-adb-connect" disabled={submitting || onlineHosts.length === 0 || !hostId}>
            {submitting ? <Loader2Icon className="animate-spin" /> : <PlugZapIcon />}
            {t("Connect")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
