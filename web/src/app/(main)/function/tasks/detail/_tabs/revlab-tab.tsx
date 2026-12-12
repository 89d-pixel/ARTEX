"use client";

import * as React from "react";

import Link from "next/link";

import {
  ExternalLinkIcon,
  FileUpIcon,
  Loader2Icon,
  MonitorPlayIcon,
  PackageSearchIcon,
  WaypointsIcon,
} from "lucide-react";

import { listDevices, listTargets } from "@/components/revlab/api";
import { CallGraph } from "@/components/revlab/call-graph";
import type { DeviceAppLaunch } from "@/components/revlab/device-app-picker";
import { deviceKey, isAppPickableDevice, kindMeta, targetLabel } from "@/components/revlab/device-meta";
import { DeviceScreen } from "@/components/revlab/device-screen";
import { type SampleSource, SampleSourcePanel } from "@/components/revlab/sample-source";
import type { RevlabDevice, RevlabTarget } from "@/components/revlab/types";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { t } from "@/i18n";
import { MOCK } from "@/lib/mock/enabled";

// Task-scoped RevLab: samples uploaded here are bound to the task (task_id on
// upload and on /revlab/targets), so the agents working this task analyse the
// same binaries the operator sees in the call graph.

export function RevlabTab({ taskId }: { taskId: string }) {
  const [targets, setTargets] = React.useState<RevlabTarget[]>([]);
  const [devices, setDevices] = React.useState<RevlabDevice[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState<string | null>(null);
  const [targetId, setTargetId] = React.useState<string | undefined>();
  // deviceKey() (host + id): device ids are only unique per host.
  const [deviceSel, setDeviceSel] = React.useState<string | undefined>();
  // Which "add sample" panel is open above the graph, if any.
  const [addPanel, setAddPanel] = React.useState<SampleSource | null>(null);
  const [view, setView] = React.useState<"graph" | "device">("graph");

  React.useEffect(() => {
    // Switching tasks must not show the previous task's samples even briefly.
    setTargets([]);
    setTargetId(undefined);
    setAddPanel(null);
    if (MOCK || !taskId) {
      setLoading(false);
      return;
    }
    let cancelled = false;
    setLoading(true);
    setError(null);
    void Promise.allSettled([listTargets(taskId), listDevices()])
      .then(([tg, dv]) => {
        if (cancelled) return;
        if (tg.status === "fulfilled") {
          setTargets(tg.value);
          setTargetId(tg.value[0]?.id);
        } else {
          setError(tg.reason instanceof Error ? tg.reason.message : String(tg.reason));
        }
        // Devices are optional here: a task can be purely static.
        if (dv.status === "fulfilled") {
          setDevices(dv.value);
          const first = dv.value.find((d) => d.online) ?? dv.value[0];
          setDeviceSel((cur) => cur ?? (first ? deviceKey(first) : undefined));
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [taskId]);

  const reloadDevices = React.useCallback(async () => {
    if (MOCK) return;
    try {
      setDevices(await listDevices());
    } catch {
      // Keep the last list; the picker shows its own error for the package call.
    }
  }, []);

  const addTarget = (target: RevlabTarget) => {
    setTargets((prev) => [target, ...prev.filter((x) => x.id !== target.id)]);
    setTargetId(target.id);
    setAddPanel(null);
  };

  // Uploaded or pulled (both already bound to this task via task_id): show its graph.
  const onSampleAdded = (target: RevlabTarget) => {
    addTarget(target);
    setView("graph");
  };

  const onAppLaunched = (launch: DeviceAppLaunch) => {
    if (launch.target) addTarget(launch.target);
    setAddPanel(null);
    setDeviceSel(deviceKey(launch.device));
    setView("device");
  };

  const togglePanel = (source: SampleSource) => setAddPanel((cur) => (cur === source ? null : source));
  const pickableCount = devices.filter(isAppPickableDevice).length;

  const device = devices.find((d) => deviceKey(d) === deviceSel);
  const target = targets.find((x) => x.id === targetId);

  if (loading) {
    return (
      <div className="text-muted-foreground flex items-center justify-center gap-2 p-10 text-sm">
        <Loader2Icon className="size-4 animate-spin" />
        {t("Loading RevLab samples…")}
      </div>
    );
  }

  // No sample yet: picking from a device / uploading is the whole tab.
  if (targets.length === 0) {
    return (
      <div className="mx-auto flex max-w-3xl flex-col gap-3 py-4">
        {error && <div className="text-sm text-red-600 dark:text-red-400">{error}</div>}
        <p className="text-muted-foreground text-sm">
          {t(
            "No sample is bound to this task yet. Pick an installed app from an online emulator, or upload an APK / IPA / ELF / PE; dynamic hits appear on the call graph once a device runs it.",
          )}
        </p>
        <SampleSourcePanel
          devices={devices}
          taskId={taskId}
          onSampleAdded={onSampleAdded}
          onAppLaunched={onAppLaunched}
          onRefreshDevices={reloadDevices}
        />
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-3">
      {error && <div className="text-sm text-red-600 dark:text-red-400">{error}</div>}

      <div className="flex flex-wrap items-center gap-2">
        <Tabs value={view} onValueChange={(v) => setView(v as "graph" | "device")}>
          <TabsList>
            <TabsTrigger value="graph" className="gap-1.5">
              <WaypointsIcon className="size-3.5" />
              {t("Call graph")}
            </TabsTrigger>
            <TabsTrigger value="device" className="gap-1.5">
              <MonitorPlayIcon className="size-3.5" />
              {t("Live Screen")}
            </TabsTrigger>
          </TabsList>
        </Tabs>

        {view === "graph" ? (
          <Select value={targetId ?? ""} onValueChange={(v) => v && setTargetId(v)}>
            <SelectTrigger className="h-8 w-72 text-xs">
              <SelectValue placeholder={t("Select a sample")} />
            </SelectTrigger>
            <SelectContent>
              {targets.map((x) => (
                <SelectItem key={x.id} value={x.id} className="text-xs">
                  <span className="font-mono">{targetLabel(x)}</span>
                  <span className="text-muted-foreground ml-2 uppercase">{x.kind}</span>
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        ) : (
          <Select value={deviceSel ?? ""} onValueChange={(v) => v && setDeviceSel(v)} disabled={devices.length === 0}>
            <SelectTrigger className="h-8 w-72 text-xs">
              <SelectValue placeholder={devices.length ? t("Select a device") : t("No device available")} />
            </SelectTrigger>
            <SelectContent>
              {devices.map((d) => (
                <SelectItem key={deviceKey(d)} value={deviceKey(d)} className="text-xs">
                  <span
                    className={
                      d.online ? "size-1.5 rounded-full bg-emerald-500" : "size-1.5 rounded-full bg-neutral-400"
                    }
                  />
                  <span className={d.online ? "" : "text-muted-foreground"}>{d.name}</span>
                  <span className="text-muted-foreground ml-2">
                    {kindMeta(d.kind).label} · {d.host_name ?? d.host_id}
                  </span>
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        )}

        {view === "graph" && target && (
          <div className="flex flex-wrap items-center gap-1.5">
            <Badge variant="outline" className="font-mono uppercase">
              {target.platform}
            </Badge>
            {target.is_packed && (
              <Badge className="bg-amber-500/15 text-amber-700 dark:text-amber-300">
                {t("Packed")}
                {target.packer ? `: ${target.packer}` : ""}
              </Badge>
            )}
            {target.obfuscation_level && target.obfuscation_level !== "none" && (
              <Badge className="bg-violet-500/15 text-violet-700 dark:text-violet-300">
                {target.obfuscation_level}
              </Badge>
            )}
          </div>
        )}

        <div className="ml-auto flex items-center gap-2">
          <Button
            size="sm"
            variant={addPanel === "device" ? "secondary" : "outline"}
            className="h-8"
            aria-expanded={addPanel === "device"}
            onClick={() => togglePanel("device")}
            title={t("Pull an installed app off an online emulator / phone and bind it to this task")}
          >
            <PackageSearchIcon className="size-3.5" />
            {t("Import APK from emulator")}
            {pickableCount > 0 && (
              <Badge className="h-4 bg-emerald-500/15 px-1 text-[10px] text-emerald-700 dark:text-emerald-300">
                {pickableCount}
              </Badge>
            )}
          </Button>
          <Button
            size="sm"
            variant={addPanel === "upload" ? "secondary" : "outline"}
            className="h-8"
            aria-expanded={addPanel === "upload"}
            onClick={() => togglePanel("upload")}
          >
            <FileUpIcon className="size-3.5" />
            {t("Upload sample")}
          </Button>
        </div>
      </div>

      {addPanel && (
        <div className="bg-card rounded-xl border p-3">
          <SampleSourcePanel
            devices={devices}
            taskId={taskId}
            compact
            source={addPanel}
            onSourceChange={setAddPanel}
            initialDeviceKey={deviceSel}
            onSampleAdded={onSampleAdded}
            onAppLaunched={onAppLaunched}
            onRefreshDevices={reloadDevices}
            listClassName="max-h-[420px]"
          />
        </div>
      )}

      {view === "graph" && (
        <CallGraph key={targetId} targetId={targetId} heightClass="h-[calc(100vh-300px)] min-h-[520px]" />
      )}
      {view === "device" && device && (
        <div className="mx-auto w-full max-w-3xl rounded-xl border p-4">
          <DeviceScreen
            key={deviceKey(device)}
            hostId={device.host_id ?? ""}
            deviceId={device.id}
            device={device}
            compact
          />
        </div>
      )}
      {view === "device" && !device && (
        <div className="text-muted-foreground flex flex-col items-center gap-3 rounded-xl border border-dashed p-10 text-center text-sm">
          {t("No device available. Start an emulator or connect a phone in the RevLab Device Center.")}
          <Button size="sm" variant="outline" asChild>
            <Link href="/function/revlab?tab=devices">
              <ExternalLinkIcon />
              {t("Open Device Center")}
            </Link>
          </Button>
        </div>
      )}
    </div>
  );
}
