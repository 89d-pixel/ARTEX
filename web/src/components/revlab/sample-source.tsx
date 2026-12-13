"use client";

import * as React from "react";

import { PackageSearchIcon, UploadCloudIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { t } from "@/i18n";
import { cn } from "@/lib/utils";

import { type DeviceAppLaunch, DeviceAppPicker } from "./device-app-picker";
import { isAppPickableDevice } from "./device-meta";
import { SampleUpload } from "./sample-upload";
import type { RevlabDevice, RevlabTarget } from "./types";

// Two ways to get a sample in: pick an installed app off a live device, or upload a file.
// The device tab comes first whenever a device is online, because pulling the exact
// build the device runs beats hunting for the matching APK on disk.

export type SampleSource = "device" | "upload";

/**
 * Default to local sample upload so non-Android workflows (PE/ELF/Mach-O/Firmware/IPA)
 * are never forced into an Android emulator picker unless explicitly requested.
 */
export function defaultSampleSource(devices: RevlabDevice[], opts?: { preferAndroidDevice?: boolean }): SampleSource {
  if (opts?.preferAndroidDevice && devices.some(isAppPickableDevice)) return "device";
  return "upload";
}

interface SampleSourcePanelProps {
  devices: RevlabDevice[];
  taskId?: string;
  /** Controlled tab; omit to let the panel pick based on online devices. */
  source?: SampleSource;
  onSourceChange?: (source: SampleSource) => void;
  initialDeviceKey?: string;
  compact?: boolean;
  /** Pulled from a device or uploaded: either way a new target for the caller's sample list. */
  onSampleAdded?: (target: RevlabTarget) => void;
  onAppLaunched?: (launch: DeviceAppLaunch) => void;
  onRefreshDevices?: () => void | Promise<void>;
  onOpenDeviceCenter?: () => void;
  listClassName?: string;
  className?: string;
}

export function SampleSourcePanel({
  devices,
  taskId,
  source,
  onSourceChange,
  initialDeviceKey,
  compact = false,
  onSampleAdded,
  onAppLaunched,
  onRefreshDevices,
  onOpenDeviceCenter,
  listClassName,
  className,
}: SampleSourcePanelProps) {
  const [internal, setInternal] = React.useState<SampleSource>(() => defaultSampleSource(devices));
  const active = source ?? internal;
  const pickableCount = devices.filter(isAppPickableDevice).length;

  const change = (next: string) => {
    const value = next as SampleSource;
    setInternal(value);
    onSourceChange?.(value);
  };

  return (
    <Tabs value={active} onValueChange={change} className={cn("flex min-w-0 flex-col gap-3", className)}>
      <TabsList className="w-full sm:w-fit">
        <TabsTrigger value="upload" className="gap-1.5">
          <UploadCloudIcon className="size-3.5" />
          {t("Upload local sample")}
        </TabsTrigger>
        <TabsTrigger value="device" className="gap-1.5">
          <PackageSearchIcon className="size-3.5" />
          {t("Pick APK from emulator")}
          {pickableCount > 0 && (
            <Badge className="h-4 bg-emerald-500/15 px-1 text-[10px] text-emerald-700 dark:text-emerald-300">
              {pickableCount}
            </Badge>
          )}
        </TabsTrigger>
      </TabsList>
      <TabsContent value="device" className="mt-0 min-w-0">
        <DeviceAppPicker
          devices={devices}
          initialDeviceKey={initialDeviceKey}
          taskId={taskId}
          onPulled={onSampleAdded}
          onLaunched={onAppLaunched}
          onRefreshDevices={onRefreshDevices}
          onOpenDeviceCenter={onOpenDeviceCenter}
          listClassName={listClassName}
        />
      </TabsContent>
      <TabsContent value="upload" className="mt-0 min-w-0">
        <SampleUpload taskId={taskId} compact={compact} onUploaded={onSampleAdded} />
      </TabsContent>
    </Tabs>
  );
}
