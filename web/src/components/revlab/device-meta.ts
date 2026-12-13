// Display metadata shared by the device center, readiness bar and live screen list.
// Kept free of React so it can be used from plain helpers and tests.

import type {
  DeviceControlHolder,
  RevlabDevice,
  RevlabEmulatorKind,
  RevlabHost,
  RevlabHostOS,
  RevlabTarget,
} from "./types";

export const EMULATOR_KIND_META: Record<RevlabEmulatorKind, { label: string; className: string; physical: boolean }> = {
  mumu: { label: "MuMu", className: "bg-sky-500/15 text-sky-700 dark:text-sky-300", physical: false },
  ldplayer: { label: "LDPlayer", className: "bg-orange-500/15 text-orange-700 dark:text-orange-300", physical: false },
  avd: { label: "AVD", className: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300", physical: false },
  redroid: { label: "redroid", className: "bg-rose-500/15 text-rose-700 dark:text-rose-300", physical: false },
  corellium: {
    label: "Corellium",
    className: "bg-indigo-500/15 text-indigo-700 dark:text-indigo-300",
    physical: false,
  },
  usb_android: {
    label: "USB Android",
    className: "bg-lime-500/15 text-lime-700 dark:text-lime-300",
    physical: true,
  },
  usb_ios: { label: "USB iOS", className: "bg-zinc-500/15 text-zinc-700 dark:text-zinc-300", physical: true },
};

/** The string itself unless it is missing or blank; servers send "" for unknown fields. */
export function present(s: string | undefined | null): string | undefined {
  return s?.trim() ? s : undefined;
}

// Hosts may report kinds this build does not know yet; render them verbatim
// instead of crashing on a missing map entry.
export function kindMeta(kind: string | undefined) {
  return (
    EMULATOR_KIND_META[kind as RevlabEmulatorKind] ?? {
      label: present(kind) ?? "device",
      className: "bg-muted text-muted-foreground",
      physical: false,
    }
  );
}

export function isPhysicalDevice(d: Pick<RevlabDevice, "kind">): boolean {
  return kindMeta(d.kind).physical;
}

export function isIOSDevice(d: Pick<RevlabDevice, "kind" | "platform">): boolean {
  return d.platform === "ios" || d.kind === "usb_ios" || d.kind === "corellium";
}

export const HOST_OS_LABEL: Record<RevlabHostOS, string> = {
  darwin: "macOS",
  windows: "Windows",
  linux: "Linux",
};

export function hostOsLabel(os: string | undefined): string {
  return HOST_OS_LABEL[os as RevlabHostOS] ?? present(os) ?? "?";
}

export function controlHolder(d: Pick<RevlabDevice, "control">): DeviceControlHolder {
  if (d.control?.operator) return "operator";
  return d.control?.holder ?? "idle";
}

export function deviceProxyEnabled(d: Pick<RevlabDevice, "proxy_enabled" | "control">): boolean {
  return !!(d.proxy_enabled ?? d.control?.proxy_enabled);
}

/** Device ids are only unique per host; this key is what the stream hub uses too. */
export function deviceKey(d: Pick<RevlabDevice, "id" | "host_id">): string {
  return `${d.host_id ?? ""}/${d.id}`;
}

export function countHostsByOS(hosts: RevlabHost[]): Record<RevlabHostOS, { online: number; total: number }> {
  const out: Record<RevlabHostOS, { online: number; total: number }> = {
    darwin: { online: 0, total: 0 },
    windows: { online: 0, total: 0 },
    linux: { online: 0, total: 0 },
  };
  for (const h of hosts) {
    const bucket = out[h.os];
    if (!bucket) continue;
    bucket.total += 1;
    if (h.online) bucket.online += 1;
  }
  return out;
}

/** Samples a device can sideload: APKs for Android, IPAs for iOS. */
export function installableTargets(targets: RevlabTarget[], device: Pick<RevlabDevice, "kind" | "platform">) {
  const want = isIOSDevice(device) ? "ipa" : "apk";
  return targets.filter((x) => x.kind === want);
}

// Empty strings from the server count as missing, hence trim() rather than ??.
export function targetLabel(target: RevlabTarget): string {
  return [target.label, target.filename].find((s) => s?.trim()) ?? `${target.kind} · ${target.sha256.slice(0, 12)}`;
}

/**
 * Devices whose installed apps can be listed / pulled: online Android only. The
 * packages / pull-apk routes speak `pm` + `adb pull`, which iOS (usbmuxd) has no equivalent for.
 */
export function isAppPickableDevice(d: Pick<RevlabDevice, "kind" | "platform" | "online">): boolean {
  return d.online && !isIOSDevice(d);
}

/** Serial that adb / frida -D accept for this device: the connect address when known, else the adb id. */
export function adbSerial(d: Pick<RevlabDevice, "id" | "adb_addr">): string {
  return present(d.adb_addr) ?? d.id;
}

export function isAndroidTarget(target?: Pick<RevlabTarget, "kind" | "platform"> | null): boolean {
  if (!target) return false;
  const kind = String(target.kind ?? "").toLowerCase();
  const platform = String(target.platform ?? "").toLowerCase();
  return kind === "apk" || kind === "aab" || kind === "dex" || platform === "android";
}

export function isIOSTarget(target?: Pick<RevlabTarget, "kind" | "platform"> | null): boolean {
  if (!target) return false;
  const kind = String(target.kind ?? "").toLowerCase();
  const platform = String(target.platform ?? "").toLowerCase();
  return kind === "ipa" || platform === "ios";
}

export function isMobileTarget(target?: Pick<RevlabTarget, "kind" | "platform"> | null): boolean {
  return isAndroidTarget(target) || isIOSTarget(target);
}

/**
 * Only Android targets match Android devices, and iOS targets match iOS devices.
 * Non-mobile targets (Windows PE, Linux ELF, macOS Mach-O, Firmware) NEVER match mobile devices.
 */
export function isDeviceCompatibleWithTarget(
  device: Pick<RevlabDevice, "kind" | "platform">,
  target?: Pick<RevlabTarget, "kind" | "platform"> | null,
): boolean {
  if (!target || !isMobileTarget(target)) return false;
  if (isIOSTarget(target)) return isIOSDevice(device);
  if (isAndroidTarget(target)) return !isIOSDevice(device) && String(device.platform ?? "").toLowerCase() === "android";
  return false;
}
