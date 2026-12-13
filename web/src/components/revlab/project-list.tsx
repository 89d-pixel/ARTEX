"use client";

import * as React from "react";

import {
  ArrowRightIcon,
  FolderOpenIcon,
  Loader2Icon,
  PackageSearchIcon,
  SearchIcon,
  SmartphoneIcon,
  SparklesIcon,
  Trash2Icon,
  UploadIcon,
} from "lucide-react";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { t } from "@/i18n";
import { cn } from "@/lib/utils";

import { deviceKey, present, targetLabel } from "./device-meta";
import type { RevlabDevice, RevlabTarget } from "./types";

// Project = one RevLab target (a deduplicated sample). This file holds the card
// grid that replaces the old "every sample in one dropdown" picker, plus the small
// helpers the project workspace header shares with it.

export type ProjectPlatformGroup =
  | "android"
  | "ios"
  | "windows"
  | "linux"
  | "macos"
  | "firmware"
  | "native"
  | (string & {});

const PLATFORM_DISPLAY: Record<string, string> = {
  android: "Android",
  ios: "iOS",
  windows: "Windows",
  linux: "Linux",
  macos: "macOS",
  firmware: "Firmware",
  native: "Native",
};

function platformFilterLabel(group: string): string {
  if (group === "all") return t("All");
  if (PLATFORM_DISPLAY[group]) return PLATFORM_DISPLAY[group];
  return group
    .replace(/[_-]+/g, " ")
    .replace(/\b\w/g, (ch) => ch.toUpperCase());
}

/** Bucket for the platform filter; keeps Linux, macOS, Firmware, Windows, Android, iOS distinct. */
export function projectPlatformGroup(p: Pick<RevlabTarget, "platform" | "kind">): ProjectPlatformGroup {
  const kind = String(p.kind ?? "").toLowerCase();
  const plat = String(p.platform ?? "").toLowerCase();
  if (kind === "pe" || kind === "dll" || plat === "windows") return "windows";
  if (kind === "ipa" || plat === "ios") return "ios";
  if (kind === "apk" || kind === "aab" || kind === "dex" || plat === "android") return "android";
  if (kind === "macho" || kind === "dylib" || plat === "macos" || plat === "darwin") return "macos";
  if (kind === "firmware" || plat === "firmware") return "firmware";
  if (kind === "elf" || plat === "linux") return "linux";
  if (plat && plat !== "any") return plat;
  return "native";
}

const KIND_LABEL: Partial<Record<RevlabTarget["kind"], string>> = {
  shared_object: "SO",
  unity_il2cpp: "IL2CPP",
  flutter_aot: "Flutter",
  macho: "Mach-O",
};

export function projectKindLabel(kind: RevlabTarget["kind"]): string {
  return KIND_LABEL[kind] ?? String(kind ?? "?").toUpperCase();
}

export function shortSha(sha256: string | undefined): string {
  return sha256 ? sha256.slice(0, 12) : "—";
}

export type ProjectAiState = "running" | "done" | "idle";

const RUNNING_STATUSES = new Set(["running", "queued"]);

export function isRunningTaskStatus(status: string | undefined): boolean {
  return !!status && RUNNING_STATUSES.has(status);
}

export function projectTaskCount(p: Pick<RevlabTarget, "task_ids" | "task_id">): number {
  if (p.task_ids?.length) return p.task_ids.length;
  return p.task_id ? 1 : 0;
}

export function projectAiState(p: RevlabTarget): ProjectAiState {
  if (isRunningTaskStatus(p.active_task_status)) return "running";
  return projectTaskCount(p) > 0 || present(p.active_task_status) ? "done" : "idle";
}

export function ProjectAiBadge({ state, className }: { state: ProjectAiState; className?: string }) {
  if (state === "running") {
    return (
      <Badge
        className={cn("gap-1.5 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300", className)}
        title={t("An AI task is writing results into this project")}
      >
        <PulseDot />
        {t("AI analysing")}
      </Badge>
    );
  }
  if (state === "done") {
    return (
      <Badge variant="secondary" className={className}>
        {t("Analysed")}
      </Badge>
    );
  }
  return (
    <Badge variant="outline" className={cn("text-muted-foreground", className)}>
      {t("Not analysed")}
    </Badge>
  );
}

export function PulseDot({ className }: { className?: string }) {
  return (
    <span className={cn("relative flex size-2", className)}>
      <span className="absolute inline-flex size-full animate-ping rounded-full bg-emerald-400 opacity-75" />
      <span className="relative inline-flex size-2 rounded-full bg-emerald-500" />
    </span>
  );
}

/** The device a project is bound to, if the host still reports it (online or not). */
export function boundDeviceOf(p: RevlabTarget, devices: RevlabDevice[]): RevlabDevice | undefined {
  if (!p.device_id) return undefined;
  const key = deviceKey({ id: p.device_id, host_id: p.host_id });
  return devices.find((d) => deviceKey(d) === key) ?? devices.find((d) => d.id === p.device_id);
}

function matchesQuery(p: RevlabTarget, q: string): boolean {
  if (!q) return true;
  const hay = [targetLabel(p), p.filename, p.label, p.package_name, p.sha256, p.id]
    .filter(Boolean)
    .join(" ")
    .toLowerCase();
  return hay.includes(q);
}

/** Confirmation before deleting a project; stays open with a spinner until the server answers. */
export function DeleteProjectDialog({
  project,
  onOpenChange,
  onConfirm,
}: {
  project: RevlabTarget | null;
  onOpenChange: (open: boolean) => void;
  onConfirm: (project: RevlabTarget) => Promise<void>;
}) {
  const [busy, setBusy] = React.useState(false);
  return (
    <AlertDialog open={!!project} onOpenChange={(open) => !busy && onOpenChange(open)}>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>{t("Delete project?")}</AlertDialogTitle>
          <AlertDialogDescription>
            {project
              ? t(
                  "“{name}” (sha256 {sha}) will be removed together with its stored sample and call-graph data (nodes, edges, feature flows). Linked AI tasks are kept. This cannot be undone.",
                  { name: targetLabel(project), sha: shortSha(project.sha256) },
                )
              : ""}
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel disabled={busy}>{t("Cancel")}</AlertDialogCancel>
          <AlertDialogAction
            variant="destructive"
            disabled={busy}
            onClick={(e) => {
              // Keep the dialog up until the delete settles so a failure is visible in context.
              e.preventDefault();
              if (!project) return;
              setBusy(true);
              onConfirm(project)
                .then(() => onOpenChange(false))
                .catch(() => {
                  /* the caller toasts the error; leave the dialog open for a retry */
                })
                .finally(() => setBusy(false));
            }}
          >
            {busy ? <Loader2Icon className="animate-spin" /> : <Trash2Icon />}
            {t("Delete project")}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

interface ProjectListProps {
  projects: RevlabTarget[];
  devices: RevlabDevice[];
  loading: boolean;
  activeProjectId?: string;
  /** An online Android device exists, so "pick APK from emulator" can work. */
  canPickFromDevice: boolean;
  onOpen: (project: RevlabTarget) => void;
  onLaunchTask: (project: RevlabTarget) => void;
  /** Resolves once the server deleted it; rejects (after toasting) on failure. */
  onDelete: (project: RevlabTarget) => Promise<void>;
  onNewFromDevice: () => void;
  onUpload: () => void;
}

export function ProjectList({
  projects,
  devices,
  loading,
  activeProjectId,
  canPickFromDevice,
  onOpen,
  onLaunchTask,
  onDelete,
  onNewFromDevice,
  onUpload,
}: ProjectListProps) {
  const [query, setQuery] = React.useState("");
  const [platform, setPlatform] = React.useState<ProjectPlatformGroup | "all">("all");
  const [pendingDelete, setPendingDelete] = React.useState<RevlabTarget | null>(null);

  const { counts, filterGroups } = React.useMemo(() => {
    const c: Record<string, number> = { all: 0 };
    for (const p of projects) {
      c.all += 1;
      const grp = projectPlatformGroup(p);
      c[grp] = (c[grp] ?? 0) + 1;
    }
    const order = ["android", "ios", "windows", "linux", "macos", "firmware", "native"];
    const present = Object.keys(c)
      .filter((k) => k !== "all" && (c[k] ?? 0) > 0)
      .sort((a, b) => {
        const ia = order.indexOf(a);
        const ib = order.indexOf(b);
        if (ia !== -1 && ib !== -1) return ia - ib;
        if (ia !== -1) return -1;
        if (ib !== -1) return 1;
        return a.localeCompare(b);
      });
    return { counts: c, filterGroups: ["all", ...present] as Array<ProjectPlatformGroup | "all"> };
  }, [projects]);

  React.useEffect(() => {
    if (platform !== "all" && !(counts[platform] > 0)) {
      setPlatform("all");
    }
  }, [platform, counts]);

  const q = query.trim().toLowerCase();
  const visible = projects.filter(
    (p) => (platform === "all" || projectPlatformGroup(p) === platform) && matchesQuery(p, q),
  );

  return (
    <div className="flex flex-col gap-3">
      {/* Create + filter bar */}
      <div className="flex flex-wrap items-center gap-2">
        <Button
          size="sm"
          className="h-8"
          variant={canPickFromDevice ? "default" : "outline"}
          onClick={onNewFromDevice}
          title={canPickFromDevice ? undefined : t("No online Android device; start one in Device Center first")}
        >
          <PackageSearchIcon className="size-3.5" />
          {t("New project from emulator APK")}
        </Button>
        <Button size="sm" className="h-8" variant={canPickFromDevice ? "outline" : "default"} onClick={onUpload}>
          <UploadIcon className="size-3.5" />
          {t("New project from uploaded sample")}
        </Button>
        <div className="relative ml-auto w-full sm:w-72">
          <SearchIcon className="text-muted-foreground pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2" />
          <Input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t("Search name / package / SHA-256")}
            aria-label={t("Search projects")}
            className="h-8 pl-8 text-xs"
          />
        </div>
      </div>
      <div className="inline-flex h-8 w-fit flex-wrap items-center rounded-lg bg-muted p-0.5 text-xs">
        {filterGroups.map((group) => (
          <button
            key={group}
            type="button"
            aria-pressed={platform === group}
            onClick={() => setPlatform(group)}
            className={cn(
              "inline-flex h-7 items-center gap-1 rounded-md px-2.5 transition-colors",
              platform === group
                ? "bg-background text-foreground shadow-sm"
                : "text-muted-foreground hover:text-foreground",
            )}
          >
            {platformFilterLabel(group)}
            <span className="text-muted-foreground tabular-nums">{counts[group] ?? 0}</span>
          </button>
        ))}
      </div>

      {loading && projects.length === 0 ? (
        <div className="text-muted-foreground flex min-h-[240px] items-center justify-center gap-2 text-sm">
          <Loader2Icon className="size-4 animate-spin" />
          {t("Loading projects…")}
        </div>
      ) : projects.length === 0 ? (
        <EmptyProjects canPickFromDevice={canPickFromDevice} onNewFromDevice={onNewFromDevice} onUpload={onUpload} />
      ) : visible.length === 0 ? (
        <p className="text-muted-foreground rounded-xl border border-dashed p-8 text-center text-sm">
          {t("No project matches the current search or platform filter.")}
        </p>
      ) : (
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
          {visible.map((p) => (
            <ProjectCard
              key={p.id}
              project={p}
              device={boundDeviceOf(p, devices)}
              active={p.id === activeProjectId}
              onOpen={() => onOpen(p)}
              onLaunchTask={() => onLaunchTask(p)}
              onDelete={() => setPendingDelete(p)}
            />
          ))}
        </div>
      )}

      <DeleteProjectDialog
        project={pendingDelete}
        onOpenChange={(open) => !open && setPendingDelete(null)}
        onConfirm={onDelete}
      />
    </div>
  );
}

function EmptyProjects({
  canPickFromDevice,
  onNewFromDevice,
  onUpload,
}: {
  canPickFromDevice: boolean;
  onNewFromDevice: () => void;
  onUpload: () => void;
}) {
  return (
    <div className="flex min-h-[320px] flex-col items-center justify-center gap-4 rounded-xl border border-dashed p-8 text-center">
      <FolderOpenIcon className="text-muted-foreground size-10 opacity-50" />
      <div className="space-y-1">
        <div className="text-base font-semibold">{t("No reverse-engineering project yet")}</div>
        <p className="text-muted-foreground max-w-lg text-sm">
          {t(
            "Each sample is its own project: call graph, bound emulator, live screen and AI tasks all stay scoped to it. Start by pulling an installed APK off an emulator, or upload an APK / IPA / SO / PE file.",
          )}
        </p>
      </div>
      <div className="flex flex-wrap justify-center gap-2">
        <Button onClick={onNewFromDevice} variant={canPickFromDevice ? "default" : "outline"}>
          <PackageSearchIcon />
          {t("New project from emulator APK")}
        </Button>
        <Button onClick={onUpload} variant={canPickFromDevice ? "outline" : "default"}>
          <UploadIcon />
          {t("New project from uploaded sample")}
        </Button>
      </div>
    </div>
  );
}

function ProjectCard({
  project: p,
  device,
  active,
  onOpen,
  onLaunchTask,
  onDelete,
}: {
  project: RevlabTarget;
  device?: RevlabDevice;
  active: boolean;
  onOpen: () => void;
  onLaunchTask: () => void;
  onDelete: () => void;
}) {
  const ai = projectAiState(p);
  const taskCount = projectTaskCount(p);
  const statsParts = [
    t("{n} nodes", { n: p.node_count ?? 0 }),
    t("{n} feature flows", { n: p.flow_count ?? 0 }),
    t("{n} sinks", { n: p.sink_count ?? 0 }),
    t("{n} linked tasks", { n: taskCount }),
  ];
  if ((p.research_line_count ?? 0) > 0 || (p.research_entry_count ?? 0) > 0) {
    statsParts.push(`${p.research_line_count ?? 0} 研究线 · ${p.research_entry_count ?? 0} 笔记`);
  }
  const stats = statsParts.join(" · ");
  const deviceName = device?.name ?? present(p.device_id);

  return (
    <article
      className={cn(
        "group flex flex-col gap-2.5 rounded-xl border p-3.5 transition-colors hover:border-foreground/20",
        active && "border-indigo-500/50 ring-2 ring-indigo-500/15",
      )}
    >
      <div className="flex items-start gap-2">
        <button type="button" onClick={onOpen} className="min-w-0 flex-1 text-left">
          <div className="truncate text-sm font-semibold" title={targetLabel(p)}>
            {targetLabel(p)}
          </div>
          {present(p.package_name) && present(p.package_name) !== targetLabel(p) && (
            <div className="text-muted-foreground truncate font-mono text-[11px]">{p.package_name}</div>
          )}
        </button>
        <ProjectAiBadge state={ai} className="shrink-0" />
      </div>

      <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
        <Badge variant="outline" className="h-5 px-1.5 font-mono">
          {projectKindLabel(p.kind)}
        </Badge>
        <Badge variant="secondary" className="h-5 px-1.5 font-mono">
          {p.platform}
        </Badge>
        {p.is_packed && (
          <Badge className="h-5 bg-amber-500/15 px-1.5 text-amber-700 dark:text-amber-300">
            {t("Packed")}
            {p.packer ? `: ${p.packer}` : ""}
          </Badge>
        )}
        <span className="text-muted-foreground font-mono" title={p.sha256}>
          sha256:{shortSha(p.sha256)}
        </span>
      </div>

      <div className="text-muted-foreground text-xs tabular-nums">{stats}</div>
      <div className="text-muted-foreground flex min-h-4 items-center gap-1 text-xs">
        {deviceName ? (
          <>
            <SmartphoneIcon className="size-3" />
            <span className="truncate">{deviceName}</span>
            <span
              className={cn("size-1.5 shrink-0 rounded-full", device?.online ? "bg-emerald-500" : "bg-neutral-400")}
            />
          </>
        ) : (
          <span className="opacity-70">{t("No device bound")}</span>
        )}
      </div>

      <div className="mt-auto flex items-center gap-1.5 pt-1">
        <Button size="sm" className="h-7 flex-1" onClick={onOpen}>
          {t("Open workspace")}
          <ArrowRightIcon className="size-3.5" />
        </Button>
        <Button
          size="sm"
          variant="outline"
          className="h-7 border-indigo-500/40 text-indigo-700 hover:bg-indigo-500/10 dark:text-indigo-300"
          onClick={onLaunchTask}
        >
          <SparklesIcon className="size-3.5" />
          {t("Launch AI analysis")}
        </Button>
        <Button
          size="icon"
          variant="ghost"
          className="text-muted-foreground size-7 hover:text-red-600"
          title={t("Delete project")}
          aria-label={t("Delete project")}
          onClick={onDelete}
        >
          <Trash2Icon className="size-3.5" />
        </Button>
      </div>
    </article>
  );
}
