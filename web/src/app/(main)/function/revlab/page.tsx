"use client";

import * as React from "react";

import Link from "next/link";

import {
  AlertTriangleIcon,
  ArrowLeftIcon,
  BinaryIcon,
  Code2Icon,
  ExternalLinkIcon,
  FileTextIcon,
  FolderIcon,
  GitBranchIcon,
  LayoutDashboardIcon,
  LayoutGridIcon,
  Loader2Icon,
  MonitorPlayIcon,
  MonitorSmartphoneIcon,
  NotebookTabsIcon,
  PlusIcon,
  RefreshCwIcon,
  ServerIcon,
  SmartphoneIcon,
  SparklesIcon,
  StethoscopeIcon,
  SwordsIcon,
  Trash2Icon,
  WaypointsIcon,
} from "lucide-react";
import { toast } from "sonner";

import {
  attachBusinessProjectObject,
  createResearchEntry,
  createResearchLine,
  deleteTarget,
  downloadCACert,
  getCallGraph,
  getDoctorReport,
  getProjectResearch,
  getStatus,
  isMissingRouteError,
  listBusinessProjects,
  listCatalog,
  listDevices,
  listHosts,
  listProjectTasks,
  listTargets,
  timeValue,
  updateTarget,
} from "@/components/revlab/api";
import { BusinessProjectsPanel } from "@/components/revlab/business-projects-panel";
import { CallGraph } from "@/components/revlab/call-graph";
import type { DeviceAppLaunch } from "@/components/revlab/device-app-picker";
import { DeviceCenter } from "@/components/revlab/device-center";
import { deviceKey, isAppPickableDevice, kindMeta, present, targetLabel } from "@/components/revlab/device-meta";
import { DeviceScreen } from "@/components/revlab/device-screen";
import { EnvironmentDoctor } from "@/components/revlab/environment-doctor";
import { HostSelector } from "@/components/revlab/host-selector";
import {
  LaunchTaskDialog,
  type LaunchTaskRequest,
  useLaunchTaskRequests,
} from "@/components/revlab/launch-task-dialog";
import { ProjectCodeReader } from "@/components/revlab/project-code-reader";
import {
  boundDeviceOf,
  DeleteProjectDialog,
  isRunningTaskStatus,
  ProjectAiBadge,
  ProjectList,
  PulseDot,
  projectAiState,
  projectKindLabel,
  shortSha,
} from "@/components/revlab/project-list";
import { ProjectOverview } from "@/components/revlab/project-overview";
import { ProjectReport } from "@/components/revlab/project-report";
import { ProjectResearch } from "@/components/revlab/project-research";
import { HostdQuickStart, ReadinessBar } from "@/components/revlab/readiness";
import { defaultSampleSource, type SampleSource, SampleSourcePanel } from "@/components/revlab/sample-source";
import { ToolkitPanel } from "@/components/revlab/toolkit-panel";
import type {
  DeviceControlState,
  DoctorReport,
  RevlabBusinessProject,
  RevlabDevice,
  RevlabHost,
  RevlabProjectTask,
  RevlabResearchWorkspace,
  RevlabStatus,
  RevlabTarget,
  RevlabTool,
} from "@/components/revlab/types";
import { visibleProjects } from "@/components/revlab/visible-projects";
import type { WorkflowGraphSignals } from "@/components/revlab/workflow-pipeline";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useQueryState } from "@/hooks/use-query-state";
import { intlLocale, t } from "@/i18n";
import { MOCK } from "@/lib/mock/enabled";
import { updateQuery } from "@/lib/navigation";
import { cn } from "@/lib/utils";

// RevLab is organised around projects: one deduplicated sample = one project.
// The project list is the home; opening a project gives a workspace where the
// call graph, the bound emulator's live screen and the AI tasks are all scoped
// to that one sample. Devices / hosts / toolkit / doctor are infrastructure tabs
// that do not belong to any project.
//
// URL: ?view=<view>&project=<id>&sub=<sub>. localStorage remembers the last
// project (re-entering the page reopens it) and the last workspace sub-tab.

const VIEWS = ["projects", "workspace", "devices", "hosts", "toolkit", "setup"] as const;
type View = (typeof VIEWS)[number];
const SUBS = ["overview", "code", "graph", "screen", "research", "tasks", "report"] as const;
type WorkspaceSub = (typeof SUBS)[number];

const LS_LAST_PROJECT = "revlab:last_project_id";
const LS_LAST_SUB = "revlab:project_sub";
// Device bindings for servers without PATCH /targets/{id}; the server copy wins once it exists.
const LS_LOCAL_BINDINGS = "revlab:project_devices";

// Status and host heartbeats change on the order of seconds; the catalog does not.
const POLL_MS = 15_000;
const TASK_POLL_MS = 6_000;

type LoadKey = "status" | "hosts" | "devices" | "targets" | "catalog";

function errText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function lsGet(key: string): string | null {
  try {
    return window.localStorage.getItem(key);
  } catch {
    return null;
  }
}

function lsSet(key: string, value: string | null) {
  try {
    if (value === null) window.localStorage.removeItem(key);
    else window.localStorage.setItem(key, value);
  } catch {
    /* storage blocked: the URL still carries the state for this visit */
  }
}

type LocalBindings = Record<string, { device_id: string; host_id?: string }>;

function readLocalBindings(): LocalBindings {
  try {
    const raw = lsGet(LS_LOCAL_BINDINGS);
    const parsed = raw ? (JSON.parse(raw) as unknown) : null;
    return parsed && typeof parsed === "object" ? (parsed as LocalBindings) : {};
  } catch {
    return {};
  }
}

function writeLocalBinding(projectId: string, binding: { device_id: string; host_id?: string } | null) {
  const all = readLocalBindings();
  if (binding?.device_id) all[projectId] = binding;
  else delete all[projectId];
  lsSet(LS_LOCAL_BINDINGS, JSON.stringify(all));
}

// /revlab/devices is authoritative, but older host daemons only report devices
// nested under /revlab/hosts; merge both and keep the richer record per id.
// Keyed by host + device id: two hosts can both expose "emulator-5554".
function mergeDevices(direct: RevlabDevice[], hosts: RevlabHost[]): RevlabDevice[] {
  const byKey = new Map<string, RevlabDevice>();
  for (const h of hosts) {
    for (const d of h.devices ?? []) {
      const merged = {
        ...d,
        host_id: d.host_id ?? h.id,
        host_name: d.host_name ?? h.name,
        host_os: d.host_os ?? h.os,
        // A device cannot be reachable through a host that stopped sending heartbeats.
        online: h.online && d.online,
      };
      byKey.set(deviceKey(merged), merged);
    }
  }
  for (const d of direct) byKey.set(deviceKey(d), { ...byKey.get(deviceKey(d)), ...d });
  return [...byKey.values()].sort((a, b) => Number(b.online) - Number(a.online) || a.name.localeCompare(b.name));
}

// Red: a required dependency is missing on a real (not template) host. Amber: no host online.
function setupAlertLevel(doctor: DoctorReport | null, noHostOnline: boolean): "error" | "warn" | null {
  if (doctor?.host_id && doctor.online && doctor.missing_required > 0) return "error";
  return noHostOnline ? "warn" : null;
}

// Links from before the project split used ?tab=…; map them onto the new views.
function legacyTabView(tab: string | null): { view: View; sub?: WorkspaceSub } | null {
  switch (tab) {
    case "devices":
    case "hosts":
    case "toolkit":
    case "setup":
      return { view: tab };
    case "screen":
    case "device":
      return { view: "workspace", sub: "screen" };
    case "callgraph":
      return { view: "workspace", sub: "graph" };
    default:
      return null;
  }
}

export default function RevlabPage() {
  const [viewParam] = useQueryState("view", "projects", VIEWS);
  const [projectParam] = useQueryState("project", "");
  const [subParam] = useQueryState("sub", "overview", SUBS);
  const view = viewParam as View;
  const sub = subParam as WorkspaceSub;

  const [status, setStatus] = React.useState<RevlabStatus | null>(null);
  const [hosts, setHosts] = React.useState<RevlabHost[]>([]);
  const [devicesDirect, setDevicesDirect] = React.useState<RevlabDevice[]>([]);
  const [rawTargets, setRawTargets] = React.useState<RevlabTarget[]>([]);
  const [businessProjects, setBusinessProjects] = React.useState<RevlabBusinessProject[]>([]);
  const [activeBusinessProjectId, setActiveBusinessProjectId] = React.useState<string | null>(null);
  const [attachToBusinessProjectId, setAttachToBusinessProjectId] = React.useState<string | null>(null);
  const [tools, setTools] = React.useState<RevlabTool[]>([]);
  const [loaded, setLoaded] = React.useState(false);
  const [refreshing, setRefreshing] = React.useState(false);
  const [errors, setErrors] = React.useState<Partial<Record<LoadKey, string>>>({});
  const [selectedHostId, setSelectedHostId] = React.useState<string | undefined>();
  const [uploadOpen, setUploadOpen] = React.useState(false);
  const [sampleSource, setSampleSource] = React.useState<SampleSource>("upload");
  const [caBusy, setCaBusy] = React.useState(false);
  const [quickStartOpen, setQuickStartOpen] = React.useState(false);
  const [doctor, setDoctor] = React.useState<DoctorReport | null>(null);
  // One AI-task dialog for the whole page; the call graph, project cards, sample
  // picker and Device Center all route their "launch AI task" requests here.
  const [launchReq, setLaunchReq] = React.useState<LaunchTaskRequest | null>(null);
  const [lastProjectId, setLastProjectId] = React.useState<string | null>(null);
  const [localBindings, setLocalBindings] = React.useState<LocalBindings>({});
  // Bumped after a task launch so the workspace's task list refetches immediately.
  const [tasksReloadKey, setTasksReloadKey] = React.useState(0);
  // Device opened from Device Center for a quick look without rebinding the project.
  const [screenOverrideKey, setScreenOverrideKey] = React.useState<string | null>(null);
  const [pendingDelete, setPendingDelete] = React.useState<RevlabTarget | null>(null);
  // A poll that started before a delete may still return the deleted target.
  const deletedIds = React.useRef(new Set<string>());
  const dragDepth = React.useRef(0);

  React.useEffect(() => {
    setLastProjectId(lsGet(LS_LAST_PROJECT));
    setLocalBindings(readLocalBindings());
  }, []);

  // /revlab/devices does not report proxy state, so a successful proxy toggle is
  // remembered here; otherwise the next poll would flip the card back to "Direct".
  const [proxyOverrides, setProxyOverrides] = React.useState<Record<string, boolean>>({});
  const devices = React.useMemo(
    () =>
      mergeDevices(devicesDirect, hosts).map((d) => {
        const override = proxyOverrides[deviceKey(d)];
        if (override === undefined || d.proxy_enabled !== undefined || d.control?.proxy_enabled !== undefined) return d;
        return { ...d, proxy_enabled: override };
      }),
    [devicesDirect, hosts, proxyOverrides],
  );

  const projects = React.useMemo(
    () =>
      visibleProjects(rawTargets, projectParam).map((p) => {
        const local = localBindings[p.id];
        // `undefined` means the server does not know bindings; "" means it was unbound there.
        return p.device_id === undefined && local ? { ...p, ...local } : p;
      }),
    [rawTargets, localBindings, projectParam],
  );
  const activeProject = view === "workspace" ? projects.find((p) => p.id === projectParam) : undefined;
  // The "current project" pill stays visible on infrastructure tabs.
  const currentProject = projects.find((p) => p.id === (projectParam || lastProjectId));

  const load = React.useCallback(async (opts?: { withCatalog?: boolean }) => {
    if (MOCK) {
      setLoaded(true);
      return;
    }
    setRefreshing(true);
    const fresh: { hosts?: RevlabHost[] } = {};
    const jobs: Array<[LoadKey, () => Promise<void>]> = [
      ["status", async () => setStatus(await getStatus())],
      [
        "hosts",
        async () => {
          fresh.hosts = await listHosts();
          setHosts(fresh.hosts);
        },
      ],
      ["devices", async () => setDevicesDirect(await listDevices())],
      [
        "targets",
        async () => {
          const list = await listTargets();
          setRawTargets(list.filter((x) => !deletedIds.current.has(x.id)));
          try {
            setBusinessProjects(await listBusinessProjects());
          } catch (e) {
            if (!isMissingRouteError(e)) throw e;
          }
        },
      ],
    ];
    if (opts?.withCatalog) jobs.push(["catalog", async () => setTools(await listCatalog())]);
    const results = await Promise.allSettled(jobs.map(([, fn]) => fn()));
    // The doctor badge needs a host that is online: an offline host's report marks
    // everything missing. Silent on failure (older servers have no /doctor).
    const badgeHost = fresh.hosts?.find((h) => h.online);
    if (badgeHost) {
      getDoctorReport({ hostId: badgeHost.id })
        .then(setDoctor)
        .catch(() => setDoctor(null));
    } else if (fresh.hosts) {
      setDoctor(null);
    }
    setErrors((prev) => {
      const next = { ...prev };
      results.forEach((r, i) => {
        const key = jobs[i][0];
        if (r.status === "rejected") next[key] = errText(r.reason);
        else delete next[key];
      });
      return next;
    });
    setLoaded(true);
    setRefreshing(false);
  }, []);

  React.useEffect(() => {
    void load({ withCatalog: true });
    const id = setInterval(() => {
      if (document.visibilityState === "visible") void load();
    }, POLL_MS);
    return () => clearInterval(id);
  }, [load]);

  // ---------- Navigation ----------

  const go = React.useCallback(
    (next: { view: View; project?: string | null; sub?: WorkspaceSub }, mode: "push" | "replace" = "push") => {
      updateQuery(
        {
          view: next.view,
          tab: null,
          ...(next.project !== undefined ? { project: next.project } : {}),
          ...(next.sub ? { sub: next.sub } : {}),
        },
        mode,
      );
    },
    [],
  );

  const openProject = React.useCallback(
    (id: string, nextSub?: WorkspaceSub) => {
      const storedSub = lsGet(LS_LAST_SUB);
      const fallbackSub = SUBS.includes(storedSub as WorkspaceSub) ? (storedSub as WorkspaceSub) : "overview";
      setScreenOverrideKey(null);
      go({ view: "workspace", project: id, sub: nextSub ?? fallbackSub });
    },
    [go],
  );

  const setSub = (next: string) => {
    lsSet(LS_LAST_SUB, next);
    go({ view: "workspace", sub: next as WorkspaceSub });
  };

  // First load: an explicit ?view= wins; otherwise map a legacy ?tab=, then reopen
  // the last project if it still exists, else stay on the project list.
  const restored = React.useRef(false);
  React.useEffect(() => {
    if (restored.current || !loaded) return;
    restored.current = true;
    const params = new URLSearchParams(window.location.search);
    if (params.has("view")) return;
    const last = lsGet(LS_LAST_PROJECT);
    const lastExists = !!last && projects.some((p) => p.id === last);
    const legacy = legacyTabView(params.get("tab"));
    if (legacy && legacy.view !== "workspace") {
      go({ view: legacy.view }, "replace");
    } else if (lastExists && last) {
      const storedSub = lsGet(LS_LAST_SUB);
      const restoredSub =
        legacy?.sub ?? (SUBS.includes(storedSub as WorkspaceSub) ? (storedSub as WorkspaceSub) : "overview");
      go({ view: "workspace", project: last, sub: restoredSub }, "replace");
    } else {
      go({ view: "projects" }, "replace");
    }
  }, [loaded, projects, go]);

  // A workspace URL for a project that no longer exists (deleted elsewhere) falls back to the list.
  React.useEffect(() => {
    if (!loaded || errors.targets || view !== "workspace") return;
    if (!projectParam || !projects.some((p) => p.id === projectParam))
      go({ view: "projects", project: null }, "replace");
  }, [loaded, errors.targets, view, projectParam, projects, go]);

  React.useEffect(() => {
    if (!activeProject) return;
    lsSet(LS_LAST_PROJECT, activeProject.id);
    setLastProjectId(activeProject.id);
  }, [activeProject]);

  // ---------- Devices ----------

  const onDeviceStatus = React.useCallback((key: string, s: DeviceControlState) => {
    setDevicesDirect((prev) => prev.map((d) => (deviceKey(d) === key ? { ...d, control: s } : d)));
  }, []);

  const upsertDevice = React.useCallback((device: RevlabDevice) => {
    const key = deviceKey(device);
    const proxy = device.proxy_enabled;
    if (proxy !== undefined) setProxyOverrides((prev) => (prev[key] === proxy ? prev : { ...prev, [key]: proxy }));
    setDevicesDirect((prev) =>
      prev.some((d) => deviceKey(d) === key)
        ? prev.map((d) => (deviceKey(d) === key ? { ...d, ...device } : d))
        : [...prev, device],
    );
  }, []);

  const patchProject = React.useCallback((id: string, patch: Partial<RevlabTarget>) => {
    setRawTargets((prev) => prev.map((x) => (x.id === id ? { ...x, ...patch } : x)));
  }, []);

  /** Bind (or with null, unbind) a device to a project, persisted on the server when it supports PATCH. */
  const bindDevice = React.useCallback(
    async (project: RevlabTarget, device: RevlabDevice | null, opts?: { silent?: boolean }) => {
      const binding = { device_id: device?.id ?? "", host_id: device?.host_id ?? "" };
      const before = { device_id: project.device_id, host_id: project.host_id };
      patchProject(project.id, binding);
      try {
        const updated = await updateTarget(project.id, binding);
        if (updated?.id) patchProject(project.id, { ...updated, ...binding });
        writeLocalBinding(project.id, null);
        setLocalBindings(readLocalBindings());
        if (!opts?.silent) {
          toast.success(
            device ? t("Project bound to {device}", { device: device.name }) : t("Device unbound from this project"),
          );
        }
      } catch (e) {
        if (isMissingRouteError(e)) {
          writeLocalBinding(project.id, device ? { device_id: device.id, host_id: device.host_id } : null);
          setLocalBindings(readLocalBindings());
          if (!opts?.silent) toast.info(t("This server cannot store bindings yet; remembered in this browser only."));
          return;
        }
        patchProject(project.id, before);
        toast.error(t("Could not bind device: {error}", { error: errText(e) }));
      }
    },
    [patchProject],
  );

  // Device Center "open screen": show it inside the current project. An unbound
  // project adopts the device; a bound one only previews it.
  const openScreen = React.useCallback(
    (device: RevlabDevice) => {
      upsertDevice(device);
      const project = currentProject;
      if (!project) {
        toast.info(t("Create or open a project first; the live screen belongs to a project."));
        go({ view: "projects" });
        return;
      }
      if (!project.device_id) {
        void bindDevice(project, device);
        setScreenOverrideKey(null);
      } else {
        setScreenOverrideKey(
          deviceKey(device) === deviceKey({ id: project.device_id, host_id: project.host_id })
            ? null
            : deviceKey(device),
        );
      }
      go({ view: "workspace", project: project.id, sub: "screen" });
    },
    [upsertDevice, currentProject, bindDevice, go],
  );

  // ---------- Projects ----------

  const openLaunchTask = (req: LaunchTaskRequest) => {
    const project = req.target ?? projects.find((p) => p.id === req.targetId);
    const bound = project ? boundDeviceOf(project, devices) : undefined;
    setLaunchReq({
      ...req,
      devices: req.devices?.length ? req.devices : devices,
      deviceKey: req.deviceKey ?? (bound ? deviceKey(bound) : undefined),
    });
  };
  // Requests from components that may already be unmounted (the APK picker's sheet closes on pull).
  useLaunchTaskRequests(openLaunchTask);

  const openSampleSheet = (source?: SampleSource, businessProjectId?: string | null) => {
    setAttachToBusinessProjectId(businessProjectId ?? null);
    setSampleSource(source ?? defaultSampleSource(devices));
    setUploadOpen(true);
  };

  /** Merge a new or deduplicated target; returns the project id to open. */
  const addProject = React.useCallback(
    (target: RevlabTarget): { id: string; existed: boolean } => {
      deletedIds.current.delete(target.id);
      const existing = rawTargets.find((x) => x.id === target.id || (!!target.sha256 && x.sha256 === target.sha256));
      setRawTargets((prev) => [target, ...prev.filter((x) => x.id !== target.id)]);
      return { id: target.id, existed: !!target.deduplicated || !!existing };
    },
    [rawTargets],
  );

  const maybeAttachToBusinessProject = React.useCallback(
    async (targetId: string) => {
      const bpId = attachToBusinessProjectId;
      if (!bpId) return;
      setAttachToBusinessProjectId(null);
      try {
        const bp = businessProjects.find((p) => p.id === bpId);
        const hasPrimary = bp?.objects.some((o) => o.role === "primary");
        const updated = await attachBusinessProjectObject(bpId, {
          target_id: targetId,
          role: hasPrimary ? "version" : "primary",
        });
        setBusinessProjects((prev) => prev.map((p) => (p.id === updated.id ? updated : p)));
        toast.success(t("Automatically attached to business project “{name}”", { name: updated.name }));
      } catch (e) {
        toast.error(t("Failed to attach to business project: {error}", { error: errText(e) }));
      }
    },
    [attachToBusinessProjectId, businessProjects],
  );

  const onSampleAdded = (target: RevlabTarget) => {
    const { id, existed } = addProject(target);
    setUploadOpen(false);
    void maybeAttachToBusinessProject(id);
    if (existed) toast.info(t("This sample already exists; opened the existing project instead."));
    else toast.success(t("Project “{name}” created", { name: targetLabel(target) }));
    openProject(id, "overview");
  };

  // Launched for debugging: the app's screen matters more than its graph right now.
  const onAppLaunched = (launch: DeviceAppLaunch) => {
    upsertDevice(launch.device);
    setUploadOpen(false);
    if (!launch.target) {
      setAttachToBusinessProjectId(null);
      toast.info(t("App launched, but its APK could not be pulled, so no project was created."));
      return;
    }
    const { id, existed } = addProject(launch.target);
    void maybeAttachToBusinessProject(id);
    if (existed) toast.info(t("This sample already exists; opened the existing project instead."));
    const project = { ...launch.target, id };
    // A fresh project adopts the device it was launched on.
    if (!launch.target.device_id) void bindDevice(project, launch.device, { silent: true });
    openProject(id, "screen");
  };

  const deleteProject = async (project: RevlabTarget) => {
    try {
      await deleteTarget(project.id);
    } catch (e) {
      toast.error(t("Delete failed: {error}", { error: errText(e) }));
      throw e;
    }
    deletedIds.current.add(project.id);
    setRawTargets((prev) => prev.filter((x) => x.id !== project.id));
    writeLocalBinding(project.id, null);
    setLocalBindings(readLocalBindings());
    if (lsGet(LS_LAST_PROJECT) === project.id) {
      lsSet(LS_LAST_PROJECT, null);
      setLastProjectId(null);
    }
    toast.success(t("Project “{name}” deleted", { name: targetLabel(project) }));
    if (projectParam === project.id) go({ view: "projects", project: null });
  };

  // Dropping a file anywhere on the page opens the upload sheet; SampleUpload's
  // own drop zone then takes the file. A depth counter avoids flicker.
  const isFileDrag = (e: React.DragEvent) => Array.from(e.dataTransfer.types).includes("Files");
  const onDragEnter = (e: React.DragEvent) => {
    if (!isFileDrag(e)) return;
    dragDepth.current += 1;
    setSampleSource("upload");
    if (!uploadOpen) setUploadOpen(true);
  };
  const onDragLeave = (e: React.DragEvent) => {
    if (!isFileDrag(e)) return;
    dragDepth.current = Math.max(0, dragDepth.current - 1);
  };
  const onDrop = () => {
    dragDepth.current = 0;
  };

  const downloadCA = async () => {
    setCaBusy(true);
    try {
      await downloadCACert();
      toast.success(
        t(
          "CA certificate download triggered. In the desktop app, open Live Screen → CA cert to push directly to your device or copy PEM.",
        ),
      );
    } catch (e) {
      const msg = errText(e);
      setErrors((prev) => ({ ...prev, status: msg }));
      toast.error(msg);
    } finally {
      setCaBusy(false);
    }
  };

  const disabled = status?.enabled === false;
  const proxyAddr = status?.proxy_addr || ":8788";
  const onlineDevices = devices.filter((d) => d.online).length;
  const pickableDevices = devices.filter(isAppPickableDevice);
  const hostsOnline = status?.hosts_online ?? hosts.filter((h) => h.online).length;
  const errorList = Object.entries(errors) as Array<[LoadKey, string]>;
  const needsHostSetup = loaded && !MOCK && !disabled && !errors.hosts && hostsOnline === 0;
  const setupAlert = setupAlertLevel(doctor, needsHostSetup);
  const setupAlertText =
    setupAlert === "error"
      ? t("{n} required dependencies missing", { n: doctor?.missing_required ?? 0 })
      : t("No host online");

  const onReadinessNavigate = (target: string) => {
    if (target === "callgraph" || target === "screen") {
      if (currentProject) openProject(currentProject.id, target === "screen" ? "screen" : "graph");
      else go({ view: target === "screen" ? "devices" : "projects" });
      return;
    }
    if ((VIEWS as readonly string[]).includes(target)) go({ view: target as View });
  };

  const infraTabs: Array<{
    id: View;
    label: string;
    icon: React.ComponentType<{ className?: string }>;
    extra?: React.ReactNode;
  }> = [
    {
      id: "devices",
      label: t("Device Center"),
      icon: MonitorSmartphoneIcon,
      extra: onlineDevices > 0 && (
        <span className="rounded bg-emerald-500/15 px-1 text-[10px] text-emerald-700 tabular-nums dark:text-emerald-300">
          {onlineDevices}
        </span>
      ),
    },
    {
      id: "hosts",
      label: t("Hosts"),
      icon: ServerIcon,
      extra: hosts.length > 0 && (
        <span className="text-muted-foreground text-[10px] tabular-nums">
          {hosts.filter((h) => h.online).length}/{hosts.length}
        </span>
      ),
    },
    { id: "toolkit", label: t("Toolkit"), icon: SwordsIcon },
    {
      id: "setup",
      label: t("Setup / Doctor"),
      icon: StethoscopeIcon,
      extra: setupAlert && (
        <span
          role="img"
          aria-label={setupAlertText}
          title={setupAlertText}
          className={cn("size-2 rounded-full", setupAlert === "error" ? "bg-red-500" : "animate-pulse bg-amber-500")}
        />
      ),
    },
  ];

  return (
    <section
      aria-label={t("RevLab workbench")}
      className="relative flex flex-1 flex-col gap-3 pb-10"
      onDragEnter={onDragEnter}
      onDragLeave={onDragLeave}
      onDragOver={(e) => isFileDrag(e) && e.preventDefault()}
      onDrop={onDrop}
    >
      {/* Header */}
      <div className="flex flex-wrap items-end justify-between gap-2">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold tracking-tight">
            <BinaryIcon className="size-5" />
            RevLab
          </h1>
          <p className="text-muted-foreground text-sm">
            {t(
              "One project per sample: its call graph, bound emulator, live screen and AI tasks stay together. Devices, hosts and tools are shared infrastructure.",
            )}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Link
            href={
              activeProject ? `/function/studio?target=${encodeURIComponent(activeProject.id)}` : "/function/studio"
            }
            className="inline-flex h-8 items-center gap-1.5 rounded-md border px-3 font-medium text-sm hover:bg-accent"
          >
            <NotebookTabsIcon className="size-3.5" />
            {t("Research Studio")}
          </Link>
          <Button
            size="sm"
            variant="outline"
            className="h-8"
            disabled={refreshing}
            onClick={() => void load({ withCatalog: true })}
          >
            <RefreshCwIcon className={cn("size-3.5", refreshing && "animate-spin")} />
            {t("Refresh")}
          </Button>
          <Button size="sm" variant="outline" className="h-8" onClick={() => setQuickStartOpen(true)}>
            <PlusIcon className="size-3.5" />
            {t("Add host")}
          </Button>
        </div>
      </div>

      {/* Top navigation: projects (primary) | infrastructure (secondary) */}
      <nav
        aria-label={t("RevLab sections")}
        className="flex flex-wrap items-center justify-between gap-2 border-b pb-2"
      >
        <div className="inline-flex h-9 items-center gap-0.5 rounded-lg bg-muted p-0.5 text-sm">
          <button
            type="button"
            aria-current={view === "projects" ? "page" : undefined}
            onClick={() => go({ view: "projects" })}
            className={cn(
              "inline-flex h-8 items-center gap-1.5 rounded-md px-3 font-medium transition-colors",
              view === "projects" ? "bg-background shadow-sm" : "text-muted-foreground hover:text-foreground",
            )}
          >
            <LayoutGridIcon className="size-4" />
            {t("Projects")}
            <Badge variant="secondary" className="h-4 px-1 text-[10px] tabular-nums">
              {projects.length}
            </Badge>
          </button>
          {currentProject && (
            <button
              type="button"
              aria-current={view === "workspace" ? "page" : undefined}
              onClick={() => openProject(currentProject.id, view === "workspace" ? sub : undefined)}
              title={t("Back to the current project workspace")}
              className={cn(
                "inline-flex h-8 max-w-72 items-center gap-1.5 rounded-md px-3 font-medium transition-colors",
                view === "workspace"
                  ? "bg-background text-indigo-700 shadow-sm dark:text-indigo-300"
                  : "text-muted-foreground hover:text-foreground",
              )}
            >
              <FolderIcon className="size-4 shrink-0" />
              <span className="truncate font-mono text-[13px]">
                {present(currentProject.package_name) ?? targetLabel(currentProject)}
              </span>
              {projectAiState(currentProject) === "running" && <PulseDot />}
            </button>
          )}
        </div>
        <div className="flex flex-wrap items-center gap-0.5 text-xs">
          {infraTabs.map(({ id, label, icon: Icon, extra }) => (
            <button
              key={id}
              type="button"
              aria-current={view === id ? "page" : undefined}
              onClick={() => go({ view: id })}
              className={cn(
                "inline-flex h-7 items-center gap-1.5 rounded-md px-2 transition-colors",
                view === id ? "bg-muted text-foreground font-medium" : "text-muted-foreground hover:text-foreground",
              )}
            >
              <Icon className="size-3.5" />
              {label}
              {extra}
            </button>
          ))}
        </div>
      </nav>

      {view !== "workspace" && (
        <ReadinessBar
          status={status}
          hosts={hosts}
          devicesOnline={status?.devices_online ?? onlineDevices}
          samplesCount={projects.length}
          proxyAddr={proxyAddr}
          caBusy={caBusy}
          onNavigate={onReadinessNavigate}
          onDownloadCA={() => void downloadCA()}
          onUpload={() => openSampleSheet()}
        />
      )}

      {needsHostSetup && view !== "workspace" && (
        <HostdQuickStart
          refreshing={refreshing}
          onRefresh={() => void load()}
          onOpenDoctor={() => go({ view: "setup" })}
        />
      )}

      {disabled && (
        <div className="text-muted-foreground flex items-center gap-2 rounded-lg border p-4 text-sm">
          <AlertTriangleIcon className="size-4 text-amber-500" />
          {t(
            "RevLab is turned off on this server. Enable it in the server config to register host daemons and devices.",
          )}
        </div>
      )}

      {MOCK && (
        <div className="text-muted-foreground rounded-lg border p-4 text-sm">
          {t("RevLab needs the ARTEX backend; mock mode shows the toolkit catalog only.")}
        </div>
      )}

      {errorList.length > 0 && (
        <div className="space-y-0.5 rounded-lg border border-red-500/40 bg-red-500/5 px-3 py-2 text-xs text-red-600 dark:text-red-400">
          {errorList.map(([key, msg]) => (
            <div key={key}>
              <span className="font-semibold">/revlab/{key}</span>: {msg}
            </div>
          ))}
        </div>
      )}

      {view === "projects" && (
        <div className="flex flex-col gap-5">
          <BusinessProjectsPanel
            projects={businessProjects}
            targets={projects}
            devices={devices}
            loading={!loaded}
            activeBusinessProjectId={activeBusinessProjectId}
            onSelectBusinessProject={setActiveBusinessProjectId}
            onProjectsChange={setBusinessProjects}
            onOpenTarget={(targetId, nextSub) => openProject(targetId, nextSub)}
            onUploadToProject={(bpId, source) => openSampleSheet(source, bpId)}
          />
          <ProjectList
            projects={(() => {
              if (!activeBusinessProjectId) return projects;
              const bp = businessProjects.find((p) => p.id === activeBusinessProjectId);
              if (!bp) return projects;
              const allowed = new Set(bp.objects.map((o) => o.target_id));
              return projects.filter((t) => allowed.has(t.id));
            })()}
            devices={devices}
            loading={!loaded}
            activeProjectId={currentProject?.id}
            canPickFromDevice={pickableDevices.length > 0}
            onOpen={(p) => openProject(p.id)}
            onLaunchTask={(p) => openLaunchTask({ target: p })}
            onDelete={deleteProject}
            onNewFromDevice={() => openSampleSheet("device", activeBusinessProjectId)}
            onUpload={() => openSampleSheet("upload", activeBusinessProjectId)}
          />
        </div>
      )}

      {view === "workspace" &&
        (activeProject ? (
          <ProjectWorkspace
            key={activeProject.id}
            project={activeProject}
            projects={projects}
            devices={devices}
            hosts={hosts}
            tools={tools}
            proxyAddr={proxyAddr}
            sub={sub}
            onSubChange={setSub}
            screenOverrideKey={screenOverrideKey}
            onClearScreenOverride={() => setScreenOverrideKey(null)}
            tasksReloadKey={tasksReloadKey}
            onBack={() => go({ view: "projects" })}
            onSwitchProject={(id) => openProject(id, sub)}
            onBindDevice={(d) => void bindDevice(activeProject, d)}
            onPatchProject={(patch) => patchProject(activeProject.id, patch)}
            onAddSample={(source) => openSampleSheet(source)}
            onDelete={() => setPendingDelete(activeProject)}
            onLaunchTask={openLaunchTask}
            onDeviceStatus={onDeviceStatus}
            onOpenDeviceCenter={() => go({ view: "devices" })}
            businessProject={(() => {
              // Only label the research tab as scoped when the active business project
              // actually owns this sample; otherwise the badge would claim an isolation it doesn't have.
              const bp = businessProjects.find((p) => p.id === activeBusinessProjectId);
              return bp?.objects.some((o) => o.target_id === activeProject.id) ? bp : null;
            })()}
          />
        ) : (
          <div className="text-muted-foreground flex min-h-[320px] items-center justify-center gap-2 text-sm">
            <Loader2Icon className="size-4 animate-spin" />
            {t("Loading project…")}
          </div>
        ))}

      {view === "devices" && (
        <DeviceCenter
          devices={devices}
          hosts={hosts}
          targets={projects}
          loading={!loaded}
          refreshing={refreshing}
          proxyAddr={proxyAddr}
          onRefresh={() => load()}
          onOpenScreen={openScreen}
          onDeviceUpdated={upsertDevice}
          onRequestUpload={() => openSampleSheet("upload")}
          onShowQuickStart={() => setQuickStartOpen(true)}
          onSamplePulled={onSampleAdded}
          onAppLaunched={onAppLaunched}
        />
      )}

      {view === "hosts" && (
        <div className="flex flex-col gap-3">
          {hosts.length > 0 && (
            <div className="flex justify-end">
              <Button size="sm" variant="outline" className="h-8" onClick={() => setQuickStartOpen(true)}>
                <PlusIcon className="size-3.5" />
                {t("Add another host")}
              </Button>
            </div>
          )}
          <HostSelector
            hosts={hosts}
            loading={!loaded}
            selectedHostId={selectedHostId}
            onSelectHost={setSelectedHostId}
            onHostUpdated={(h) => setHosts((prev) => prev.map((x) => (x.id === h.id ? h : x)))}
            onRefreshAll={() => void load()}
            onOpenDevice={(hostId, device) => openScreen({ ...device, host_id: device.host_id ?? hostId })}
          />
        </div>
      )}

      {view === "setup" && (
        <EnvironmentDoctor
          hosts={hosts}
          onHostUpdated={(h) => setHosts((prev) => prev.map((x) => (x.id === h.id ? h : x)))}
          onReportChange={(r) => {
            if (r.host_id && r.host_id === doctor?.host_id) setDoctor(r);
          }}
        />
      )}

      {view === "toolkit" && <ToolkitPanel tools={tools} hosts={hosts} loading={!loaded} />}

      <Sheet open={uploadOpen} onOpenChange={setUploadOpen}>
        <SheetContent
          className={cn("w-full overflow-y-auto", sampleSource === "device" ? "sm:max-w-3xl" : "sm:max-w-lg")}
        >
          <SheetHeader>
            <SheetTitle>{t("New project")}</SheetTitle>
            <SheetDescription>
              {sampleSource === "device"
                ? t(
                    "Pick an app installed on an online emulator or phone: pull its APK for analysis, or launch it straight into debugging.",
                  )
                : t(
                    "APK / AAB / DEX / IPA / Mach-O / ELF / .so / PE / DLL. The format picks the host and toolchain.",
                  )}{" "}
              {t("A sample that already exists (same SHA-256) opens its existing project.")}
            </SheetDescription>
          </SheetHeader>
          <div className="px-4 pb-4">
            <SampleSourcePanel
              devices={devices}
              source={sampleSource}
              onSourceChange={setSampleSource}
              initialDeviceKey={(() => {
                const bound = currentProject ? boundDeviceOf(currentProject, devices) : undefined;
                return bound ? deviceKey(bound) : undefined;
              })()}
              onSampleAdded={onSampleAdded}
              onAppLaunched={onAppLaunched}
              onRefreshDevices={() => load()}
              onOpenDeviceCenter={() => {
                setUploadOpen(false);
                go({ view: "devices" });
              }}
              listClassName="max-h-[calc(100vh-280px)]"
            />
          </div>
        </SheetContent>
      </Sheet>

      {launchReq && (
        <LaunchTaskDialog
          {...launchReq}
          open
          onOpenChange={(open) => {
            if (!open) setLaunchReq(null);
          }}
          onCreated={(task, info) => {
            if (info.targetId) {
              const project = projects.find((p) => p.id === info.targetId);
              patchProject(info.targetId, {
                active_task_id: task.id,
                active_task_status: task.status || "running",
                task_ids: [...new Set([task.id, ...(project?.task_ids ?? [])])],
              });
            }
            setTasksReloadKey((k) => k + 1);
            void load();
          }}
        />
      )}

      <DeleteProjectDialog
        project={pendingDelete}
        onOpenChange={(open) => !open && setPendingDelete(null)}
        onConfirm={deleteProject}
      />

      <Dialog open={quickStartOpen} onOpenChange={setQuickStartOpen}>
        <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-4xl">
          <DialogHeader>
            <DialogTitle>{t("Add a RevLab host")}</DialogTitle>
            <DialogDescription>
              {t(
                "revlab-hostd runs next to your emulators and RE tools on macOS / Windows / Linux and registers here by heartbeat.",
              )}
            </DialogDescription>
          </DialogHeader>
          <HostdQuickStart variant="inline" />
        </DialogContent>
      </Dialog>
    </section>
  );
}

// ---------------------------------------------------------------------------
// Project workspace
// ---------------------------------------------------------------------------

function useProjectTasks(project: RevlabTarget, reloadKey: number) {
  const [tasks, setTasks] = React.useState<RevlabProjectTask[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState<string | null>(null);
  const [tick, setTick] = React.useState(0);
  // Only the identity fields matter for the fallback path; avoid refetching on every 15s target poll.
  const ref = React.useRef(project);
  ref.current = project;
  const serverRunning = isRunningTaskStatus(project.active_task_status);

  // biome-ignore lint/correctness/useExhaustiveDependencies: reloadKey / tick / active task are refetch triggers.
  React.useEffect(() => {
    let cancelled = false;
    listProjectTasks(ref.current)
      .then((list) => {
        if (cancelled) return;
        setTasks(list);
        setError(null);
      })
      .catch((e: unknown) => {
        if (!cancelled) setError(errText(e));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [project.id, reloadKey, tick, project.active_task_id, project.active_task_status]);

  const running = tasks.some((x) => isRunningTaskStatus(x.status) && !x.paused) || serverRunning;
  React.useEffect(() => {
    if (!running) return;
    const id = setInterval(() => {
      if (document.visibilityState === "visible") setTick((n) => n + 1);
    }, TASK_POLL_MS);
    return () => clearInterval(id);
  }, [running]);

  return { tasks, loading, error, running, reload: () => setTick((n) => n + 1) };
}

/**
 * Dynamic-hit / cross-validation counts for the overview workflow pipeline.
 * Fetched only while the overview is visible and only when something that can change
 * them changes (task start/finish, node or flow count from the 15s target poll,
 * call-graph reload) — no timer of its own. dynamic_only keeps the payload to hit nodes.
 */
function useProjectGraphSignals(
  project: RevlabTarget,
  enabled: boolean,
  running: boolean,
  reloadKey: number,
): WorkflowGraphSignals {
  // Tagged with the project id so a switch never shows the previous project's counts.
  const [signals, setSignals] = React.useState<WorkflowGraphSignals & { forId?: string }>({ loading: true });

  // biome-ignore lint/correctness/useExhaustiveDependencies: running / counts / reloadKey are refetch triggers.
  React.useEffect(() => {
    if (!enabled) return;
    let cancelled = false;
    setSignals((prev) => ({ ...prev, loading: true }));
    getCallGraph(project.id, { dynamicOnly: true })
      .then((data) => {
        if (cancelled) return;
        const hitNodes = data.nodes.filter((n) => n.hit_count > 0);
        const hitIds = new Set(hitNodes.map((n) => n.id));
        const crossFlowCount = (data.flows ?? []).filter((flow) =>
          [...(flow.node_ids ?? []), flow.entry_node_id ?? "", ...(flow.sink_node_ids ?? [])].some((id) =>
            hitIds.has(id),
          ),
        ).length;
        setSignals({
          forId: project.id,
          dynamicHitCount: data.stats?.dynamic_nodes ?? hitNodes.length,
          dynamicHitTruncated: Boolean(data.truncated),
          crossFlowCount,
          mappedSymbolCount: hitNodes.filter((n) => Boolean(n.semantic_name?.trim())).length,
          loading: false,
        });
      })
      .catch(() => {
        // A project without a graph yet (404 / empty) just means no dynamic hits; keep the pipeline usable.
        if (!cancelled)
          setSignals({
            forId: project.id,
            dynamicHitCount: 0,
            crossFlowCount: 0,
            mappedSymbolCount: 0,
            loading: false,
          });
      });
    return () => {
      cancelled = true;
    };
  }, [project.id, enabled, running, reloadKey, project.node_count, project.flow_count]);

  return signals.forId === project.id ? signals : { loading: true };
}

function taskHref(id: string): string {
  return `/function/tasks/detail?id=${encodeURIComponent(id)}`;
}

interface ProjectWorkspaceProps {
  project: RevlabTarget;
  projects: RevlabTarget[];
  devices: RevlabDevice[];
  hosts: RevlabHost[];
  tools: RevlabTool[];
  proxyAddr: string;
  sub: WorkspaceSub;
  onSubChange: (sub: string) => void;
  screenOverrideKey: string | null;
  onClearScreenOverride: () => void;
  tasksReloadKey: number;
  onBack: () => void;
  onSwitchProject: (id: string) => void;
  onBindDevice: (device: RevlabDevice | null) => void;
  onPatchProject: (patch: Partial<RevlabTarget>) => void;
  onAddSample: (source: "upload" | "device") => void;
  onDelete: () => void;
  onLaunchTask: (req: LaunchTaskRequest) => void;
  onDeviceStatus: (key: string, s: DeviceControlState) => void;
  onOpenDeviceCenter: () => void;
  /** Business project this sample is being viewed under (R02 scoping), if any. */
  businessProject?: RevlabBusinessProject | null;
}

function ProjectWorkspace({
  project,
  projects,
  devices,
  hosts,
  tools,
  proxyAddr,
  sub,
  onSubChange,
  screenOverrideKey,
  onClearScreenOverride,
  tasksReloadKey,
  onBack,
  onSwitchProject,
  onBindDevice,
  onPatchProject,
  onAddSample,
  onDelete,
  onLaunchTask,
  onDeviceStatus,
  onOpenDeviceCenter,
  businessProject,
}: ProjectWorkspaceProps) {
  const { tasks, loading: tasksLoading, error: tasksError, running, reload } = useProjectTasks(project, tasksReloadKey);
  const [research, setResearch] = React.useState<RevlabResearchWorkspace | null>(null);
  const [researchLoading, setResearchLoading] = React.useState(true);
  const [researchError, setResearchError] = React.useState<string | null>(null);
  const [researchTick, setResearchTick] = React.useState(0);
  const [graphReloadKey, setGraphReloadKey] = React.useState(0);
  // Separate from graphReloadKey on purpose: that one is part of CallGraph's `key`, and bumping it
  // after a trace would remount the graph and drop the operator's filters (CallGraph already
  // refetches itself). This tick only tells the overview signals to refetch.
  const [dynamicTraceTick, setDynamicTraceTick] = React.useState(0);
  const [focusGraphNodeId, setFocusGraphNodeId] = React.useState<string | null>(null);
  const graphSignals = useProjectGraphSignals(project, sub === "overview", running, graphReloadKey + dynamicTraceTick);

  // biome-ignore lint/correctness/useExhaustiveDependencies: researchTick forces manual retry
  React.useEffect(() => {
    if (MOCK) {
      setResearch({ target_id: project.id, research_goal: project.research_goal ?? "", lines: [] });
      setResearchLoading(false);
      return;
    }
    let cancelled = false;
    setResearchLoading(true);
    setResearchError(null);
    void getProjectResearch(project.id)
      .then((ws) => {
        if (!cancelled) setResearch(ws);
      })
      .catch((e: unknown) => {
        if (!cancelled) {
          if (isMissingRouteError(e)) {
            setResearch({ target_id: project.id, research_goal: project.research_goal ?? "", lines: [] });
          } else {
            setResearchError(errText(e));
          }
        }
      })
      .finally(() => {
        if (!cancelled) setResearchLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [project.id, researchTick]);

  const handleResearchChange = React.useCallback(
    (next: RevlabResearchWorkspace) => {
      setResearch(next);
      const entryCount = next.lines.reduce((sum, l) => sum + l.entries.length, 0);
      const checkpointCount = next.lines.reduce(
        (sum, l) => sum + l.entries.filter((e) => e.kind === "checkpoint").length,
        0,
      );
      onPatchProject({
        research_goal: next.research_goal,
        research_line_count: next.lines.length,
        research_entry_count: entryCount,
        research_checkpoint_count: checkpointCount,
      });
    },
    [onPatchProject],
  );

  const handleResearchGoalSaved = React.useCallback(
    (goal: string) => {
      setResearch((prev) =>
        prev ? { ...prev, research_goal: goal } : { target_id: project.id, research_goal: goal, lines: [] },
      );
      onPatchProject({ research_goal: goal });
    },
    [project.id, onPatchProject],
  );

  const handleCiteFromCodeReader = React.useCallback(
    async (citation: string, summary?: string) => {
      try {
        let targetLineId = research?.lines[0]?.id;
        let nextLines = research?.lines ?? [];
        if (!targetLineId) {
          const createdLine = await createResearchLine(project.id, { title: "主线" });
          targetLineId = createdLine.id;
          nextLines = [createdLine];
        }
        const entry = await createResearchEntry(project.id, targetLineId, {
          kind: "fact",
          title: summary ? `代码定位：${summary}` : `代码证据：${citation}`,
          body: summary ? `${summary}\n来源：${citation}` : `引自代码与符号阅读器：${citation}`,
          source: citation,
        });
        handleResearchChange({
          target_id: project.id,
          research_goal: research?.research_goal ?? project.research_goal ?? "",
          lines: nextLines.map((l) => (l.id === targetLineId ? { ...l, entries: [...l.entries, entry] } : l)),
        });
        toast.success(t("Added to project research notes"), {
          description: citation,
          action: { label: t("View research thread"), onClick: () => onSubChange("research") },
        });
      } catch (e) {
        toast.error(t("Failed to add research note: {error}", { error: errText(e) }));
      }
    },
    [project.id, project.research_goal, research, handleResearchChange, onSubChange],
  );

  const boundDevice = boundDeviceOf(project, devices);
  const launch = () =>
    onLaunchTask({
      target: project,
      researchGoal: research?.research_goal || project.research_goal || undefined,
    });
  const researchEntryTotal = research
    ? research.lines.reduce((sum, l) => sum + l.entries.length, 0)
    : (project.research_entry_count ?? 0);
  const runningTasks = tasks.filter((x) => isRunningTaskStatus(x.status) && !x.paused);
  const runningId =
    runningTasks[0]?.id ?? (isRunningTaskStatus(project.active_task_status) ? project.active_task_id : undefined);
  const latest = tasks[0];

  return (
    <div className="flex flex-col gap-3">
      {/* Project header bar */}
      <div className="bg-muted/30 flex flex-wrap items-center gap-2 rounded-xl border px-3 py-2">
        <Button size="sm" variant="ghost" className="h-8 px-2" onClick={onBack}>
          <ArrowLeftIcon className="size-4" />
          {t("All projects")}
        </Button>
        <span className="bg-border h-5 w-px" />
        <Select value={project.id} onValueChange={(v) => v && v !== project.id && onSwitchProject(v)}>
          <SelectTrigger className="h-8 max-w-80 min-w-48 text-xs font-semibold" aria-label={t("Switch project")}>
            <FolderIcon className="size-3.5 text-indigo-500" />
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {projects.map((p) => (
              <SelectItem key={p.id} value={p.id} className="text-xs">
                <span className="truncate font-medium">{targetLabel(p)}</span>
                <span className="text-muted-foreground ml-2 font-mono text-[10.5px]">
                  {shortSha(p.sha256)} · {t("{n} nodes", { n: p.node_count ?? 0 })}
                </span>
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Badge variant="outline" className="h-5 px-1.5 font-mono text-[10.5px]">
          {projectKindLabel(project.kind)}
        </Badge>
        <Badge variant="secondary" className="h-5 px-1.5 font-mono text-[10.5px]">
          {project.platform}
        </Badge>
        <span className="text-muted-foreground hidden font-mono text-[11px] xl:inline" title={project.sha256}>
          sha256:{shortSha(project.sha256)}
        </span>

        <div className="ml-auto flex flex-wrap items-center gap-2">
          <DeviceBindSelect devices={devices} project={project} onChange={onBindDevice} />
          {runningId ? (
            <Link
              href={taskHref(runningId)}
              className="inline-flex h-8 items-center gap-1.5 rounded-full border border-emerald-500/40 bg-emerald-500/10 px-3 text-xs font-medium text-emerald-700 hover:bg-emerald-500/15 dark:text-emerald-300"
            >
              <PulseDot />
              {t("AI analysing #{id}", { id: runningId })}
              <span className="opacity-70">· {t("View details")}</span>
            </Link>
          ) : latest ? (
            <>
              <Link
                href={taskHref(latest.id)}
                className="hover:bg-muted inline-flex h-8 items-center gap-1.5 rounded-full border px-3 text-xs"
              >
                <TaskStatusBadge task={latest} />#{latest.id}
              </Link>
              <Button size="sm" className="h-8 bg-indigo-600 text-white hover:bg-indigo-600/90" onClick={launch}>
                <SparklesIcon className="size-3.5" />
                {t("Launch AI analysis")}
              </Button>
            </>
          ) : (
            <Button size="sm" className="h-8 bg-indigo-600 text-white hover:bg-indigo-600/90" onClick={launch}>
              <SparklesIcon className="size-3.5" />
              {t("Launch AI deep analysis")}
            </Button>
          )}
          <Button
            size="icon"
            variant="ghost"
            className="text-muted-foreground size-8 hover:text-red-600"
            title={t("Delete project")}
            aria-label={t("Delete project")}
            onClick={onDelete}
          >
            <Trash2Icon className="size-4" />
          </Button>
        </div>
      </div>

      <Tabs value={sub} onValueChange={onSubChange} className="flex flex-col gap-3">
        <TabsList className="h-auto flex-wrap">
          <TabsTrigger value="overview" className="gap-1.5">
            <LayoutDashboardIcon className="size-3.5" />
            {t("Project overview and settings")}
          </TabsTrigger>
          <TabsTrigger value="code" className="gap-1.5">
            <Code2Icon className="size-3.5" />
            {t("Code and symbols")}
          </TabsTrigger>
          <TabsTrigger value="graph" className="gap-1.5">
            <WaypointsIcon className="size-3.5" />
            {t("Call graph & behavior chains")}
          </TabsTrigger>
          <TabsTrigger value="screen" className="gap-1.5">
            <MonitorPlayIcon className="size-3.5" />
            {t("Bound device & live screen")}
            {boundDevice?.online && <span className="size-1.5 rounded-full bg-emerald-500" />}
          </TabsTrigger>
          <TabsTrigger value="research" className="gap-1.5">
            <GitBranchIcon className="size-3.5" />
            {t("Research threads and evidence index")}
            {researchEntryTotal > 0 && (
              <Badge variant="secondary" className="h-4 px-1 text-[10px]">
                {researchEntryTotal}
              </Badge>
            )}
          </TabsTrigger>
          <TabsTrigger value="tasks" className="gap-1.5">
            <SparklesIcon className="size-3.5" />
            {t("AI tasks")}
            {tasks.length > 0 && (
              <Badge variant="secondary" className="h-4 px-1 text-[10px]">
                {tasks.length}
              </Badge>
            )}
            {running && <PulseDot />}
          </TabsTrigger>
          <TabsTrigger value="report" className="gap-1.5">
            <FileTextIcon className="size-3.5" />
            {t("Consolidated report")}
          </TabsTrigger>
        </TabsList>

        <TabsContent value="overview" className="mt-0">
          <ProjectOverview
            project={project}
            boundDevice={boundDevice}
            hosts={hosts}
            tools={tools}
            tasks={tasks}
            research={research}
            graphSignals={graphSignals}
            onResearchGoalSaved={handleResearchGoalSaved}
            onLaunchTask={onLaunchTask}
            onOpenSub={(nextSub) => onSubChange(nextSub)}
            onAddSample={onAddSample}
            onOpenDeviceCenter={onOpenDeviceCenter}
          />
        </TabsContent>

        <TabsContent value="code" className="mt-0">
          <ProjectCodeReader
            project={project}
            siblingTargets={projects.filter((p) => p.id !== project.id)}
            onJumpToCallGraph={(nodeId) => {
              if (nodeId) setFocusGraphNodeId(nodeId);
              onSubChange("graph");
            }}
            onCiteToResearch={(citation, summary) => void handleCiteFromCodeReader(citation, summary)}
            onLaunchTask={onLaunchTask}
            onSymbolUpdated={() => setGraphReloadKey((k) => k + 1)}
          />
        </TabsContent>

        <TabsContent value="graph" className="mt-0">
          <CallGraph
            key={`${project.id}-${graphReloadKey}`}
            targetId={project.id}
            target={project}
            devices={devices}
            onLaunchTask={onLaunchTask}
            hasActiveTask={running}
            focusNodeId={focusGraphNodeId}
            onDynamicTraceComplete={() => setDynamicTraceTick((k) => k + 1)}
            heightClass="h-[calc(100vh-300px)] min-h-[560px]"
          />
        </TabsContent>

        <TabsContent value="screen" className="mt-0">
          <ProjectScreen
            project={project}
            devices={devices}
            proxyAddr={proxyAddr}
            boundDevice={boundDevice}
            overrideKey={screenOverrideKey}
            onClearOverride={onClearScreenOverride}
            onBindDevice={onBindDevice}
            onDeviceStatus={onDeviceStatus}
            onOpenDeviceCenter={onOpenDeviceCenter}
          />
        </TabsContent>

        <TabsContent value="research" className="mt-0 flex flex-col gap-2">
          {businessProject && (
            <div className="flex flex-wrap items-center gap-2 text-muted-foreground text-xs">
              <Badge
                variant="outline"
                className="gap-1 border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300"
                title={t(
                  "Only research threads for this sample in this business project are shown. Data from other projects is excluded.",
                )}
              >
                <GitBranchIcon className="size-3" />
                {t("Isolated view of current business project")}
              </Badge>
              <span className="truncate">{t("Business project: {name}", { name: businessProject.name })}</span>
            </div>
          )}
          <ProjectResearch
            project={project}
            workspace={research}
            loading={researchLoading}
            error={researchError}
            onWorkspaceChange={handleResearchChange}
            onReload={() => setResearchTick((n) => n + 1)}
            onLaunchTask={onLaunchTask}
          />
        </TabsContent>

        <TabsContent value="tasks" className="mt-0">
          <ProjectTasks
            tasks={tasks}
            loading={tasksLoading}
            error={tasksError}
            running={running}
            onReload={reload}
            onLaunch={launch}
          />
        </TabsContent>

        <TabsContent value="report" className="mt-0">
          <ProjectReport project={project} boundDevice={boundDevice} research={research} tasks={tasks} />
        </TabsContent>
      </Tabs>
    </div>
  );
}

function DeviceBindSelect({
  devices,
  project,
  onChange,
  className,
}: {
  devices: RevlabDevice[];
  project: RevlabTarget;
  onChange: (device: RevlabDevice | null) => void;
  className?: string;
}) {
  const boundKey = project.device_id ? deviceKey({ id: project.device_id, host_id: project.host_id }) : "none";
  const bound = boundDeviceOf(project, devices);
  // A bound device the hosts no longer report still needs an entry, or the Select shows blank.
  const missingBound = !!project.device_id && !bound;
  return (
    <Select
      value={bound ? deviceKey(bound) : boundKey}
      onValueChange={(v) => {
        if (!v) return;
        if (v === "none") onChange(null);
        else {
          const d = devices.find((x) => deviceKey(x) === v);
          if (d) onChange(d);
        }
      }}
    >
      <SelectTrigger className={cn("h-8 w-56 text-xs", className)} aria-label={t("Bound device")}>
        <SmartphoneIcon className="size-3.5" />
        <SelectValue />
      </SelectTrigger>
      <SelectContent>
        <SelectItem value="none" className="text-xs">
          {t("No device bound")}
        </SelectItem>
        {missingBound && (
          <SelectItem value={boundKey} className="text-xs" disabled>
            {project.device_id} · {t("not reported by any host")}
          </SelectItem>
        )}
        {devices.map((d) => (
          <SelectItem key={deviceKey(d)} value={deviceKey(d)} className="text-xs">
            <span className={cn("size-1.5 rounded-full", d.online ? "bg-emerald-500" : "bg-neutral-400")} />
            <span className="truncate">{d.name}</span>
            <span className="text-muted-foreground ml-1">
              {kindMeta(d.kind).label} · {present(d.host_name) ?? d.host_id}
              {!d.online && ` · ${t("offline")}`}
            </span>
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}

function ProjectScreen({
  project,
  devices,
  proxyAddr,
  boundDevice,
  overrideKey,
  onClearOverride,
  onBindDevice,
  onDeviceStatus,
  onOpenDeviceCenter,
}: {
  project: RevlabTarget;
  devices: RevlabDevice[];
  proxyAddr: string;
  boundDevice?: RevlabDevice;
  overrideKey: string | null;
  onClearOverride: () => void;
  onBindDevice: (device: RevlabDevice | null) => void;
  onDeviceStatus: (key: string, s: DeviceControlState) => void;
  onOpenDeviceCenter: () => void;
}) {
  const override = overrideKey ? devices.find((d) => deviceKey(d) === overrideKey) : undefined;
  const shown = override ?? boundDevice;
  const onStatus = React.useCallback(
    (s: DeviceControlState) => {
      if (shown) onDeviceStatus(deviceKey(shown), s);
    },
    [shown, onDeviceStatus],
  );

  const callout = override ? (
    <div className="flex flex-wrap items-center gap-2 rounded-lg border border-indigo-500/40 bg-indigo-500/5 px-3 py-2 text-xs">
      <MonitorPlayIcon className="size-4 text-indigo-500" />
      {t("Previewing {device}, which is not this project's bound device.", { device: override.name })}
      <div className="ml-auto flex gap-1.5">
        <Button
          size="sm"
          className="h-7"
          onClick={() => {
            onBindDevice(override);
            onClearOverride();
          }}
        >
          {t("Bind to this project")}
        </Button>
        <Button size="sm" variant="outline" className="h-7" onClick={onClearOverride}>
          {t("Back to bound device")}
        </Button>
      </div>
    </div>
  ) : !boundDevice || !boundDevice.online ? (
    <div className="flex flex-wrap items-center gap-2 rounded-lg border border-amber-500/40 bg-amber-500/5 px-3 py-2 text-xs">
      <AlertTriangleIcon className="size-4 text-amber-500" />
      {boundDevice
        ? t("The bound device {device} is offline. Start it in Device Center or bind another one.", {
            device: boundDevice.name,
          })
        : t("No device is bound to this project yet. Pick one to mirror it here every time you open the project.")}
      <div className="ml-auto flex items-center gap-1.5">
        <DeviceBindSelect devices={devices} project={project} onChange={onBindDevice} className="h-7" />
        <Button size="sm" variant="outline" className="h-7" onClick={onOpenDeviceCenter}>
          <MonitorSmartphoneIcon className="size-3.5" />
          {t("Device Center")}
        </Button>
      </div>
    </div>
  ) : null;

  return (
    <div className="flex flex-col gap-3">
      {callout}
      <div className="rounded-xl border p-4">
        {shown?.online ? (
          <DeviceScreen
            key={deviceKey(shown)}
            hostId={shown.host_id ?? ""}
            deviceId={shown.id}
            device={shown}
            proxyAddr={proxyAddr}
            onStatusChange={onStatus}
          />
        ) : (
          <div className="text-muted-foreground flex min-h-[420px] flex-col items-center justify-center gap-3 text-center text-sm">
            <SmartphoneIcon className="size-10 opacity-40" />
            <span className="max-w-md">
              {t("Bind an online emulator or phone to watch and take over the app while you work on this sample.")}
            </span>
          </div>
        )}
      </div>
    </div>
  );
}

function formatTokens(n: number | undefined): string {
  if (n === undefined) return "—";
  return new Intl.NumberFormat(intlLocale, { notation: "compact", maximumFractionDigits: 1 }).format(n);
}

function formatWhen(v: string | number | undefined): string {
  const ms = timeValue(v);
  return ms ? new Date(ms).toLocaleString(intlLocale) : "—";
}

function findingsTotal(f: RevlabProjectTask["findings"]): number | undefined {
  if (typeof f === "number") return f;
  if (!f) return undefined;
  return (f.critical ?? 0) + (f.high ?? 0) + (f.medium ?? 0) + (f.low ?? 0);
}

function TaskStatusBadge({ task }: { task: RevlabProjectTask }) {
  if (task.paused || task.status === "paused") {
    return <Badge className="h-5 bg-amber-500/15 px-1.5 text-amber-700 dark:text-amber-300">{t("Paused")}</Badge>;
  }
  if (isRunningTaskStatus(task.status)) {
    return (
      <Badge className="h-5 gap-1.5 bg-emerald-500/15 px-1.5 text-emerald-700 dark:text-emerald-300">
        <PulseDot />
        {t("Running")}
      </Badge>
    );
  }
  if (task.status === "done")
    return (
      <Badge variant="secondary" className="h-5 px-1.5">
        {t("Completed")}
      </Badge>
    );
  if (task.status === "failed" || task.status === "timeout") {
    return <Badge className="h-5 bg-red-500/15 px-1.5 text-red-700 dark:text-red-300">{t("Failed")}</Badge>;
  }
  return (
    <Badge variant="outline" className="h-5 px-1.5">
      {task.status}
    </Badge>
  );
}

function ProjectTasks({
  tasks,
  loading,
  error,
  running,
  onReload,
  onLaunch,
}: {
  tasks: RevlabProjectTask[];
  loading: boolean;
  error: string | null;
  running: boolean;
  onReload: () => void;
  onLaunch: () => void;
}) {
  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-2">
        <Button size="sm" className="h-8 bg-indigo-600 text-white hover:bg-indigo-600/90" onClick={onLaunch}>
          <SparklesIcon className="size-3.5" />
          {t("Launch new AI analysis task")}
        </Button>
        <Button size="sm" variant="outline" className="h-8" onClick={onReload} disabled={loading}>
          <RefreshCwIcon className={cn("size-3.5", loading && "animate-spin")} />
          {t("Refresh")}
        </Button>
        {running && (
          <span className="text-muted-foreground flex items-center gap-1.5 text-xs">
            <PulseDot />
            {t("Auto-refreshing every 6s while a task runs")}
          </span>
        )}
      </div>

      {error && (
        <div className="rounded-lg border border-red-500/40 bg-red-500/5 px-3 py-2 text-xs text-red-600 dark:text-red-400">
          {error}
        </div>
      )}

      {loading && tasks.length === 0 ? (
        <div className="text-muted-foreground flex min-h-[200px] items-center justify-center gap-2 text-sm">
          <Loader2Icon className="size-4 animate-spin" />
          {t("Loading tasks…")}
        </div>
      ) : tasks.length === 0 ? (
        <div className="text-muted-foreground flex min-h-[220px] flex-col items-center justify-center gap-3 rounded-xl border border-dashed text-center text-sm">
          <SparklesIcon className="size-8 opacity-40" />
          <span className="max-w-md">
            {t(
              "No AI task linked to this project yet. Launch one and its results flow into this project's call graph.",
            )}
          </span>
        </div>
      ) : (
        <div className="grid gap-2.5 md:grid-cols-2 xl:grid-cols-3">
          {tasks.map((task) => {
            const findings = findingsTotal(task.findings);
            const goalsTotal = task.goals_total ?? 0;
            const goalsMet = task.goals_met ?? 0;
            return (
              <article key={task.id} className="flex flex-col gap-2 rounded-xl border p-3">
                <div className="flex items-start gap-2">
                  <div className="min-w-0 flex-1">
                    <div className="truncate text-sm font-semibold" title={task.name}>
                      {present(task.name) ?? t("Untitled task")}
                    </div>
                    <div className="text-muted-foreground font-mono text-[11px]">#{task.id}</div>
                  </div>
                  <TaskStatusBadge task={task} />
                </div>
                <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-0.5 text-xs">
                  <dt className="text-muted-foreground">{t("Tokens")}</dt>
                  <dd className="tabular-nums">
                    {formatTokens(typeof task.tokens === "number" ? task.tokens : undefined)}
                  </dd>
                  <dt className="text-muted-foreground">{t("Goals")}</dt>
                  <dd className="flex items-center gap-2 tabular-nums">
                    {goalsTotal > 0 ? (
                      <>
                        {goalsMet}/{goalsTotal}
                        <span className="bg-muted h-1.5 flex-1 overflow-hidden rounded-full">
                          <span
                            className="block h-full rounded-full bg-emerald-500"
                            style={{ width: `${Math.min(100, (goalsMet / goalsTotal) * 100)}%` }}
                          />
                        </span>
                      </>
                    ) : (
                      "—"
                    )}
                  </dd>
                  {findings !== undefined && (
                    <>
                      <dt className="text-muted-foreground">{t("Findings")}</dt>
                      <dd className="tabular-nums">{findings}</dd>
                    </>
                  )}
                  <dt className="text-muted-foreground">{t("Created")}</dt>
                  <dd>{formatWhen(task.created_at)}</dd>
                </dl>
                <Button asChild size="sm" variant="outline" className="mt-auto h-7">
                  <Link href={taskHref(task.id)}>
                    <ExternalLinkIcon className="size-3.5" />
                    {t("Open task details")}
                  </Link>
                </Button>
              </article>
            );
          })}
        </div>
      )}
    </div>
  );
}
