"use client";

import * as React from "react";

import Link from "next/link";

import {
  ActivityIcon,
  AlertTriangleIcon,
  ArrowLeftIcon,
  ArrowRightIcon,
  BinaryIcon,
  ChevronDownIcon,
  ChevronLeftIcon,
  ChevronUpIcon,
  Code2Icon,
  CrosshairIcon,
  ExternalLinkIcon,
  FileTextIcon,
  FolderIcon,
  GitBranchIcon,
  LayoutDashboardIcon,
  LayoutGridIcon,
  Loader2Icon,
  LockIcon,
  MonitorPlayIcon,
  MonitorSmartphoneIcon,
  MoreHorizontalIcon,
  NotebookTabsIcon,
  PlusIcon,
  RefreshCwIcon,
  SearchIcon,
  ServerIcon,
  SmartphoneIcon,
  SparklesIcon,
  StethoscopeIcon,
  SwordsIcon,
  Trash2Icon,
  UnlockIcon,
  WaypointsIcon,
} from "lucide-react";
import { toast } from "sonner";

import { AnalysisOutcomePanel } from "@/components/revlab/analysis-outcome-panel";
import type { AnalysisIntent } from "@/components/revlab/analysis-runs";
import { type AnalysisMode, analysisScopeKey, taskState } from "@/components/revlab/analysis-summary";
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
  getTopicCallGraph,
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
import { isNodeDynamicallyVerified, resolveGraphCoverage } from "@/components/revlab/contract-utils";
import { progressCounts } from "@/components/revlab/detail-availability";
import type { DeviceAppLaunch } from "@/components/revlab/device-app-picker";
import { DeviceCenter } from "@/components/revlab/device-center";
import { deviceKey, isAppPickableDevice, kindMeta, present, targetLabel } from "@/components/revlab/device-meta";
import { DeviceScreen } from "@/components/revlab/device-screen";
import { EnvironmentDoctor } from "@/components/revlab/environment-doctor";
import { GlobalSearchDialog } from "@/components/revlab/global-search-dialog";
import { HostSelector } from "@/components/revlab/host-selector";
import {
  LaunchTaskDialog,
  type LaunchTaskRequest,
  useLaunchTaskRequests,
} from "@/components/revlab/launch-task-dialog";
import { resolveActivityTabNavigation } from "@/components/revlab/layout-utils";
import { LocatorWorkbench } from "@/components/revlab/locator-workbench";
import { ProjectCodeReader } from "@/components/revlab/project-code-reader";
import {
  boundDeviceOf,
  DeleteProjectDialog,
  isRunningTaskStatus,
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
import { RuntimeExperimentDock } from "@/components/revlab/runtime-experiment-dock";
import { RuntimeSessionProvider } from "@/components/revlab/runtime-session-context";
import { defaultSampleSource, type SampleSource, SampleSourcePanel } from "@/components/revlab/sample-source";
import { StructInspectorPanel } from "@/components/revlab/struct-inspector";
import { ToolkitPanel } from "@/components/revlab/toolkit-panel";
import type {
  CallGraphNode,
  DeviceControlState,
  DoctorReport,
  RevlabBusinessProject,
  RevlabDevice,
  RevlabDiffOverlay,
  RevlabHost,
  RevlabIDELayoutPreset,
  RevlabPlaybook,
  RevlabProjectTask,
  RevlabResearchWorkspace,
  RevlabStatus,
  RevlabTarget,
  RevlabTool,
  RevlabTopicLens,
} from "@/components/revlab/types";
import { UnifiedTimelinePanel } from "@/components/revlab/unified-timeline";
import { visibleProjects } from "@/components/revlab/visible-projects";
import type { WorkflowGraphSignals, WorkflowOpenOptions, WorkflowSub } from "@/components/revlab/workflow-pipeline";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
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
const SUBS = [
  "overview",
  "code",
  "graph",
  "structs",
  "locator",
  "timeline",
  "screen",
  "research",
  "tasks",
  "report",
] as const;
const SUB_QUERY_VALUES = [...SUBS, "device"] as const;
type WorkspaceSub = (typeof SUBS)[number];

function normalizeWorkspaceSub(raw: string | null | undefined): WorkspaceSub | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (trimmed === "device") return "screen";
  return SUBS.includes(trimmed as WorkspaceSub) ? (trimmed as WorkspaceSub) : null;
}

const LS_LAST_PROJECT = "revlab:last_project_id";
const LS_LAST_SUB = "revlab:project_sub";
const LS_LAST_BP = "revlab:last_business_project_id";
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
  const [subParam] = useQueryState("sub", "overview", SUB_QUERY_VALUES);
  const [bpParam] = useQueryState("bp", "");
  const view = viewParam as View;
  const sub: WorkspaceSub = normalizeWorkspaceSub(subParam) ?? "overview";

  const [status, setStatus] = React.useState<RevlabStatus | null>(null);
  const [hosts, setHosts] = React.useState<RevlabHost[]>([]);
  const [devicesDirect, setDevicesDirect] = React.useState<RevlabDevice[]>([]);
  const [rawTargets, setRawTargets] = React.useState<RevlabTarget[]>([]);
  const [businessProjects, setBusinessProjects] = React.useState<RevlabBusinessProject[]>([]);
  const [activeBusinessProjectId, setActiveBusinessProjectId] = React.useState<string | null>(bpParam || null);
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
  const [analysisIntent, setAnalysisIntent] = React.useState<AnalysisIntent>();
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
  // P1-09: Per-resource monotonic request-seq guards so older overlapping 15s polls
  // NEVER clobber fresher manual refresh data.
  const loadSeqRef = React.useRef<Record<LoadKey, number>>({
    status: 0,
    hosts: 0,
    devices: 0,
    targets: 0,
    catalog: 0,
  });
  const loadCallSeqRef = React.useRef(0);
  const doctorSeqRef = React.useRef(0);
  const bpInitialMountRef = React.useRef(true);

  const selectBusinessProject = React.useCallback((nextId: string | null) => {
    const normalized = nextId?.trim() || null;
    setActiveBusinessProjectId(normalized);
    lsSet(LS_LAST_BP, normalized);
    updateQuery({ bp: normalized }, "replace");
  }, []);

  // Restore local preferences and LS_LAST_BP ONLY on initial mount (not on browser Back).
  // biome-ignore lint/correctness/useExhaustiveDependencies: intentionally runs once on initial mount.
  React.useEffect(() => {
    setLastProjectId(lsGet(LS_LAST_PROJECT));
    setLocalBindings(readLocalBindings());
    if (!bpParam) {
      const savedBp = lsGet(LS_LAST_BP);
      if (savedBp) setActiveBusinessProjectId(savedBp);
    }
    bpInitialMountRef.current = false;
  }, []);

  React.useEffect(() => {
    if (bpParam) {
      setActiveBusinessProjectId(bpParam);
      lsSet(LS_LAST_BP, bpParam);
    } else if (!bpInitialMountRef.current) {
      setActiveBusinessProjectId(null);
    }
  }, [bpParam]);

  // Clear deleted/invalid ?bp= or stored business project ID once businessProjects have loaded.
  React.useEffect(() => {
    if (!loaded || errors.targets || !activeBusinessProjectId) return;
    if (!businessProjects.some((bp) => bp.id === activeBusinessProjectId)) {
      selectBusinessProject(null);
    }
  }, [loaded, errors.targets, activeBusinessProjectId, businessProjects, selectBusinessProject]);

  // If the user opened /function/revlab?view=projects&project=<bpId> directly, adopt it as business project.
  React.useEffect(() => {
    if (!loaded || bpParam || view !== "projects" || !projectParam) return;
    if (businessProjects.some((bp) => bp.id === projectParam)) {
      selectBusinessProject(projectParam);
    }
  }, [loaded, bpParam, view, projectParam, businessProjects, selectBusinessProject]);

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

  const load = React.useCallback(async (opts?: { withCatalog?: boolean }): Promise<boolean> => {
    if (MOCK) {
      setLoaded(true);
      return true;
    }
    const callSeq = ++loadCallSeqRef.current;
    setRefreshing(true);
    const fresh: { hosts?: RevlabHost[] } = {};
    const seqs: Partial<Record<LoadKey, number>> = {
      status: ++loadSeqRef.current.status,
      hosts: ++loadSeqRef.current.hosts,
      devices: ++loadSeqRef.current.devices,
      targets: ++loadSeqRef.current.targets,
    };
    const jobs: Array<[LoadKey, number, () => Promise<void>]> = [
      [
        "status",
        seqs.status as number,
        async () => {
          const next = await getStatus();
          if (seqs.status === loadSeqRef.current.status) setStatus(next);
        },
      ],
      [
        "hosts",
        seqs.hosts as number,
        async () => {
          const next = await listHosts();
          if (seqs.hosts === loadSeqRef.current.hosts) {
            fresh.hosts = next;
            setHosts(next);
          }
        },
      ],
      [
        "devices",
        seqs.devices as number,
        async () => {
          const next = await listDevices();
          if (seqs.devices === loadSeqRef.current.devices) setDevicesDirect(next);
        },
      ],
      [
        "targets",
        seqs.targets as number,
        async () => {
          const list = await listTargets();
          if (seqs.targets !== loadSeqRef.current.targets) return;
          setRawTargets(list.filter((x) => !deletedIds.current.has(x.id)));
          try {
            const bps = await listBusinessProjects();
            if (seqs.targets === loadSeqRef.current.targets) setBusinessProjects(bps);
          } catch (e) {
            if (!isMissingRouteError(e)) throw e;
          }
        },
      ],
    ];
    if (opts?.withCatalog) {
      const catSeq = ++loadSeqRef.current.catalog;
      seqs.catalog = catSeq;
      jobs.push([
        "catalog",
        catSeq,
        async () => {
          const next = await listCatalog();
          if (catSeq === loadSeqRef.current.catalog) setTools(next);
        },
      ]);
    }
    const results = await Promise.allSettled(jobs.map(([, , fn]) => fn()));
    // The doctor badge needs a host that is online: an offline host's report marks
    // everything missing. Silent on failure (older servers have no /doctor).
    const badgeHost = fresh.hosts?.find((h) => h.online);
    if (badgeHost) {
      const docSeq = ++doctorSeqRef.current;
      getDoctorReport({ hostId: badgeHost.id })
        .then((rep) => {
          if (docSeq === doctorSeqRef.current) setDoctor(rep);
        })
        .catch(() => {
          if (docSeq === doctorSeqRef.current) setDoctor(null);
        });
    } else if (fresh.hosts) {
      doctorSeqRef.current += 1;
      setDoctor(null);
    }
    setErrors((prev) => {
      const next = { ...prev };
      results.forEach((r, i) => {
        const [key, seq] = jobs[i];
        if (seq !== loadSeqRef.current[key]) return;
        if (r.status === "rejected") next[key] = errText(r.reason);
        else delete next[key];
      });
      return next;
    });
    setLoaded(true);
    if (callSeq === loadCallSeqRef.current) {
      setRefreshing(false);
    }
    return results.every((r) => r.status === "fulfilled");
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
    const urlProject = params.get("project")?.trim();
    const urlSub = normalizeWorkspaceSub(params.get("sub"));
    if (urlProject && projects.some((p) => p.id === urlProject)) {
      const storedSub = normalizeWorkspaceSub(lsGet(LS_LAST_SUB));
      const targetSub = urlSub ?? storedSub ?? "overview";
      go({ view: "workspace", project: urlProject, sub: targetSub }, "replace");
      return;
    }
    const last = lsGet(LS_LAST_PROJECT);
    const lastExists = !!last && projects.some((p) => p.id === last);
    const legacy = legacyTabView(params.get("tab"));
    if (legacy && legacy.view !== "workspace") {
      go({ view: legacy.view }, "replace");
    } else if (lastExists && last) {
      const storedSub = normalizeWorkspaceSub(lsGet(LS_LAST_SUB));
      const restoredSub = legacy?.sub ?? urlSub ?? storedSub ?? "overview";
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

  // Carry only the draft, never a device selection or an implicit task creation.
  const launchTargetId = launchReq?.target?.id ?? launchReq?.targetId;
  const openAnalysis = (goal: string) => {
    if (!launchReq || !launchTargetId) return;
    const projectId =
      businessProjects.find(
        (bp) => bp.id === activeBusinessProjectId && bp.objects.some((object) => object.target_id === launchTargetId),
      )?.id ?? "";
    const mode = launchReq.analysisMode ?? (launchReq.researchLine ? "feature" : "full");
    const line = mode === "feature" ? launchReq.researchLine : undefined;
    if (
      (launchReq.businessProjectId !== undefined && launchReq.businessProjectId !== projectId) ||
      (mode === "feature" && (!line?.id || line.target_id !== launchTargetId || (line.project_id ?? "") !== projectId))
    ) {
      toast.error(t("Analysis scope mismatch"));
      return;
    }
    setAnalysisIntent({
      targetId: launchTargetId,
      projectId,
      mode,
      lineId: line?.id,
      goal,
      strategy: launchReq.analysisStrategy ?? "auto",
      consume: () => setAnalysisIntent(undefined),
    });
    setLaunchReq(null);
    openProject(launchTargetId, "overview");
  };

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

  const deleteProject = async (project: RevlabTarget, detachIds: readonly string[]) => {
    try {
      await deleteTarget(project.id, detachIds);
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

  const inWorkspace = view === "workspace";
  const sectionRef = React.useRef<HTMLElement | null>(null);
  const [workspaceTopPx, setWorkspaceTopPx] = React.useState<number>(48);

  React.useLayoutEffect(() => {
    if (!inWorkspace) return;
    const el = sectionRef.current;
    if (!el) return;
    const measure = () => {
      const top = Math.max(0, Math.round(el.getBoundingClientRect().top));
      setWorkspaceTopPx((prev) => (prev === top ? prev : top));
    };
    measure();
    const ro = new ResizeObserver(measure);
    if (el.parentElement?.parentElement) ro.observe(el.parentElement.parentElement);
    if (el.parentElement) ro.observe(el.parentElement);
    const mo = new MutationObserver(measure);
    if (el.parentElement?.parentElement) {
      mo.observe(el.parentElement.parentElement, { childList: true, subtree: true });
    }
    window.addEventListener("resize", measure);
    return () => {
      ro.disconnect();
      mo.disconnect();
      window.removeEventListener("resize", measure);
    };
  }, [inWorkspace]);

  return (
    <section
      ref={sectionRef}
      aria-label={t("RevLab workbench")}
      data-content-padding={inWorkspace ? "false" : undefined}
      style={inWorkspace ? { height: `calc(100dvh - ${workspaceTopPx}px)` } : undefined}
      className={cn("relative flex min-w-0 flex-1 flex-col", inWorkspace ? "min-h-0 overflow-hidden" : "gap-3 pb-10")}
      onDragEnter={onDragEnter}
      onDragLeave={onDragLeave}
      onDragOver={(e) => isFileDrag(e) && e.preventDefault()}
      onDrop={onDrop}
    >
      {/* Header & Top Navigation: hidden inside the full-viewport IDE workspace */}
      {!inWorkspace && (
        <>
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
                  onClick={() => openProject(currentProject.id, undefined)}
                  title={t("Back to the current project workspace")}
                  className="inline-flex h-8 max-w-72 items-center gap-1.5 rounded-md px-3 font-medium text-muted-foreground transition-colors hover:text-foreground"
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
                    view === id
                      ? "bg-muted text-foreground font-medium"
                      : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  <Icon className="size-3.5" />
                  {label}
                  {extra}
                </button>
              ))}
            </div>
          </nav>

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

          {needsHostSetup && (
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
        </>
      )}

      {view === "projects" && (
        <div className="flex flex-col gap-5">
          <BusinessProjectsPanel
            projects={businessProjects}
            targets={projects}
            devices={devices}
            loading={!loaded}
            activeBusinessProjectId={activeBusinessProjectId}
            onSelectBusinessProject={selectBusinessProject}
            onProjectsChange={setBusinessProjects}
            onOpenTarget={(targetId, nextSub, bpId) => {
              if (bpId) selectBusinessProject(bpId);
              openProject(targetId, nextSub);
            }}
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
            analysisIntent={analysisIntent}
            key={analysisScopeKey(
              activeProject.id,
              businessProjects.find(
                (bp) => bp.id === activeBusinessProjectId && bp.objects.some((o) => o.target_id === activeProject.id),
              )?.id,
            )}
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
            onNavigateView={(nextView) => go({ view: nextView })}
            onRefreshAll={() => load({ withCatalog: true })}
            onSwitchProject={(id) => openProject(id, sub)}
            onBindDevice={(d) => {
              setScreenOverrideKey(null);
              void bindDevice(activeProject, d);
            }}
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
          <div className="text-muted-foreground flex flex-1 items-center justify-center gap-2 text-sm">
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
          onRefresh={async () => {
            await load();
          }}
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

      {view === "toolkit" && (
        <ToolkitPanel
          tools={tools}
          hosts={hosts}
          loading={!loaded}
          error={errors.catalog}
          onRetry={() => void load({ withCatalog: true })}
        />
      )}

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
              onRefreshDevices={async () => {
                await load();
              }}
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
          onOpenAnalysis={projects.some((project) => project.id === launchTargetId) ? openAnalysis : undefined}
          open
          onOpenChange={(open) => {
            if (!open) setLaunchReq(null);
          }}
          onCreated={(task, info) => {
            if (info.targetId) {
              const project = projects.find((p) => p.id === info.targetId);
              patchProject(info.targetId, {
                active_task_id: task.id,
                active_task_status: taskState(task),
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

function useProjectTasks(project: RevlabTarget, reloadKey: number, projectId: string) {
  const [tasks, setTasks] = React.useState<RevlabProjectTask[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState<string | null>(null);
  const ref = React.useRef(project);
  ref.current = project;
  const reqSeqRef = React.useRef(0);
  const mountedRef = React.useRef(true);
  const linkedIds = JSON.stringify(project.task_ids ?? []);

  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      reqSeqRef.current += 1;
    };
  }, []);

  const fetchTasks = React.useCallback(async (): Promise<boolean> => {
    const seq = ++reqSeqRef.current;
    try {
      const list = await listProjectTasks(ref.current, projectId);
      if (!mountedRef.current || seq !== reqSeqRef.current) return true;
      setTasks(list.map((task) => ({ ...task, status: taskState(task) })));
      setError(null);
      return true;
    } catch (e: unknown) {
      if (mountedRef.current && seq === reqSeqRef.current) {
        setTasks([]);
        setError(errText(e));
      }
      return false;
    } finally {
      if (mountedRef.current && seq === reqSeqRef.current) {
        setLoading(false);
      }
    }
  }, [projectId]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: reloadKey / active task are refetch triggers.
  React.useEffect(() => {
    setLoading(true);
    void fetchTasks();
  }, [project.id, reloadKey, linkedIds, project.active_task_id, project.active_task_status, fetchTasks]);

  const running = tasks.some((task) => task.status === "running");
  const poll = running || !!error || tasks.some((task) => task.status === "created" || task.status === "queued");

  // P1-10: Sequential setTimeout poll scheduled strictly AFTER previous fetch finishes,
  // with exponential backoff on errors so slow (>6s) responses are never starved.
  React.useEffect(() => {
    if (!poll) return;
    let cancelled = false;
    let inFlight = false;
    let timer: ReturnType<typeof setTimeout> | null = null;
    let consecutiveErrors = 0;

    const scheduleNext = () => {
      if (cancelled) return;
      if (timer) clearTimeout(timer);
      const delay = consecutiveErrors === 0 ? TASK_POLL_MS : Math.min(TASK_POLL_MS * 2 ** consecutiveErrors, 30_000);
      timer = setTimeout(async () => {
        timer = null;
        if (cancelled) return;
        if (document.visibilityState !== "visible") return;
        inFlight = true;
        try {
          const ok = await fetchTasks();
          if (cancelled) return;
          consecutiveErrors = ok ? 0 : Math.min(consecutiveErrors + 1, 4);
        } finally {
          inFlight = false;
        }
        scheduleNext();
      }, delay);
    };

    const onVisibility = () => {
      if (!cancelled && document.visibilityState === "visible" && !timer && !inFlight) {
        scheduleNext();
      }
    };

    scheduleNext();
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [poll, fetchTasks]);

  return { tasks, loading, error, running, reload: fetchTasks };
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
  const [retryTick, setRetryTick] = React.useState(0);

  const retry = React.useCallback(() => {
    setRetryTick((n) => n + 1);
  }, []);

  // biome-ignore lint/correctness/useExhaustiveDependencies: running / counts / reloadKey / retryTick are refetch triggers.
  React.useEffect(() => {
    if (!enabled) return;
    let cancelled = false;
    setSignals({ forId: project.id, loading: true, error: null });
    Promise.all([
      getCallGraph(project.id, { dynamicOnly: true }),
      getTopicCallGraph(project.id, "feature-trace").catch(() => null),
    ])
      .then(([data, topic]) => {
        if (cancelled) return;
        const verifiedIds = new Set<string>();
        const mappedVerifiedIds = new Set<string>();
        for (const n of data.nodes) {
          if (isNodeDynamicallyVerified(n)) {
            verifiedIds.add(n.id);
            if (n.semantic_name?.trim()) mappedVerifiedIds.add(n.id);
          }
        }
        if (topic) {
          for (const tn of topic.nodes) {
            if (isNodeDynamicallyVerified(tn)) {
              verifiedIds.add(tn.id);
              if (tn.semantic_name?.trim()) mappedVerifiedIds.add(tn.id);
            }
          }
        }
        const crossFlowCount = (data.flows ?? []).filter((flow) =>
          [...(flow.node_ids ?? []), flow.entry_node_id ?? "", ...(flow.sink_node_ids ?? [])].some((id) =>
            verifiedIds.has(id),
          ),
        ).length;
        const coverage = resolveGraphCoverage(data.stats, topic?.stats);
        if (!coverage) throw new Error(t("Failed to read graph signals (retryable)"));
        setSignals({
          forId: project.id,
          totalNodeCount: coverage.total,
          dynamicHitCount: coverage.verified,
          crossFlowCount,
          mappedSymbolCount: mappedVerifiedIds.size,
          protectionSummary: topic?.protection_summary ?? project.protection_summary ?? null,
          loading: false,
          error: null,
        });
      })
      .catch((e: unknown) => {
        // NEVER zero out counts on fetch failure — surface an explicit retryable error state.
        if (!cancelled) {
          setSignals({ forId: project.id, loading: false, error: errText(e) });
        }
      });
    return () => {
      cancelled = true;
    };
  }, [project.id, enabled, running, reloadKey, retryTick, project.node_count, project.flow_count]);

  const current = signals.forId === project.id ? signals : { loading: true, error: null };
  return { ...current, onRetry: retry };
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
  onNavigateView: (view: View) => void;
  onRefreshAll: () => Promise<boolean>;
  onSwitchProject: (id: string) => void;
  onBindDevice: (device: RevlabDevice | null) => void;
  onPatchProject: (patch: Partial<RevlabTarget>) => void;
  onAddSample: (source: "upload" | "device") => void;
  onDelete: () => void;
  onLaunchTask: (req: LaunchTaskRequest) => void;
  analysisIntent?: AnalysisIntent;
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
  onNavigateView,
  onRefreshAll,
  onSwitchProject,
  onBindDevice,
  onPatchProject,
  onAddSample,
  onDelete,
  onLaunchTask: launchTask,
  analysisIntent,
  onDeviceStatus,
  onOpenDeviceCenter,
  businessProject,
}: ProjectWorkspaceProps) {
  const {
    tasks,
    loading: tasksLoading,
    error: tasksError,
    running,
    reload,
  } = useProjectTasks(project, tasksReloadKey, businessProject?.id ?? "");
  const [research, setResearch] = React.useState<RevlabResearchWorkspace | null>(null);
  const modeKey = analysisScopeKey(project.id, businessProject?.id);
  const [modePref, setModePref] = React.useState<{ key: string; mode: AnalysisMode }>({
    key: modeKey,
    mode: lsGet(modeKey) === "feature" ? "feature" : "full",
  });
  const analysisMode: AnalysisMode =
    modePref.key === modeKey ? modePref.mode : lsGet(modeKey) === "feature" ? "feature" : "full";
  const changeMode = (mode: AnalysisMode) => {
    lsSet(modeKey, mode);
    setModePref({ key: modeKey, mode });
  };
  const [researchLoading, setResearchLoading] = React.useState(true);
  const [researchLoaded, setResearchLoaded] = React.useState(false);
  const [researchError, setResearchError] = React.useState<string | null>(null);
  const [workspaceRefreshing, setWorkspaceRefreshing] = React.useState(false);
  const [workspaceRefreshVersion, setWorkspaceRefreshVersion] = React.useState(0);
  const [graphReloadKey, setGraphReloadKey] = React.useState(0);
  // Independent viewed-task subgraph scope (null = full target graph). Running tasks never hijack this.
  const [activeScopeTaskId, setActiveScopeTaskId] = React.useState<number | null>(null);
  // Separate from graphReloadKey on purpose: that one is part of CallGraph's `key`, and bumping it
  // after a trace would remount the graph and drop the operator's filters (CallGraph already
  // refetches itself). This tick only tells the overview signals to refetch.
  const [dynamicTraceTick, setDynamicTraceTick] = React.useState(0);
  const [focusGraphNodeReq, setFocusGraphNodeReq] = React.useState<{
    nodeId: string;
    seq: number;
    clear?: boolean;
  } | null>(null);
  const [crossFocusReq, setCrossFocusReq] = React.useState<{ seq: number } | null>(null);
  const [structFocusReq, setStructFocusReq] = React.useState<{
    structId?: string;
    fieldOffset?: number;
    seq: number;
  } | null>(null);
  const [researchFocusReq, setResearchFocusReq] = React.useState<{
    lineId?: string;
    entryId?: string;
    seq: number;
  } | null>(null);
  const [timelineFocusReq, setTimelineFocusReq] = React.useState<{ seq: number; requestSeq: number } | null>(null);
  const focusSeqRef = React.useRef(0);
  const [activeLineId, setActiveLineId] = React.useState<string>("");
  const onLaunchTask = React.useCallback(
    (request: LaunchTaskRequest) => {
      const line = request.researchLine ?? research?.lines.find((l) => l.id === activeLineId);
      const mode = request.analysisMode ?? (request.researchLine ? "feature" : analysisMode);
      if (mode === "feature" && !line) {
        toast.error(t("Select a research line to constrain the analysis."));
        onSubChange("research");
        return;
      }
      launchTask({
        ...request,
        analysisMode: mode,
        businessProjectId: request.businessProjectId ?? businessProject?.id,
        researchLine: mode === "feature" ? line : request.researchLine,
        researchGoal:
          mode === "feature"
            ? [request.researchGoal, line?.summary, line?.title].find((value) => Boolean(value))
            : request.researchGoal,
      });
    },
    [activeLineId, analysisMode, businessProject?.id, launchTask, onSubChange, research?.lines],
  );
  const [layoutPreset, setLayoutPreset] = React.useState<RevlabIDELayoutPreset>("focus");
  const [lockSelection, setLockSelection] = React.useState(false);
  const [searchOpen, setSearchOpen] = React.useState(false);
  const [activeLens, setActiveLens] = React.useState<RevlabTopicLens>("feature-trace");
  const [bottomDrawerOpen, setBottomDrawerOpen] = React.useState(false);
  const [narrowResearchOpen, setNarrowResearchOpen] = React.useState(false);
  const [selectedGraphNode, setSelectedGraphNode] = React.useState<CallGraphNode | null>(null);
  const selectedGraphNodeRef = React.useRef<CallGraphNode | null>(null);
  selectedGraphNodeRef.current = selectedGraphNode;
  const handleGraphNodeSelect = React.useCallback((node: CallGraphNode | null) => {
    // Clear stale focusNodeRequest when the user explicitly deselects/closes an open node inspector
    // so remounting CallGraph across IDE layout presets never resurrects a closed inspector.
    if (selectedGraphNodeRef.current && !node) {
      setFocusGraphNodeReq(null);
    }
    setSelectedGraphNode(node);
  }, []);
  const [diffOverlay, setDiffOverlay] = React.useState<RevlabDiffOverlay | null>(null);
  const [appliedPlaybook, setAppliedPlaybook] = React.useState<RevlabPlaybook | null>(null);
  const [lastActiveWorkSub, setLastActiveWorkSub] = React.useState<"graph" | "code" | "research">("graph");
  const [navHistory, setNavHistory] = React.useState<
    Array<{ sub: WorkspaceSub; layoutPreset: RevlabIDELayoutPreset; selectedNodeId: string | null }>
  >(() => [{ sub, layoutPreset: "focus", selectedNodeId: null }]);
  const [navIdx, setNavIdx] = React.useState(0);
  const navSkipRef = React.useRef(false);
  const prevProjectIdRef = React.useRef(project.id);
  const prevSubRef = React.useRef<WorkspaceSub>(sub);
  const layoutPresetRef = React.useRef<RevlabIDELayoutPreset>(layoutPreset);
  layoutPresetRef.current = layoutPreset;
  const researchRef = React.useRef<RevlabResearchWorkspace | null>(null);
  researchRef.current = research;
  const researchSeqRef = React.useRef(0);
  const researchMountedRef = React.useRef(true);
  const researchLoadPromiseRef = React.useRef<Promise<RevlabResearchWorkspace | null> | null>(null);
  const graphSignals = useProjectGraphSignals(
    project,
    sub === "overview",
    running,
    graphReloadKey + dynamicTraceTick + workspaceRefreshVersion + tasksReloadKey,
  );

  React.useEffect(() => {
    researchMountedRef.current = true;
    return () => {
      researchMountedRef.current = false;
      researchSeqRef.current += 1;
    };
  }, []);

  // Reset diff overlay, task scope & nav history ONLY when switching to a different project (not on initial mount).
  // biome-ignore lint/correctness/useExhaustiveDependencies: intentionally reset only on project.id change.
  React.useEffect(() => {
    if (prevProjectIdRef.current === project.id) return;
    prevProjectIdRef.current = project.id;
    setDiffOverlay(null);
    setActiveScopeTaskId(null);
    setFocusGraphNodeReq(null);
    setCrossFocusReq(null);
    setStructFocusReq(null);
    setResearchFocusReq(null);
    setTimelineFocusReq(null);
    setSelectedGraphNode(null);
    setAppliedPlaybook(null);
    setNavHistory([{ sub, layoutPreset, selectedNodeId: null }]);
    setNavIdx(0);
  }, [project.id]);

  // Record cross-panel navigation steps for Alt+Left / Alt+Right history (P1-06).
  const currentSelectedNodeId = selectedGraphNode?.id ?? null;
  // biome-ignore lint/correctness/useExhaustiveDependencies: navIdx is updated by this effect and read against prev snapshot.
  React.useEffect(() => {
    if (navSkipRef.current) {
      navSkipRef.current = false;
      return;
    }
    setNavHistory((prev) => {
      const head = prev[navIdx];
      if (
        head &&
        head.sub === sub &&
        head.layoutPreset === layoutPreset &&
        head.selectedNodeId === currentSelectedNodeId
      ) {
        return prev;
      }
      const sliced = prev.slice(0, navIdx + 1);
      const next = [...sliced, { sub, layoutPreset, selectedNodeId: currentSelectedNodeId }].slice(-40);
      setNavIdx(next.length - 1);
      return next;
    });
  }, [sub, layoutPreset, currentSelectedNodeId]);

  const navigateHistory = React.useCallback(
    (delta: number) => {
      const targetIdx = navIdx + delta;
      if (targetIdx < 0 || targetIdx >= navHistory.length) return;
      const entry = navHistory[targetIdx];
      if (!entry) return;
      const viewportWidth = typeof window !== "undefined" ? window.innerWidth : 1440;
      const nav = resolveActivityTabNavigation(entry.layoutPreset, entry.sub, viewportWidth);
      navSkipRef.current = true;
      setNavIdx(targetIdx);
      setLayoutPreset(nav.nextPreset);
      setBottomDrawerOpen(nav.openBottomDrawer);
      setNarrowResearchOpen(nav.openNarrowResearchSheet);
      onSubChange(nav.nextSubTab);
      if (!lockSelection) {
        if (entry.selectedNodeId) {
          setFocusGraphNodeReq({ nodeId: entry.selectedNodeId, seq: ++focusSeqRef.current });
        } else if (currentSelectedNodeId) {
          // Route clearing selection through CallGraph's unified selection-lock guard (P1-07).
          setFocusGraphNodeReq({ nodeId: "", clear: true, seq: ++focusSeqRef.current });
        } else {
          setFocusGraphNodeReq(null);
        }
      }
    },
    [navIdx, navHistory, onSubChange, currentSelectedNodeId, lockSelection],
  );

  const notifySelectionLocked = React.useCallback(() => {
    toast.info(t("Selection is locked. Unlock it from the top-right menu first."));
  }, []);

  const navigateToVisiblePanel = React.useCallback(
    (targetSub: WorkspaceSub) => {
      const viewportWidth = typeof window !== "undefined" ? window.innerWidth : 1440;
      const nav = resolveActivityTabNavigation(layoutPreset, targetSub, viewportWidth);
      if (nav.nextPreset !== layoutPreset) {
        setLayoutPreset(nav.nextPreset);
      }
      if (nav.openBottomDrawer) {
        setBottomDrawerOpen(true);
      }
      if (nav.openNarrowResearchSheet) {
        setNarrowResearchOpen(true);
      }
      onSubChange(nav.nextSubTab);
    },
    [layoutPreset, onSubChange],
  );

  React.useEffect(() => {
    if (sub === "graph" || sub === "code" || sub === "research") {
      setLastActiveWorkSub(sub);
      try {
        window.sessionStorage.setItem(`revlab:last-sub:${project.id}`, sub);
      } catch {
        /* ignore storage errors */
      }
    }
  }, [sub, project.id]);

  React.useEffect(() => {
    try {
      const saved = window.sessionStorage.getItem(`revlab:last-sub:${project.id}`);
      if (saved === "graph" || saved === "code" || saved === "research") {
        setLastActiveWorkSub(saved);
        return;
      }
    } catch {
      /* ignore storage errors */
    }
    setLastActiveWorkSub((project.node_count ?? 0) > 0 ? "graph" : "code");
  }, [project.id, project.node_count]);

  const launchPlaybookTask = React.useCallback(
    (pb: RevlabPlaybook) => {
      const stepLines = (pb.steps ?? [])
        .map((step, idx) => {
          if (typeof step === "string") return `${idx + 1}. ${step}`;
          return `${idx + 1}. ${step.title}${step.description ? `: ${step.description}` : ""}`;
        })
        .join("\n");
      const goalParts = [
        `[${t("Playbook")}: ${pb.title}]`,
        pb.prompt_template?.trim() || pb.summary?.trim() || "",
        stepLines ? `${t("Recommended steps")}:\n${stepLines}` : "",
      ].filter(Boolean);
      onLaunchTask({
        target: project,
        devices,
        researchGoal: goalParts.join("\n\n"),
        template: "custom",
      });
    },
    [devices, onLaunchTask, project],
  );

  const handleApplyPlaybook = React.useCallback(
    (pb: RevlabPlaybook) => {
      setActiveLens(pb.recommended_lens);
      setAppliedPlaybook(pb);
      navigateToVisiblePanel("graph");
      toast.success(t("Switched to recommended lens — launch this playbook task in one click"), {
        description: pb.title,
        action: {
          label: t("Launch playbook task"),
          onClick: () => launchPlaybookTask(pb),
        },
      });
    },
    [launchPlaybookTask, navigateToVisiblePanel],
  );

  const jumpToGraphNode = React.useCallback(
    (nodeId: string) => {
      if (lockSelection) {
        notifySelectionLocked();
        return;
      }
      setFocusGraphNodeReq({ nodeId, seq: ++focusSeqRef.current });
      navigateToVisiblePanel("graph");
    },
    [lockSelection, notifySelectionLocked, navigateToVisiblePanel],
  );

  // Single awaitable research loader (replaces duplicate researchTick so Refresh sends ONE GET /research).
  const loadResearch = React.useCallback(async (): Promise<boolean> => {
    if (MOCK) {
      const ws = { target_id: project.id, research_goal: project.research_goal ?? "", lines: [] };
      setResearch(ws);
      setResearchLoading(false);
      setResearchLoaded(true);
      researchLoadPromiseRef.current = Promise.resolve(ws);
      return true;
    }
    const seq = ++researchSeqRef.current;
    setResearchLoading(true);
    setResearchError(null);
    const p = getProjectResearch(project.id, businessProject?.id)
      .then((ws) => {
        if (researchMountedRef.current && seq === researchSeqRef.current) {
          setResearch(ws);
          setResearchLoaded(true);
        }
        return ws;
      })
      .catch((e: unknown) => {
        if (researchMountedRef.current && seq === researchSeqRef.current) {
          if (isMissingRouteError(e)) {
            const fallback = { target_id: project.id, research_goal: project.research_goal ?? "", lines: [] };
            setResearch(fallback);
            setResearchLoaded(true);
            return fallback;
          }
          setResearchError(errText(e));
        }
        return null;
      })
      .finally(() => {
        if (researchMountedRef.current && seq === researchSeqRef.current) {
          setResearchLoading(false);
        }
      });
    researchLoadPromiseRef.current = p;
    const res = await p;
    return res !== null;
  }, [project.id, project.research_goal, businessProject?.id]);

  // P1-08: Truly awaitable workspace refresh with honest completion/partial-failure toast.
  const handleWorkspaceRefresh = React.useCallback(async () => {
    if (workspaceRefreshing) return;
    setWorkspaceRefreshing(true);
    try {
      const settled = await Promise.allSettled([onRefreshAll(), reload(), loadResearch()]);
      setWorkspaceRefreshVersion((v) => v + 1);
      const allOk = settled.every((r) => r.status === "fulfilled" && r.value !== false);
      if (allOk) {
        toast.success(t("Workspace data refreshed"));
      } else {
        toast.warning(t("Some workspace data failed to refresh; please retry."));
      }
    } finally {
      setWorkspaceRefreshing(false);
    }
  }, [workspaceRefreshing, onRefreshAll, reload, loadResearch]);

  const wsStateStorageKey = `revlab:ws_state:${project.id}:${businessProject?.id ?? "unscoped"}`;

  // Restore workspace IDE state (active line + layout preset) per project + businessProject scope.
  // P0-04: Explicit ?sub= ALWAYS takes precedence over localStorage saved layoutPreset
  // via resolveActivityTabNavigation so saved presets never hide ?sub=tasks / ?sub=report.
  // biome-ignore lint/correctness/useExhaustiveDependencies: restore persisted workspace state once per project + scope key.
  React.useEffect(() => {
    try {
      const raw = window.localStorage.getItem(wsStateStorageKey);
      if (raw) {
        const parsed = JSON.parse(raw) as { lineId?: string; layout?: RevlabIDELayoutPreset };
        setActiveLineId(parsed.lineId ?? "");
        if (parsed.layout) {
          const viewportWidth = typeof window !== "undefined" ? window.innerWidth : 1440;
          const nav = resolveActivityTabNavigation(parsed.layout, sub, viewportWidth);
          setLayoutPreset(nav.nextPreset);
          if (nav.openBottomDrawer) setBottomDrawerOpen(true);
          if (nav.openNarrowResearchSheet) setNarrowResearchOpen(true);
          setNavHistory([{ sub, layoutPreset: nav.nextPreset, selectedNodeId: null }]);
          setNavIdx(0);
        }
      } else {
        setActiveLineId("");
      }
    } catch {
      /* ignore */
    }
  }, [wsStateStorageKey]);

  // P0-04: Ensure URL ?sub= changes (deep-links, browser back/forward) are ALWAYS visibly rendered.
  React.useEffect(() => {
    if (prevSubRef.current === sub) return;
    prevSubRef.current = sub;
    const viewportWidth = typeof window !== "undefined" ? window.innerWidth : 1440;
    const nav = resolveActivityTabNavigation(layoutPresetRef.current, sub, viewportWidth);
    if (nav.nextPreset !== layoutPresetRef.current) {
      setLayoutPreset(nav.nextPreset);
    }
    if (nav.openBottomDrawer) setBottomDrawerOpen(true);
    if (nav.openNarrowResearchSheet) setNarrowResearchOpen(true);
  }, [sub]);

  React.useEffect(() => {
    try {
      window.localStorage.setItem(wsStateStorageKey, JSON.stringify({ lineId: activeLineId, layout: layoutPreset }));
    } catch {
      /* ignore */
    }
  }, [wsStateStorageKey, activeLineId, layoutPreset]);

  // Keep activeLineId valid when research lines load/change (P0 fix: unified active line).
  React.useEffect(() => {
    const lines = research?.lines ?? [];
    if (lines.length === 0) return;
    if (!lines.some((l) => l.id === activeLineId)) {
      setActiveLineId(lines[0].id);
    }
  }, [research?.lines, activeLineId]);

  React.useEffect(() => {
    if (!analysisIntent || sub !== "overview") return;
    if (analysisIntent.targetId !== project.id || analysisIntent.projectId !== (businessProject?.id ?? "")) {
      analysisIntent.consume();
      return;
    }
    if (analysisIntent.mode === "feature") {
      if (!researchLoaded && !researchError) return;
      const line = research?.lines.find(
        (item) =>
          item.id === analysisIntent.lineId &&
          item.target_id === project.id &&
          (item.project_id ?? "") === analysisIntent.projectId,
      );
      if (!line) {
        toast.error(t("Analysis scope mismatch"));
        analysisIntent.consume();
        return;
      }
      setActiveLineId(line.id);
    }
    if (analysisIntent.mode !== analysisMode) {
      lsSet(modeKey, analysisIntent.mode);
      setModePref({ key: modeKey, mode: analysisIntent.mode });
    }
  }, [
    analysisIntent,
    analysisMode,
    modeKey,
    sub,
    project.id,
    businessProject?.id,
    research?.lines,
    researchLoaded,
    researchError,
  ]);

  // Global IDE keyboard shortcuts: Cmd/Ctrl+K (Global Search) & Alt+Left/Right (Nav History).
  // P2-01: Ignore Alt+ArrowLeft/Right inside editable fields, during IME composition, or when dialogs are open.
  React.useEffect(() => {
    const isInputOrModalActive = (e: KeyboardEvent): boolean => {
      if (e.isComposing) return true;
      const el = document.activeElement as HTMLElement | null;
      if (
        el &&
        (el.tagName === "INPUT" ||
          el.tagName === "TEXTAREA" ||
          el.tagName === "SELECT" ||
          el.isContentEditable ||
          el.getAttribute("contenteditable") === "true")
      ) {
        return true;
      }
      if (document.querySelector('[role="dialog"][data-state="open"], [role="alertdialog"][data-state="open"]')) {
        return true;
      }
      return false;
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setSearchOpen((v) => !v);
      } else if (
        e.altKey &&
        !e.ctrlKey &&
        !e.metaKey &&
        !e.shiftKey &&
        e.keyCode !== 229 &&
        (e.key === "ArrowLeft" || e.key === "ArrowRight")
      ) {
        if (isInputOrModalActive(e)) return;
        e.preventDefault();
        navigateHistory(e.key === "ArrowLeft" ? -1 : 1);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [navigateHistory]);

  const activeResearchLine = React.useMemo(
    () => (research?.lines ?? []).find((l) => l.id === activeLineId) ?? research?.lines[0],
    [research?.lines, activeLineId],
  );
  const activeLineEntries = React.useMemo(() => activeResearchLine?.entries ?? [], [activeResearchLine]);

  React.useEffect(() => {
    setResearchLoaded(false);
    void loadResearch();
  }, [loadResearch]);

  const handleResearchChange = React.useCallback(
    (next: RevlabResearchWorkspace) => {
      setResearch(next);
      setResearchLoaded(true);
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
        let currentWs = researchRef.current;
        if (!researchLoaded) {
          const pending = researchLoadPromiseRef.current;
          if (pending) {
            currentWs = await pending;
          }
          if (!currentWs) {
            currentWs = await getProjectResearch(project.id, businessProject?.id);
            setResearch(currentWs);
            setResearchLoaded(true);
          }
        }
        const lines = currentWs?.lines ?? [];
        let targetLineId =
          (activeLineId && lines.some((l) => l.id === activeLineId) ? activeLineId : undefined) ?? lines[0]?.id;
        let nextLines = lines;
        if (!targetLineId) {
          const createdLine = await createResearchLine(project.id, { title: "主线" }, businessProject?.id);
          targetLineId = createdLine.id;
          nextLines = [...lines, createdLine];
          setActiveLineId(createdLine.id);
        }
        const entry = await createResearchEntry(
          project.id,
          targetLineId,
          {
            kind: "fact",
            title: summary ? `代码定位：${summary}` : `代码证据：${citation}`,
            body: summary ? `${summary}\n来源：${citation}` : `引自代码与符号阅读器：${citation}`,
            source: citation,
          },
          businessProject?.id,
        );
        const mergedLines = nextLines.some((l) => l.id === targetLineId)
          ? nextLines.map((l) =>
              l.id === targetLineId ? { ...l, entries: [...l.entries.filter((e) => e.id !== entry.id), entry] } : l,
            )
          : nextLines;
        handleResearchChange({
          target_id: project.id,
          research_goal: currentWs?.research_goal ?? project.research_goal ?? "",
          lines: mergedLines,
        });
        const jumpLineId = targetLineId;
        const jumpEntryId = entry.id;
        toast.success(t("Added to project research notes"), {
          description: citation,
          action: {
            label: t("View research thread"),
            onClick: () => {
              setActiveLineId(jumpLineId);
              setResearchFocusReq({ lineId: jumpLineId, entryId: jumpEntryId, seq: ++focusSeqRef.current });
              navigateToVisiblePanel("research");
            },
          },
        });
      } catch (e) {
        toast.error(t("Failed to add research note: {error}", { error: errText(e) }));
      }
    },
    [
      project.id,
      project.research_goal,
      businessProject?.id,
      researchLoaded,
      activeLineId,
      handleResearchChange,
      navigateToVisiblePanel,
    ],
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
  const runningTasks = tasks.filter((x) => taskState(x) === "running");
  const runningId = runningTasks[0]?.id;
  const selectedProjectTargets = React.useMemo(() => {
    if (!businessProject) return projects;
    const allowed = new Set(businessProject.objects.map((o) => o.target_id));
    const scoped = projects.filter((p) => allowed.has(p.id));
    return scoped.length > 0 ? scoped : projects;
  }, [businessProject, projects]);

  const isMobileTarget =
    project.platform === "android" ||
    project.platform === "ios" ||
    project.kind === "apk" ||
    project.kind === "aab" ||
    project.kind === "dex" ||
    project.kind === "ipa";

  type ActivityRailItem = {
    id: WorkspaceSub;
    label: string;
    title: string;
    icon: React.ComponentType<{ className?: string }>;
    indicator?: "online" | "running" | "mobile";
    count?: number;
    muted?: boolean;
  };

  const activityPillars: Array<{
    id: "home" | "analyze" | "research" | "deliver" | "activity";
    label: string;
    items: ActivityRailItem[];
  }> = [
    {
      id: "home",
      label: t("Home"),
      items: [
        { id: "overview", label: t("Overview"), title: t("Project overview and settings"), icon: LayoutDashboardIcon },
      ],
    },
    {
      id: "analyze",
      label: t("Analyze"),
      items: [
        { id: "graph", label: t("Call graph"), title: t("Call graph & behavior chains"), icon: WaypointsIcon },
        { id: "code", label: t("Code"), title: t("Code and symbols"), icon: Code2Icon },
        { id: "structs", label: t("Structs"), title: t("Structs & Protocols"), icon: BinaryIcon },
        { id: "locator", label: t("Locate"), title: t("Locator & Bridges"), icon: CrosshairIcon },
        {
          id: "screen",
          label: t("Device"),
          title: isMobileTarget
            ? t("Bound device & live screen (mobile tool)")
            : t("Bound device & live screen (mobile tool — optional for {platform})", {
                platform: project.platform || project.kind,
              }),
          icon: MonitorPlayIcon,
          indicator: boundDevice?.online ? "online" : isMobileTarget ? "mobile" : undefined,
          muted: !isMobileTarget,
        },
      ],
    },
    {
      id: "research",
      label: t("Research"),
      items: [
        {
          id: "research",
          label: t("Research"),
          title: t("Research threads and evidence index"),
          icon: GitBranchIcon,
          count: researchEntryTotal > 0 ? researchEntryTotal : undefined,
        },
      ],
    },
    {
      id: "deliver",
      label: t("Deliver"),
      items: [{ id: "report", label: t("Report"), title: t("Consolidated report"), icon: FileTextIcon }],
    },
    {
      id: "activity",
      label: t("Activity & Tasks"),
      items: [
        { id: "timeline", label: t("Timeline & Playbooks"), title: t("Timeline & Playbooks"), icon: ActivityIcon },
        {
          id: "tasks",
          label: t("Tasks"),
          title: t("AI tasks"),
          icon: SparklesIcon,
          indicator: running ? "running" : undefined,
          count: tasks.length > 0 ? tasks.length : undefined,
        },
      ],
    },
  ];

  const handleActivitySelect = (nextSub: WorkspaceSub) => {
    navigateToVisiblePanel(nextSub);
  };

  const renderCallGraph = (keySuffix: string) => (
    <CallGraph
      key={`${project.id}-${graphReloadKey}-${keySuffix}`}
      targetId={project.id}
      target={project}
      devices={devices}
      onLaunchTask={onLaunchTask}
      hasActiveTask={running}
      focusNodeRequest={focusGraphNodeReq}
      crossFocusRequest={crossFocusReq}
      selectionLocked={lockSelection}
      scopeTaskId={activeScopeTaskId}
      onClearScopeTask={() => setActiveScopeTaskId(null)}
      onNodeSelect={handleGraphNodeSelect}
      onDynamicTraceComplete={() => setDynamicTraceTick((k) => k + 1)}
      activeLine={activeResearchLine}
      activeLineEntries={activeLineEntries}
      businessProjectId={businessProject?.id}
      onSelectLine={setActiveLineId}
      onResearchMutated={() => void loadResearch()}
      lens={activeLens}
      onLensChange={setActiveLens}
      refreshVersion={workspaceRefreshVersion}
      diffOverlay={diffOverlay}
      onClearDiffOverlay={() => setDiffOverlay(null)}
      heightClass="h-full"
      className="h-full rounded-none border-0"
    />
  );

  const numericTasks = React.useMemo(
    () =>
      tasks
        .map((task) => ({ task, numericId: /^\d+$/.test(task.id) ? Number(task.id) : 0 }))
        .filter((x) => x.numericId > 0),
    [tasks],
  );

  return (
    <RuntimeSessionProvider
      key={JSON.stringify([project.id, project.sha256, businessProject?.id, analysisMode, activeLineId])}
      initialBinding={{
        host_id: project.host_id ?? "",
        device_id: project.device_id ?? "",
        package: project.package_name ?? "",
        branch: "main",
        consent: false,
      }}
    >
      <RuntimeExperimentDock />
      <div
        data-testid="workspace-shell"
        className="flex h-full min-h-0 min-w-0 flex-1 flex-col overflow-hidden bg-background"
      >
        {/* Row 1: Compact 44px Project Context Bar */}
        <header
          data-testid="project-context-bar"
          className="flex h-11 shrink-0 flex-nowrap items-center gap-1.5 overflow-hidden border-b bg-card px-2 xl:px-2.5"
        >
          <div className="flex min-w-0 flex-1 flex-nowrap items-center gap-1 overflow-hidden xl:gap-1.5">
            <Button
              size="icon"
              variant="ghost"
              className="size-7 shrink-0"
              onClick={onBack}
              title={t("All projects")}
              aria-label={t("All projects")}
            >
              <ChevronLeftIcon className="size-4" />
            </Button>

            <Select value={project.id} onValueChange={(v) => v && v !== project.id && onSwitchProject(v)}>
              <SelectTrigger
                className="h-7 w-auto min-w-[60px] max-w-[120px] shrink gap-1 overflow-hidden px-1.5 text-xs font-semibold xl:max-w-[152px] xl:px-2 2xl:max-w-[165px] [&>[data-slot=select-value]]:min-w-0 [&>[data-slot=select-value]]:flex-1 [&>[data-slot=select-value]]:overflow-hidden [&>[data-slot=select-value]]:truncate"
                aria-label={t("Switch project")}
              >
                <FolderIcon className="size-3.5 shrink-0 text-indigo-500" />
                <SelectValue>
                  <span className="truncate">{targetLabel(project)}</span>
                </SelectValue>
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

            {(research?.lines.length ?? 0) > 0 && (
              <Select value={activeResearchLine?.id ?? ""} onValueChange={(v) => v && setActiveLineId(v)}>
                <SelectTrigger
                  className="h-7 w-auto min-w-[56px] max-w-[110px] shrink gap-1 overflow-hidden px-1.5 text-xs xl:max-w-[138px] xl:px-2 2xl:max-w-[155px] [&>[data-slot=select-value]]:min-w-0 [&>[data-slot=select-value]]:flex-1 [&>[data-slot=select-value]]:overflow-hidden [&>[data-slot=select-value]]:truncate"
                  aria-label={t("Active research line")}
                >
                  <GitBranchIcon className="size-3 shrink-0 text-sky-500" />
                  <SelectValue placeholder={t("Research line")}>
                    {activeResearchLine ? (
                      <span className="truncate">
                        {activeResearchLine.title} ({activeResearchLine.entries.length})
                      </span>
                    ) : null}
                  </SelectValue>
                </SelectTrigger>
                <SelectContent>
                  {(research?.lines ?? []).map((l) => (
                    <SelectItem key={l.id} value={l.id} className="text-xs">
                      {l.title} ({l.entries.length})
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            )}

            {(numericTasks.length > 0 || activeScopeTaskId !== null) && (
              <Select
                value={activeScopeTaskId ? String(activeScopeTaskId) : "all"}
                onValueChange={(v) => {
                  if (!v || v === "all") setActiveScopeTaskId(null);
                  else {
                    const parsed = Number.parseInt(v, 10);
                    setActiveScopeTaskId(Number.isFinite(parsed) && parsed > 0 ? parsed : null);
                  }
                }}
              >
                <SelectTrigger
                  data-testid="task-scope-select"
                  className={cn(
                    "h-7 w-auto min-w-[56px] max-w-[105px] shrink gap-1 overflow-hidden px-1.5 text-xs xl:max-w-[128px] xl:px-2 2xl:max-w-[140px] [&>[data-slot=select-value]]:min-w-0 [&>[data-slot=select-value]]:flex-1 [&>[data-slot=select-value]]:overflow-hidden [&>[data-slot=select-value]]:truncate",
                    activeScopeTaskId && "border-indigo-500/50 bg-indigo-500/10 text-indigo-700 dark:text-indigo-300",
                  )}
                  aria-label={t("Call graph task scope")}
                  title={t("Switch call graph scope (full target or task subgraph)")}
                >
                  <WaypointsIcon className="size-3 shrink-0 text-indigo-500" />
                  <SelectValue>
                    <span className="truncate">
                      {activeScopeTaskId
                        ? (() => {
                            const found = numericTasks.find((x) => x.numericId === activeScopeTaskId);
                            const base = t("Task #{id}", { id: activeScopeTaskId });
                            return typeof found?.task.subgraph_node_count === "number"
                              ? `${base} (${found.task.subgraph_node_count})`
                              : base;
                          })()
                        : t("Full graph")}
                    </span>
                  </SelectValue>
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all" className="text-xs">
                    {t("Full graph")}
                  </SelectItem>
                  {numericTasks.map(({ task, numericId }) => (
                    <SelectItem key={task.id} value={String(numericId)} className="text-xs">
                      <span className="font-mono">{t("Task #{id}", { id: numericId })}</span>
                      {typeof task.subgraph_node_count === "number" && (
                        <span className="ml-1.5 font-mono text-[10.5px] text-muted-foreground tabular-nums">
                          ({task.subgraph_node_count})
                        </span>
                      )}
                      {task.name && (
                        <span className="ml-1.5 max-w-[140px] truncate text-[10.5px] text-muted-foreground">
                          · {task.name}
                        </span>
                      )}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            )}

            <Button
              size="sm"
              variant="outline"
              className="h-7 shrink-0 gap-1 px-1.5 text-xs"
              onClick={() => setSearchOpen(true)}
              title={t("Global Workbench Search (Cmd/Ctrl+K)")}
              aria-label={t("Global Workbench Search (Cmd/Ctrl+K)")}
            >
              <SearchIcon className="size-3.5" />
              <kbd className="hidden rounded bg-muted px-1 font-mono text-[10px] text-muted-foreground xl:inline">
                ⌘K
              </kbd>
            </Button>
          </div>

          <div className="flex shrink-0 flex-nowrap items-center gap-1 xl:gap-1.5">
            {/* Compact Layout Preset Dropdown */}
            <Select value={layoutPreset} onValueChange={(v) => setLayoutPreset(v as RevlabIDELayoutPreset)}>
              <SelectTrigger
                className="h-7 w-auto min-w-[58px] max-w-[88px] shrink-0 gap-1 overflow-hidden px-1.5 text-xs xl:max-w-[98px] xl:px-2"
                aria-label={t("IDE layout presets")}
                title={t("IDE layout presets")}
              >
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="focus" className="text-xs">
                  {t("Focus")}
                </SelectItem>
                <SelectItem value="research" className="text-xs">
                  {t("Research")}
                </SelectItem>
                <SelectItem value="reading" className="text-xs">
                  {t("Reading")}
                </SelectItem>
                <SelectItem value="observation" className="text-xs">
                  {t("Observe")}
                </SelectItem>
                <SelectItem value="compare" className="text-xs">
                  {t("Compare")}
                </SelectItem>
              </SelectContent>
            </Select>

            {/* Compact Device Selector */}
            <DeviceBindSelect
              devices={devices}
              project={project}
              onChange={onBindDevice}
              className="h-7 w-auto min-w-[56px] max-w-[100px] shrink gap-1 overflow-hidden px-1.5 text-xs xl:max-w-[132px] xl:px-2 2xl:max-w-[145px] [&>[data-slot=select-value]]:min-w-0 [&>[data-slot=select-value]]:flex-1 [&>[data-slot=select-value]]:overflow-hidden [&>[data-slot=select-value]]:truncate"
            />

            {/* Optional subtle running task indicator */}
            {runningId && (
              <Link
                href={taskHref(runningId)}
                title={t("AI analysing #{id}", { id: runningId })}
                className="inline-flex h-7 shrink-0 items-center gap-1 rounded-md border border-emerald-500/40 bg-emerald-500/10 px-1.5 font-mono text-[11px] font-medium text-emerald-700 hover:bg-emerald-500/15 dark:text-emerald-300"
              >
                <PulseDot />
                <span>#{runningId}</span>
              </Link>
            )}

            {/* ONE Primary CTA in Workspace Chrome */}
            <Button size="sm" variant="default" className="h-7 shrink-0 gap-1 px-2 text-xs xl:px-2.5" onClick={launch}>
              <SparklesIcon className="size-3.5" />
              <span>{t("Launch AI analysis")}</span>
            </Button>

            {/* Workspace Overflow Menu (···) */}
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button
                  size="icon"
                  variant="ghost"
                  className="size-7 shrink-0"
                  title={t("More")}
                  aria-label={t("More")}
                >
                  <MoreHorizontalIcon className="size-4" />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end" className="w-60 text-xs">
                <DropdownMenuLabel className="space-y-0.5 font-normal">
                  <div className="truncate font-semibold text-xs text-foreground">{targetLabel(project)}</div>
                  <div className="truncate font-mono text-[10.5px] text-muted-foreground">
                    {projectKindLabel(project.kind)} · {project.platform} · {shortSha(project.sha256)}
                  </div>
                </DropdownMenuLabel>
                <DropdownMenuSeparator />
                <DropdownMenuItem onSelect={() => onNavigateView("devices")} className="text-xs">
                  <MonitorSmartphoneIcon className="size-3.5" />
                  {t("Device Center")}
                </DropdownMenuItem>
                <DropdownMenuItem onSelect={() => onNavigateView("hosts")} className="text-xs">
                  <ServerIcon className="size-3.5" />
                  {t("Hosts")}
                </DropdownMenuItem>
                <DropdownMenuItem onSelect={() => onNavigateView("toolkit")} className="text-xs">
                  <SwordsIcon className="size-3.5" />
                  {t("Toolkit")}
                </DropdownMenuItem>
                <DropdownMenuItem onSelect={() => onNavigateView("setup")} className="text-xs">
                  <StethoscopeIcon className="size-3.5" />
                  {t("Setup / Doctor")}
                </DropdownMenuItem>
                <DropdownMenuItem asChild className="text-xs">
                  <Link href={`/function/studio?target=${encodeURIComponent(project.id)}`}>
                    <NotebookTabsIcon className="size-3.5" />
                    {t("Research Studio")}
                  </Link>
                </DropdownMenuItem>
                <DropdownMenuSeparator />
                <DropdownMenuItem disabled={navIdx <= 0} onSelect={() => navigateHistory(-1)} className="text-xs">
                  <ArrowLeftIcon className="size-3.5" />
                  {t("Navigate back (Alt+Left)")}
                </DropdownMenuItem>
                <DropdownMenuItem
                  disabled={navIdx >= navHistory.length - 1}
                  onSelect={() => navigateHistory(1)}
                  className="text-xs"
                >
                  <ArrowRightIcon className="size-3.5" />
                  {t("Navigate forward (Alt+Right)")}
                </DropdownMenuItem>
                <DropdownMenuItem onSelect={() => setLockSelection((v) => !v)} className="text-xs">
                  {lockSelection ? <LockIcon className="size-3.5" /> : <UnlockIcon className="size-3.5" />}
                  {lockSelection
                    ? t("Selection locked (click to follow events)")
                    : t("Following selection (click to lock)")}
                </DropdownMenuItem>
                <DropdownMenuItem
                  disabled={workspaceRefreshing}
                  onSelect={() => void handleWorkspaceRefresh()}
                  className="text-xs"
                >
                  <RefreshCwIcon className={cn("size-3.5", workspaceRefreshing && "animate-spin")} />
                  {t("Refresh")}
                </DropdownMenuItem>
                <DropdownMenuSeparator />
                <DropdownMenuItem variant="destructive" onSelect={onDelete} className="text-xs">
                  <Trash2Icon className="size-3.5" />
                  {t("Delete project")}
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </div>
        </header>

        {/* Main IDE Body: Left Activity Rail + Central Workspace Area */}
        <div className="flex min-h-0 min-w-0 flex-1 overflow-hidden">
          {/* Left Activity Rail (48px) — 4 Commercial Workflow Pillars + Activity */}
          <nav
            data-testid="activity-rail"
            aria-label={t("RevLab sections")}
            className="flex w-12 shrink-0 flex-col items-center gap-0.5 overflow-y-auto border-r bg-muted/20 py-1.5"
          >
            {activityPillars.map((pillar, pillarIdx) => (
              <React.Fragment key={pillar.id}>
                {pillarIdx > 0 && (
                  <hr className={cn("my-0.5 h-px w-6 shrink-0 bg-border/70", pillar.id === "activity" && "mt-auto")} />
                )}
                <fieldset
                  aria-label={pillar.label}
                  data-rail-pillar={pillar.id}
                  className="flex shrink-0 flex-col items-center gap-1"
                >
                  {pillar.items.map((item) => {
                    const Icon = item.icon;
                    const isActive =
                      layoutPreset === "focus"
                        ? sub === item.id
                        : (layoutPreset === "research" && (item.id === "graph" || item.id === "research")) ||
                          (layoutPreset === "reading" && (item.id === "code" || item.id === "structs")) ||
                          (layoutPreset === "observation" &&
                            (item.id === "graph" ||
                              item.id === "screen" ||
                              (item.id === "timeline" && bottomDrawerOpen))) ||
                          (layoutPreset === "compare" && (item.id === "report" || item.id === "locator"));
                    return (
                      <button
                        key={item.id}
                        type="button"
                        data-activity-sub={item.id}
                        aria-label={item.label}
                        aria-current={isActive ? "page" : undefined}
                        title={`${pillar.label} · ${item.title}`}
                        onClick={() => handleActivitySelect(item.id)}
                        className={cn(
                          "relative flex size-9 shrink-0 items-center justify-center rounded-md transition-colors",
                          isActive
                            ? "bg-accent text-accent-foreground before:absolute before:inset-y-1.5 before:left-0 before:w-0.5 before:rounded-r before:bg-primary"
                            : item.muted
                              ? "text-muted-foreground/55 hover:bg-muted hover:text-foreground"
                              : "text-muted-foreground hover:bg-muted hover:text-foreground",
                        )}
                      >
                        <Icon className="size-4" />
                        {item.indicator === "online" && (
                          <span className="absolute top-1.5 right-1.5 size-1.5 rounded-full bg-emerald-500" />
                        )}
                        {item.indicator === "mobile" && (
                          <span className="absolute top-1.5 right-1.5 size-1.5 rounded-full bg-sky-500/80" />
                        )}
                        {item.indicator === "running" && (
                          <span className="absolute top-1 right-1">
                            <PulseDot />
                          </span>
                        )}
                        {(!item.indicator || item.indicator === "mobile") && item.count !== undefined && (
                          <span className="absolute right-0.5 bottom-0.5 rounded bg-muted px-0.5 font-mono text-[8.5px] leading-none text-muted-foreground tabular-nums">
                            {item.count > 99 ? "99+" : item.count}
                          </span>
                        )}
                      </button>
                    );
                  })}
                </fieldset>
              </React.Fragment>
            ))}
          </nav>

          {/* Central Workspace Area */}
          <div className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden">
            {appliedPlaybook && (sub === "graph" || layoutPreset === "research" || layoutPreset === "observation") && (
              <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-b border-indigo-500/30 bg-indigo-500/10 px-3 py-1.5 text-xs">
                <div className="flex min-w-0 items-center gap-2">
                  <SparklesIcon className="size-3.5 shrink-0 text-indigo-600 dark:text-indigo-400" />
                  <span className="truncate font-medium text-foreground">
                    {t("Switched to recommended lens for playbook “{title}”", { title: appliedPlaybook.title })}
                  </span>
                </div>
                <div className="flex shrink-0 items-center gap-1.5">
                  <Button
                    size="sm"
                    className="h-6 gap-1 bg-indigo-600 px-2 text-[11px] text-white hover:bg-indigo-600/90"
                    onClick={() => launchPlaybookTask(appliedPlaybook)}
                  >
                    <SparklesIcon className="size-3" />
                    {t("Launch playbook task")}
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    className="h-6 px-1.5 text-[11px]"
                    onClick={() => setAppliedPlaybook(null)}
                  >
                    {t("Dismiss")}
                  </Button>
                </div>
              </div>
            )}
            {layoutPreset === "focus" && (
              <>
                {sub === "graph" && (
                  <div className="min-h-0 min-w-0 flex-1 overflow-hidden">{renderCallGraph("focus")}</div>
                )}

                {sub === "code" && (
                  <div data-testid="code-reader-view" className="min-h-0 min-w-0 flex-1 overflow-y-auto p-3">
                    <ProjectCodeReader
                      key={project.id}
                      project={project}
                      businessProjectId={businessProject?.id ?? ""}
                      siblingTargets={projects.filter((p) => p.id !== project.id)}
                      compact={false}
                      onJumpToCallGraph={(nodeId) => {
                        if (nodeId) jumpToGraphNode(nodeId);
                        else navigateToVisiblePanel("graph");
                      }}
                      onCiteToResearch={(citation, summary) => void handleCiteFromCodeReader(citation, summary)}
                      onLaunchTask={onLaunchTask}
                      onSymbolUpdated={() => setGraphReloadKey((k) => k + 1)}
                    />
                  </div>
                )}

                {sub === "overview" && (
                  <div className="min-h-0 min-w-0 flex-1 overflow-y-auto p-4">
                    <ProjectOverview
                      outcome={
                        <AnalysisOutcomePanel
                          intent={analysisIntent}
                          revision={workspaceRefreshVersion + tasksReloadKey}
                          targetId={project.id}
                          projectId={businessProject?.id}
                          mode={analysisMode}
                          lineId={activeLineId}
                          lines={research?.lines ?? []}
                          onMode={changeMode}
                          onLine={setActiveLineId}
                          onResearch={() => navigateToVisiblePanel("research")}
                          onTask={() => navigateToVisiblePanel("tasks")}
                          onNode={jumpToGraphNode}
                        />
                      }
                      taskStatus={tasksError ? "error" : tasksLoading ? "loading" : "ready"}
                      project={project}
                      businessProjectId={businessProject?.id}
                      boundDevice={boundDevice}
                      hosts={hosts}
                      tools={tools}
                      tasks={tasks}
                      research={research}
                      activeLineId={activeLineId}
                      lastWorkSub={lastActiveWorkSub}
                      graphSignals={graphSignals}
                      onResearchGoalSaved={handleResearchGoalSaved}
                      onLaunchTask={onLaunchTask}
                      onOpenSub={(nextSub: WorkflowSub, opts?: WorkflowOpenOptions) => {
                        if (nextSub === "overview" && opts?.focusIdentity) {
                          const card = document.querySelector('[data-testid="artifact-identity-card"]');
                          if (card instanceof HTMLElement) {
                            card.focus({ preventScroll: true });
                            card.scrollIntoView({ block: "center" });
                          }
                          return;
                        }
                        if (nextSub === "graph" && opts?.focusCross) {
                          setActiveLens("feature-trace");
                          setCrossFocusReq({ seq: ++focusSeqRef.current });
                          navigateToVisiblePanel("graph");
                          return;
                        }
                        navigateToVisiblePanel(nextSub);
                      }}
                      onAddSample={onAddSample}
                      onOpenDeviceCenter={onOpenDeviceCenter}
                      onOpenDoctor={() => onNavigateView("setup")}
                    />
                  </div>
                )}

                {sub === "structs" && (
                  <div data-testid="structs-view" className="min-h-0 min-w-0 flex-1 overflow-y-auto p-4">
                    <StructInspectorPanel
                      key={project.id}
                      target={project}
                      boundDevice={boundDevice}
                      hosts={hosts}
                      focusRequest={structFocusReq}
                      refreshVersion={workspaceRefreshVersion}
                    />
                  </div>
                )}

                {sub === "locator" && (
                  <div className="min-h-0 min-w-0 flex-1 overflow-y-auto p-4">
                    <LocatorWorkbench
                      key={project.id}
                      target={project}
                      onJumpNode={jumpToGraphNode}
                      onGraphMutated={() => setGraphReloadKey((k) => k + 1)}
                    />
                  </div>
                )}

                {sub === "timeline" && (
                  <div className="min-h-0 min-w-0 flex-1 overflow-y-auto p-4">
                    <UnifiedTimelinePanel
                      key={project.id}
                      target={project}
                      compact={false}
                      focusSeqRequest={timelineFocusReq}
                      refreshVersion={workspaceRefreshVersion}
                      onJumpNode={jumpToGraphNode}
                      onApplyPlaybook={handleApplyPlaybook}
                    />
                  </div>
                )}

                {sub === "screen" && (
                  <div data-testid="screen-view" className="min-h-0 min-w-0 flex-1 overflow-y-auto p-4">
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
                  </div>
                )}

                {sub === "research" && (
                  <div className="flex min-h-0 min-w-0 flex-1 flex-col gap-2 overflow-y-auto p-4">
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
                        <span className="truncate">
                          {t("Business project: {name}", { name: businessProject.name })}
                        </span>
                      </div>
                    )}
                    <ProjectResearch
                      key={businessProject?.id ?? "unscoped"}
                      project={project}
                      businessProjectId={businessProject?.id}
                      workspace={research}
                      loading={researchLoading}
                      error={researchError}
                      activeLineId={activeLineId}
                      onActiveLineChange={setActiveLineId}
                      onWorkspaceChange={handleResearchChange}
                      onReload={() => void loadResearch()}
                      onLaunchTask={onLaunchTask}
                      onJumpNode={jumpToGraphNode}
                      focusRequest={researchFocusReq}
                      refreshVersion={workspaceRefreshVersion}
                      compact={false}
                    />
                  </div>
                )}

                {sub === "tasks" && (
                  <div className="min-h-0 min-w-0 flex-1 overflow-y-auto p-4">
                    <ProjectTasks
                      tasks={tasks}
                      loading={tasksLoading}
                      error={tasksError}
                      running={running}
                      activeScopeTaskId={activeScopeTaskId}
                      onViewTaskGraph={(taskId) => {
                        setActiveScopeTaskId(taskId);
                        navigateToVisiblePanel("graph");
                      }}
                      onReload={() => void reload()}
                      onLaunch={launch}
                    />
                  </div>
                )}

                {sub === "report" && (
                  <div className="min-h-0 min-w-0 flex-1 overflow-y-auto p-4">
                    <ProjectReport
                      key={project.id}
                      project={project}
                      businessProjectId={businessProject?.id}
                      projectTargets={selectedProjectTargets}
                      boundDevice={boundDevice}
                      research={research}
                      tasks={tasks}
                      refreshVersion={workspaceRefreshVersion}
                      onHighlightDiffOnGraph={(diff) => {
                        setDiffOverlay(diff);
                        navigateToVisiblePanel("graph");
                      }}
                      onContinueWork={(nextSub) => navigateToVisiblePanel(nextSub)}
                      onResearchMutated={() => void loadResearch()}
                    />
                  </div>
                )}
              </>
            )}

            {layoutPreset === "research" && (
              <div className="flex min-h-0 min-w-0 flex-1 overflow-hidden">
                <div className="min-h-0 min-w-0 flex-1 overflow-hidden">{renderCallGraph("split-res")}</div>
                <aside className="hidden min-h-0 w-[360px] shrink-0 flex-col overflow-y-auto border-l bg-card p-2.5 min-[1200px]:flex">
                  <ProjectResearch
                    key={businessProject?.id ?? "unscoped"}
                    project={project}
                    businessProjectId={businessProject?.id}
                    workspace={research}
                    loading={researchLoading}
                    error={researchError}
                    activeLineId={activeLineId}
                    onActiveLineChange={setActiveLineId}
                    onWorkspaceChange={handleResearchChange}
                    onReload={() => void loadResearch()}
                    onLaunchTask={onLaunchTask}
                    onJumpNode={jumpToGraphNode}
                    focusRequest={researchFocusReq}
                    refreshVersion={workspaceRefreshVersion}
                    compact={true}
                  />
                </aside>
              </div>
            )}

            {layoutPreset === "reading" && (
              <div className="flex min-h-0 min-w-0 flex-1 overflow-hidden">
                <div className="min-h-0 min-w-0 flex-1 overflow-y-auto p-3">
                  <ProjectCodeReader
                    key={project.id}
                    project={project}
                    businessProjectId={businessProject?.id ?? ""}
                    siblingTargets={projects.filter((p) => p.id !== project.id)}
                    compact={true}
                    onJumpToCallGraph={(nodeId) => {
                      if (nodeId) jumpToGraphNode(nodeId);
                      else navigateToVisiblePanel("graph");
                    }}
                    onCiteToResearch={(citation, summary) => void handleCiteFromCodeReader(citation, summary)}
                    onLaunchTask={onLaunchTask}
                    onSymbolUpdated={() => setGraphReloadKey((k) => k + 1)}
                  />
                </div>
                <aside className="hidden min-h-0 w-[360px] shrink-0 overflow-y-auto border-l bg-card p-3 min-[1200px]:block">
                  <StructInspectorPanel
                    key={project.id}
                    target={project}
                    boundDevice={boundDevice}
                    hosts={hosts}
                    compact={true}
                    focusRequest={structFocusReq}
                    refreshVersion={workspaceRefreshVersion}
                  />
                </aside>
              </div>
            )}

            {layoutPreset === "observation" && (
              <div className="flex min-h-0 min-w-0 flex-1 overflow-hidden">
                <div className="min-h-0 min-w-0 flex-1 overflow-hidden">{renderCallGraph("split-obs")}</div>
                <aside className="hidden min-h-0 w-[320px] shrink-0 overflow-y-auto border-l bg-card p-2.5 min-[1200px]:block">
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
                </aside>
              </div>
            )}

            {layoutPreset === "compare" && (
              <div className="grid min-h-0 min-w-0 flex-1 grid-cols-1 divide-y overflow-hidden xl:grid-cols-2 xl:divide-x xl:divide-y-0">
                <div className="min-h-0 min-w-0 overflow-y-auto p-3">
                  <ProjectReport
                    key={project.id}
                    project={project}
                    businessProjectId={businessProject?.id}
                    projectTargets={selectedProjectTargets}
                    boundDevice={boundDevice}
                    research={research}
                    tasks={tasks}
                    refreshVersion={workspaceRefreshVersion}
                    onHighlightDiffOnGraph={(diff) => {
                      setDiffOverlay(diff);
                      navigateToVisiblePanel("graph");
                    }}
                    onResearchMutated={() => void loadResearch()}
                  />
                </div>
                <div className="min-h-0 min-w-0 overflow-y-auto p-3">
                  <LocatorWorkbench
                    key={project.id}
                    target={project}
                    onJumpNode={jumpToGraphNode}
                    onGraphMutated={() => setGraphReloadKey((k) => k + 1)}
                  />
                </div>
              </div>
            )}
          </div>
        </div>

        {/* Collapsible 28px Bottom Status / Timeline Bar */}
        <div data-testid="bottom-drawer" className="flex shrink-0 flex-col border-t bg-card">
          {bottomDrawerOpen && (
            <div
              data-testid="bottom-drawer-content"
              className="h-[240px] shrink-0 overflow-y-auto border-b bg-background p-2.5"
            >
              <UnifiedTimelinePanel
                key={project.id}
                target={project}
                compact={layoutPreset === "observation" || bottomDrawerOpen}
                focusSeqRequest={timelineFocusReq}
                refreshVersion={workspaceRefreshVersion}
                onJumpNode={jumpToGraphNode}
                onApplyPlaybook={handleApplyPlaybook}
              />
            </div>
          )}
          <div className="flex h-7 shrink-0 items-center justify-between gap-3 px-3 text-[11px] text-muted-foreground">
            <div className="flex min-w-0 items-center gap-2.5">
              <button
                type="button"
                onClick={() => setBottomDrawerOpen((v) => !v)}
                aria-expanded={bottomDrawerOpen}
                className="inline-flex h-5 items-center gap-1 rounded px-1.5 font-medium transition-colors hover:bg-muted hover:text-foreground"
              >
                <ActivityIcon className="size-3" />
                <span>{t("Timeline & Playbooks")}</span>
                {bottomDrawerOpen ? <ChevronDownIcon className="size-3" /> : <ChevronUpIcon className="size-3" />}
              </button>
              <span className="bg-border h-3 w-px" />
              <button
                type="button"
                onClick={() => handleActivitySelect("tasks")}
                className="inline-flex items-center gap-1 hover:text-foreground"
              >
                {running ? <PulseDot /> : <SparklesIcon className="size-3" />}
                <span className="tabular-nums">
                  {t("Tasks")}: {runningTasks.length > 0 ? `${runningTasks.length}/${tasks.length}` : tasks.length}
                </span>
              </button>
              {layoutPreset === "research" && (
                <button
                  type="button"
                  onClick={() => setNarrowResearchOpen(true)}
                  className="inline-flex items-center gap-1 rounded border px-1.5 py-px hover:bg-muted hover:text-foreground min-[1200px]:hidden"
                >
                  <GitBranchIcon className="size-3" />
                  <span>{t("Research")}</span>
                </button>
              )}
            </div>
            <div className="flex min-w-0 items-center gap-2.5">
              {selectedGraphNode && (
                <span className="max-w-[260px] truncate font-mono text-foreground" title={selectedGraphNode.label}>
                  {selectedGraphNode.semantic_name || selectedGraphNode.label}
                </span>
              )}
              <span className="shrink-0 font-mono tabular-nums">{t("{n} nodes", { n: project.node_count ?? 0 })}</span>
            </div>
          </div>
        </div>

        {/* Narrow-viewport drawer for Research preset (< 1200px) */}
        <Sheet open={narrowResearchOpen} onOpenChange={setNarrowResearchOpen}>
          <SheetContent className="w-full overflow-y-auto sm:max-w-[380px]">
            <SheetHeader>
              <SheetTitle>{t("Research")}</SheetTitle>
              <SheetDescription>{t("Research threads and evidence index")}</SheetDescription>
            </SheetHeader>
            <div className="px-4 pb-4">
              <ProjectResearch
                key={businessProject?.id ?? "unscoped"}
                project={project}
                businessProjectId={businessProject?.id}
                workspace={research}
                loading={researchLoading}
                error={researchError}
                activeLineId={activeLineId}
                onActiveLineChange={setActiveLineId}
                onWorkspaceChange={handleResearchChange}
                onReload={() => void loadResearch()}
                onLaunchTask={onLaunchTask}
                onJumpNode={jumpToGraphNode}
                focusRequest={researchFocusReq}
                refreshVersion={workspaceRefreshVersion}
                compact={true}
              />
            </div>
          </SheetContent>
        </Sheet>

        <GlobalSearchDialog
          open={searchOpen}
          onOpenChange={setSearchOpen}
          targetId={project.id}
          businessProjectId={businessProject?.id}
          onJumpResult={(res) => {
            if (lockSelection) {
              notifySelectionLocked();
              return;
            }
            const meta = res.meta ?? {};
            if (res.kind === "node" || res.kind === "symbol") {
              jumpToGraphNode(res.id);
            } else if (res.kind === "struct" || res.kind === "struct_field") {
              const structId =
                typeof meta.struct_id === "string" && meta.struct_id
                  ? meta.struct_id
                  : res.kind === "struct"
                    ? res.id
                    : undefined;
              const fieldOffset = typeof meta.offset === "number" ? meta.offset : undefined;
              setStructFocusReq({ structId, fieldOffset, seq: ++focusSeqRef.current });
              navigateToVisiblePanel("structs");
            } else if (res.kind === "research_line" || res.kind === "research_entry") {
              const lineId =
                typeof meta.line_id === "string" && meta.line_id
                  ? meta.line_id
                  : res.kind === "research_line"
                    ? res.id
                    : undefined;
              const entryId = res.kind === "research_entry" ? res.id : undefined;
              if (lineId) setActiveLineId(lineId);
              setResearchFocusReq({ lineId, entryId, seq: ++focusSeqRef.current });
              navigateToVisiblePanel("research");
            } else if (res.kind === "evidence") {
              if (typeof meta.seq === "number") {
                setTimelineFocusReq({ seq: meta.seq, requestSeq: ++focusSeqRef.current });
                navigateToVisiblePanel("timeline");
              } else if (typeof meta.node_id === "string" && meta.node_id) {
                jumpToGraphNode(meta.node_id);
              } else {
                navigateToVisiblePanel("research");
              }
            } else {
              navigateToVisiblePanel("research");
            }
          }}
        />
      </div>
    </RuntimeSessionProvider>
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
        <SmartphoneIcon className="size-3.5 shrink-0" />
        <SelectValue>
          <span className="truncate">
            {bound ? bound.name : missingBound ? project.device_id : t("No device bound")}
          </span>
        </SelectValue>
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
  const raw = (task.status || "").trim();
  const norm = raw.toLowerCase();
  if (task.paused || norm === "paused") {
    return (
      <Badge title={raw || "paused"} className="h-5 bg-amber-500/15 px-1.5 text-amber-700 dark:text-amber-300">
        {t("Paused")}
      </Badge>
    );
  }
  if (norm === "queued" || norm === "created" || norm === "blocked") {
    return (
      <Badge variant="secondary">
        {norm === "queued" ? t("Queued") : norm === "blocked" ? t("Blocked") : t("Created")}
      </Badge>
    );
  }
  if (isRunningTaskStatus(norm)) {
    return (
      <Badge title={raw} className="h-5 gap-1.5 bg-emerald-500/15 px-1.5 text-emerald-700 dark:text-emerald-300">
        <PulseDot />
        {t("Running")}
      </Badge>
    );
  }
  if (norm === "done" || norm === "completed" || norm === "finished" || norm === "succeeded") {
    return (
      <Badge title={raw} variant="secondary" className="h-5 px-1.5">
        {t("Completed")}
      </Badge>
    );
  }
  if (norm === "failed" || norm === "error") {
    return (
      <Badge title={raw} className="h-5 bg-red-500/15 px-1.5 text-red-700 dark:text-red-300">
        {t("Failed")}
      </Badge>
    );
  }
  if (norm === "timeout" || norm === "timed_out") {
    return (
      <Badge title={raw} className="h-5 bg-red-500/15 px-1.5 text-red-700 dark:text-red-300">
        {t("Timeout")}
      </Badge>
    );
  }
  if (norm === "cancelled" || norm === "canceled" || norm === "stopped" || norm === "aborted") {
    return (
      <Badge title={raw} variant="outline" className="h-5 px-1.5 text-muted-foreground">
        {t("Cancelled")}
      </Badge>
    );
  }
  return (
    <Badge title={raw || "unknown"} variant="outline" className="h-5 px-1.5 text-muted-foreground">
      {t("Unknown")}
    </Badge>
  );
}

function ProjectTasks({
  tasks,
  loading,
  error,
  running,
  activeScopeTaskId,
  onViewTaskGraph,
  onReload,
  onLaunch,
}: {
  tasks: RevlabProjectTask[];
  loading: boolean;
  error: string | null;
  running: boolean;
  activeScopeTaskId?: number | null;
  onViewTaskGraph?: (taskId: number) => void;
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

      {error && tasks.length === 0 ? null : loading && tasks.length === 0 ? (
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
            const goals = progressCounts(task.goals_met, task.goals_total);
            const numericId = /^\d+$/.test(task.id) ? Number(task.id) : 0;
            const isScoped = numericId > 0 && activeScopeTaskId === numericId;
            return (
              <article
                key={task.id}
                className={cn(
                  "flex flex-col gap-2 rounded-xl border p-3 transition-colors",
                  isScoped && "border-indigo-500/50 bg-indigo-500/[0.03]",
                )}
              >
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
                    {goals ? (
                      <>
                        {goals.completed}/{goals.total}
                        <span className="bg-muted h-1.5 flex-1 overflow-hidden rounded-full">
                          <span
                            className="block h-full rounded-full bg-emerald-500"
                            style={{ width: `${Math.min(100, (goals.completed / goals.total) * 100)}%` }}
                          />
                        </span>
                      </>
                    ) : (
                      "—"
                    )}
                  </dd>
                  {typeof task.subgraph_node_count === "number" && (
                    <>
                      <dt className="text-muted-foreground">{t("Subgraph")}</dt>
                      <dd className="font-mono tabular-nums">
                        {t("{n} nodes", { n: task.subgraph_node_count })}
                        {typeof task.subgraph_edge_count === "number"
                          ? ` · ${t("{n} edges", { n: task.subgraph_edge_count })}`
                          : ""}
                      </dd>
                    </>
                  )}
                  {findings !== undefined && (
                    <>
                      <dt className="text-muted-foreground">{t("Findings")}</dt>
                      <dd className="tabular-nums">{findings}</dd>
                    </>
                  )}
                  <dt className="text-muted-foreground">{t("Created")}</dt>
                  <dd>{formatWhen(task.created_at)}</dd>
                </dl>
                <div className="mt-auto flex items-center gap-1.5 pt-1">
                  {numericId > 0 && onViewTaskGraph && (
                    <Button
                      size="sm"
                      type="button"
                      variant={isScoped ? "default" : "secondary"}
                      className="h-7 flex-1 gap-1 text-xs"
                      onClick={() => onViewTaskGraph(numericId)}
                    >
                      <WaypointsIcon className="size-3.5" />
                      {t("View result graph")}
                    </Button>
                  )}
                  <Button asChild size="sm" variant="outline" className="h-7 flex-1">
                    <Link href={taskHref(task.id)}>
                      <ExternalLinkIcon className="size-3.5" />
                      {t("Open task details")}
                    </Link>
                  </Button>
                </div>
              </article>
            );
          })}
        </div>
      )}
    </div>
  );
}
