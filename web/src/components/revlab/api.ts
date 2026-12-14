// RevLab REST & SSE API client.
// Reuses ARTEX's authenticated apiFetch (Bearer token + 401/403 handling) and openSSE
// without modifying web/src/lib/api.ts or web/src/lib/types.ts.

import { t } from "@/i18n";
import { api, openSSE } from "@/lib/api";
import { ApiError, apiFetch, errorMessage } from "@/lib/api-fetch";
import type { SSEStream } from "@/lib/sse";
import type { Task } from "@/lib/types";

import {
  buildLiveMemoryReadBody,
  buildResearchEntryReviewBody,
  buildVersionInheritanceApplyBody,
} from "./contract-utils";
import { deletePath, readDeleteCheck } from "./delete-utils";
import type {
  CallGraphData,
  CallGraphFeatureFlow,
  CallGraphPath,
  CallGraphPathMode,
  CallGraphPathsResult,
  CallGraphQueryOptions,
  CallGraphReport,
  DeviceControlAction,
  DeviceControlState,
  DeviceInputEvent,
  DeviceProxyResult,
  DoctorCheckResult,
  DoctorReport,
  RevlabADBConnectResult,
  RevlabAdapterImportResult,
  RevlabAIContextResponse,
  RevlabAppActionResult,
  RevlabAppDebugInfo,
  RevlabBaselineRecord,
  RevlabBridgeSyncPreview,
  RevlabBusinessProject,
  RevlabCapabilitiesResponse,
  RevlabCodeFileContent,
  RevlabCodeTree,
  RevlabCustomToolSpec,
  RevlabDevice,
  RevlabDevicePackage,
  RevlabDevicePackageList,
  RevlabDiffCandidate,
  RevlabDynamicTraceResult,
  RevlabEmulator,
  RevlabEmulatorAction,
  RevlabEmulatorActionResult,
  RevlabEmulatorHostError,
  RevlabEmulatorList,
  RevlabFridaEnsureResult,
  RevlabHost,
  RevlabHostOS,
  RevlabHostToolConfig,
  RevlabHostToolConfigUpdate,
  RevlabInstallResult,
  RevlabLaunchProjectTaskResult,
  RevlabLiveMemoryReadRequest,
  RevlabLiveMemoryReadResult,
  RevlabPlaybook,
  RevlabProjectObjectRole,
  RevlabProjectTask,
  RevlabPullApkResult,
  RevlabRegressionResult,
  RevlabReportQualityAssessment,
  RevlabResearchEntry,
  RevlabResearchEntryReplay,
  RevlabResearchEntryReviewPayload,
  RevlabResearchImportResult,
  RevlabResearchKind,
  RevlabResearchLine,
  RevlabResearchLineStatus,
  RevlabResearchWorkspace,
  RevlabSearchResponse,
  RevlabSearchResult,
  RevlabStatus,
  RevlabStructDecodeResult,
  RevlabStructField,
  RevlabStructRecord,
  RevlabSymbolInheritResult,
  RevlabSymbolMapping,
  RevlabTarget,
  RevlabTargetDiff,
  RevlabTargetPatch,
  RevlabTargetPolicy,
  RevlabTimelineResponse,
  RevlabTool,
  RevlabToolBridgeBundle,
  RevlabTopicLens,
  RevlabTopicProjection,
  RevlabVerificationPlan,
  RevlabVerificationTrial,
  RevlabVersionInheritanceApplyPayload,
  RevlabVersionInheritanceApplyResult,
  RevlabVersionInheritancePreview,
  TopicCallGraphQueryOptions,
} from "./types";

function enc(segment: string): string {
  return encodeURIComponent(segment);
}

async function revlabJson<T>(path: string, init?: RequestInit): Promise<T> {
  const isFormData = typeof FormData !== "undefined" && init?.body instanceof FormData;
  const r = await apiFetch(`/revlab${path}`, {
    ...init,
    headers: {
      ...(init?.body && !isFormData ? { "Content-Type": "application/json" } : {}),
      ...(init?.headers as Record<string, string> | undefined),
    },
  });
  if (!r.ok) {
    throw new ApiError(await errorMessage(r, `${init?.method ?? "GET"} /revlab${path}: ${r.status}`), r.status);
  }
  if (r.status === 204) return undefined as T;
  return (await r.json()) as T;
}

// Go's ServeMux answers unknown routes with a plain-text "404 page not found", so
// errorMessage() falls back to "<METHOD> <path>: 404". A handler's own 404 (e.g.
// unknown device) carries a JSON error message instead and must not match here.
// Lets the UI say "update the server" instead of showing a raw 404.
export function isMissingRouteError(e: unknown): boolean {
  if (!(e instanceof ApiError)) return false;
  if (e.status === 405 || e.status === 501) return true;
  return e.status === 404 && /:\s*404$/.test(e.message);
}

function unwrapList<T>(payload: unknown, keys: string[]): T[] {
  if (Array.isArray(payload)) return payload as T[];
  if (payload && typeof payload === "object") {
    const rec = payload as Record<string, unknown>;
    for (const k of keys) {
      if (Array.isArray(rec[k])) return rec[k] as T[];
    }
  }
  return [];
}

export async function getStatus(): Promise<RevlabStatus> {
  return revlabJson<RevlabStatus>("/status");
}

export async function listHosts(): Promise<RevlabHost[]> {
  const res = await revlabJson<unknown>("/hosts");
  return unwrapList<RevlabHost>(res, ["hosts", "items"]);
}

export async function probeHost(hostId: string): Promise<RevlabHost> {
  return revlabJson<RevlabHost>(`/hosts/${enc(hostId)}/probe`, { method: "POST" });
}

export async function listCatalog(): Promise<RevlabTool[]> {
  const res = await revlabJson<unknown>("/catalog");
  return unwrapList<RevlabTool>(res, ["tools", "catalog", "items"]);
}

export async function listTargets(taskId?: string): Promise<RevlabTarget[]> {
  const qs = taskId ? `?task_id=${enc(taskId)}` : "";
  const res = await revlabJson<unknown>(`/targets${qs}`);
  return unwrapList<RevlabTarget>(res, ["targets", "items"]);
}

export async function uploadSample(
  file: File,
  taskId?: string,
  opts?: { label?: string; notes?: string },
): Promise<RevlabTarget> {
  const form = new FormData();
  form.append("file", file, file.name);
  if (taskId) form.append("task_id", taskId);
  if (opts?.label?.trim()) form.append("label", opts.label.trim());
  if (opts?.notes?.trim()) form.append("notes", opts.notes.trim());
  return revlabJson<RevlabTarget>("/targets/upload", {
    method: "POST",
    body: form,
  });
}

// Older payloads omit arrays or send null; the renderer assumes arrays everywhere.
function normalizeCallGraph(data: Partial<CallGraphData> | null | undefined, targetId: string): CallGraphData {
  const flows = (Array.isArray(data?.flows) ? data.flows : []).filter(
    (f): f is CallGraphFeatureFlow => !!f && typeof f.id === "string" && f.id !== "",
  );
  return {
    target_id: data?.target_id ?? targetId,
    target_label: data?.target_label,
    nodes: Array.isArray(data?.nodes) ? data.nodes : [],
    edges: Array.isArray(data?.edges) ? data.edges : [],
    stats: data?.stats,
    truncated: data?.truncated,
    flows,
    task_scope: data?.task_scope,
  };
}

// The graph moved from /targets/{id}/callgraph to /callgraph/{id} (which also
// carries flows). Remember which one the server answers so live polling does not
// pay a 404 round-trip every 10s against an older server.
let callGraphRouteLegacy = false;

export async function getCallGraph(targetId: string, opts?: CallGraphQueryOptions): Promise<CallGraphData> {
  const params = new URLSearchParams();
  if (opts?.dynamicOnly) params.set("dynamic_only", "true");
  if (opts?.hideNoise) params.set("hide_noise", "true");
  if (opts?.language && opts.language !== "all") params.set("language", opts.language);
  if (opts?.packagePrefix?.trim()) params.set("package", opts.packagePrefix.trim());
  if (opts?.search?.trim()) params.set("q", opts.search.trim());
  if (opts?.limit && opts.limit > 0) params.set("limit", String(opts.limit));
  if (opts?.taskId && opts.taskId > 0) params.set("task_id", String(opts.taskId));
  if (opts?.intentId && opts.intentId > 0) params.set("intent_id", String(opts.intentId));
  if (opts?.protectionCategory?.trim()) params.set("protection_category", opts.protectionCategory.trim());
  if (opts?.contextHops && opts.contextHops > 0) params.set("context_hops", String(opts.contextHops));
  const qs = params.toString() ? `?${params.toString()}` : "";
  const reqInit: RequestInit | undefined = opts?.signal ? { signal: opts.signal } : undefined;
  const legacyPath = `/targets/${enc(targetId)}/callgraph${qs}`;
  if (callGraphRouteLegacy) {
    return normalizeCallGraph(await revlabJson<Partial<CallGraphData>>(legacyPath, reqInit), targetId);
  }
  try {
    return normalizeCallGraph(
      await revlabJson<Partial<CallGraphData>>(`/callgraph/${enc(targetId)}${qs}`, reqInit),
      targetId,
    );
  } catch (e) {
    if (!isMissingRouteError(e)) throw e;
    callGraphRouteLegacy = true;
    return normalizeCallGraph(await revlabJson<Partial<CallGraphData>>(legacyPath, reqInit), targetId);
  }
}

/** Seconds-scale static skeleton (entries, JNI bridges, sinks, behavior hotspots); returns the merged graph. */
export async function analyzeStaticCallGraph(targetId: string): Promise<CallGraphData> {
  const res = await revlabJson<Partial<CallGraphData>>(`/callgraph/${enc(targetId)}/analyze-static`, {
    method: "POST",
  });
  return normalizeCallGraph(res, targetId);
}

export interface CallGraphPathQuery {
  mode: CallGraphPathMode;
  from?: string;
  to?: string;
  maxDepth?: number;
  limit?: number;
}

export async function findCallGraphPaths(targetId: string, q: CallGraphPathQuery): Promise<CallGraphPathsResult> {
  const params = new URLSearchParams({
    mode: q.mode,
    max_depth: String(q.maxDepth ?? 12),
    limit: String(q.limit ?? 8),
  });
  if (q.from) params.set("from", q.from);
  if (q.to) params.set("to", q.to);
  const res = await revlabJson<Partial<CallGraphPathsResult> | null>(
    `/callgraph/${enc(targetId)}/paths?${params.toString()}`,
  );
  const paths = (Array.isArray(res?.paths) ? res.paths : [])
    .filter((p): p is CallGraphPath => !!p && Array.isArray(p.node_ids) && p.node_ids.length > 0)
    .map((p) => ({
      node_ids: p.node_ids,
      edges: Array.isArray(p.edges) ? p.edges : [],
      length: typeof p.length === "number" ? p.length : p.node_ids.length - 1,
    }));
  return { target_id: res?.target_id ?? targetId, mode: res?.mode ?? q.mode, from: res?.from, to: res?.to, paths };
}

/** Markdown report (with a Mermaid flowchart) for the whole graph, or one feature flow. */
export async function getCallGraphReport(targetId: string, flowId?: string): Promise<CallGraphReport> {
  const qs = flowId ? `?flow_id=${enc(flowId)}` : "";
  const res = await revlabJson<Partial<CallGraphReport> | null>(`/callgraph/${enc(targetId)}/report${qs}`);
  return {
    target_id: res?.target_id ?? targetId,
    filename: res?.filename?.trim() || `revlab-callgraph-${targetId}.md`,
    markdown: res?.markdown ?? "",
  };
}

/**
 * Create a regular ARTEX task (POST /api/tasks) through the shared client, so the
 * payload stays identical to the New task sheet: only description / goal / name
 * differ, everything else takes the backend defaults.
 */
export async function createAnalysisTask(input: { name: string; description: string; goal: string }): Promise<Task> {
  return api.createTask({
    name: input.name.trim(),
    description: input.description.trim(),
    goal: input.goal.trim(),
  });
}

// ---------- Projects (one RevLab target == one project) ----------

export async function getTargetDeleteCheck(targetId: string, signal: AbortSignal) {
  const data = await revlabJson<unknown>(`/targets/${enc(targetId)}/delete-check`, { signal, cache: "no-store" });
  return readDeleteCheck(data, targetId);
}

export async function deleteTarget(targetId: string, detachIds: readonly string[] = []): Promise<void> {
  await revlabJson<unknown>(deletePath(targetId, detachIds), { method: "DELETE" });
}

export async function updateTarget(targetId: string, patch: RevlabTargetPatch): Promise<RevlabTarget> {
  return revlabJson<RevlabTarget>(`/targets/${enc(targetId)}`, {
    method: "PATCH",
    body: JSON.stringify(patch),
  });
}

export interface LaunchProjectTaskInput {
  analysis_mode?: "full" | "feature";
  research_line_id?: string;
  project_id?: string;
  name: string;
  description: string;
  goal: string;
  device_id?: string;
  host_id?: string;
}

/**
 * Create an AI task bound to the project: the server copies the sample into the
 * task workspace and records the task id on the target. Never retry a linked
 * task as an ordinary task: the first request may already have committed.
 */
export async function launchProjectTask(
  targetId: string | undefined,
  input: LaunchProjectTaskInput,
): Promise<RevlabLaunchProjectTaskResult & { bound: boolean }> {
  const body = {
    name: input.name.trim(),
    description: input.description.trim(),
    goal: input.goal.trim(),
    ...(input.device_id ? { device_id: input.device_id } : {}),
    ...(input.host_id ? { host_id: input.host_id } : {}),
  };
  if (targetId) {
    try {
      const res = await revlabJson<RevlabLaunchProjectTaskResult>(`/targets/${enc(targetId)}/launch-task`, {
        method: "POST",
        body: JSON.stringify(body),
      });
      if (
        !res?.task?.id ||
        res.target_id !== targetId ||
        res.warnings?.some((warning) => warning.startsWith("project_task link not stored"))
      ) {
        throw new Error(t("The server did not confirm a linked task. Refresh the task list before retrying."));
      }
      return { ...res, bound: true };
    } catch (e) {
      if (!isMissingRouteError(e)) throw e;
      throw new Error(t("This server cannot create a linked task. Update ARTEX and retry."));
    }
  }
  const task = await createAnalysisTask(body);
  return { task, target_id: targetId ?? "", bound: false };
}

function totalTokens(tokens: RevlabProjectTask["tokens"] | Task["tokens"]): number | undefined {
  if (typeof tokens === "number") return tokens;
  if (!tokens || typeof tokens !== "object") return undefined;
  return (tokens.input_tokens ?? 0) + (tokens.output_tokens ?? 0);
}

function taskToProjectTask(task: Task): RevlabProjectTask {
  return {
    id: task.id,
    name: task.name,
    status: task.status,
    created_at: task.created_at,
    tokens: totalTokens(task.tokens),
    goals_total: task.goals_total,
    goals_met: task.goals_met,
    findings: task.findings,
    paused: task.paused,
  };
}

export type RevlabProjectTaskList = RevlabProjectTask[] & {
  failedIds?: string[];
  failedCount?: number;
};

/**
 * AI tasks linked to a project, newest first. Older servers have no /tasks route;
 * then the ids the target already carries are resolved one by one.
 */
export async function listProjectTasks(
  target: Pick<RevlabTarget, "id" | "task_id" | "task_ids">,
  projectId?: string,
): Promise<RevlabProjectTaskList> {
  let tasks: RevlabProjectTask[];
  const failedIds: string[] = [];
  try {
    const query = projectId === undefined ? "" : "?project_id=" + enc(projectId);
    const res = await revlabJson<{ target_id?: string; project_id?: string; tasks?: unknown }>(
      `/targets/${enc(target.id)}/tasks${query}`,
    );
    if (
      projectId !== undefined &&
      (res?.target_id !== target.id || res.project_id !== projectId || !Array.isArray(res.tasks))
    ) {
      throw new Error("Task scope mismatch");
    }
    tasks = unwrapList<RevlabProjectTask>(res, ["tasks", "items"]).filter((x) => x && typeof x.id === "string");
  } catch (e) {
    if (projectId !== undefined || !isMissingRouteError(e)) throw e;
    const ids = [...new Set([...(target.task_ids ?? []), ...(target.task_id ? [target.task_id] : [])])];
    const settled = await Promise.allSettled(ids.map((id) => api.task(id)));
    tasks = [];
    let firstReason: unknown;
    settled.forEach((r, idx) => {
      if (r.status === "fulfilled") {
        tasks.push(taskToProjectTask(r.value));
      } else {
        failedIds.push(ids[idx]);
        if (firstReason === undefined) firstReason = r.reason;
      }
    });
    if (ids.length > 0 && tasks.length === 0 && failedIds.length === ids.length) {
      const msg = firstReason instanceof Error ? firstReason.message : String(firstReason ?? "unknown error");
      throw new Error(`Failed to fetch all ${failedIds.length} linked task(s): ${msg}`);
    }
  }
  const sorted = tasks
    .map((x) => ({ ...x, tokens: totalTokens(x.tokens) }))
    .sort((a, b) => timeValue(b.created_at) - timeValue(a.created_at)) as RevlabProjectTaskList;
  if (failedIds.length > 0) {
    sorted.failedIds = failedIds;
    sorted.failedCount = failedIds.length;
  }
  return sorted;
}

/** Unix-ms of an ISO string or unix-seconds number; 0 when unknown so it sorts last. */
export function timeValue(v: string | number | undefined): number {
  if (typeof v === "number") return v < 1e12 ? v * 1000 : v;
  if (!v) return 0;
  const ms = Date.parse(v);
  return Number.isNaN(ms) ? 0 : ms;
}

export async function listDevices(): Promise<RevlabDevice[]> {
  const res = await revlabJson<unknown>("/devices");
  return unwrapList<RevlabDevice>(res, ["devices", "items"]);
}

export async function controlDevice(
  hostId: string,
  deviceId: string,
  action: DeviceControlAction,
  opts?: { leaseSeconds?: number; reason?: string },
): Promise<DeviceControlState> {
  return revlabJson<DeviceControlState>(`/devices/${enc(deviceId)}/control`, {
    method: "POST",
    body: JSON.stringify({
      host_id: hostId,
      action,
      ...(opts?.leaseSeconds ? { lease_seconds: opts.leaseSeconds } : {}),
      ...(opts?.reason ? { reason: opts.reason } : {}),
    }),
  });
}

export async function sendDeviceInput(hostId: string, deviceId: string, event: DeviceInputEvent): Promise<void> {
  await revlabJson<void>(`/devices/${enc(deviceId)}/input`, {
    method: "POST",
    body: JSON.stringify({
      host_id: hostId,
      ...event,
    }),
  });
}

export async function setDeviceProxy(hostId: string, deviceId: string, enable: boolean): Promise<DeviceProxyResult> {
  return revlabJson<DeviceProxyResult>(`/devices/${enc(deviceId)}/proxy`, {
    method: "POST",
    body: JSON.stringify({
      host_id: hostId,
      enable,
    }),
  });
}

export async function listEmulators(): Promise<RevlabEmulator[]> {
  return (await listEmulatorsWithErrors()).emulators;
}

/** Same as listEmulators, plus the per-host errors the server collects while fanning out. */
export async function listEmulatorsWithErrors(): Promise<RevlabEmulatorList> {
  const res = await revlabJson<unknown>("/emulators");
  return {
    emulators: unwrapList<RevlabEmulator>(res, ["emulators", "items"]),
    errors: unwrapList<RevlabEmulatorHostError>(res, ["errors"]).filter((e) => e && typeof e.error === "string"),
  };
}

export async function emulatorAction(
  hostId: string,
  kind: RevlabEmulator["kind"],
  name: string,
  action: RevlabEmulatorAction,
): Promise<RevlabEmulatorActionResult> {
  return revlabJson<RevlabEmulatorActionResult>("/emulators/action", {
    method: "POST",
    body: JSON.stringify({ host_id: hostId, kind, name, action }),
  });
}

/** `adb connect <address>` on the given host; address is "ip:port" (LAN phone or emulator port). */
export async function connectADBDevice(hostId: string, address: string): Promise<RevlabADBConnectResult> {
  return revlabJson<RevlabADBConnectResult>("/devices/connect", {
    method: "POST",
    body: JSON.stringify({ host_id: hostId, address: address.trim() }),
  });
}

export interface RevlabADBDisconnectResult {
  disconnected?: boolean;
  ok?: boolean;
  address?: string;
  message?: string;
}

/**
 * `adb disconnect <address>` on the given host; drops a TCP (ip:port) adb link, including
 * stale ones adb still lists as offline. Servers that predate the route answer 404/405, which
 * is rethrown as an "update the server" message instead of a bare "POST ...: 404".
 */
export async function disconnectADBDevice(hostId: string, address: string): Promise<RevlabADBDisconnectResult> {
  try {
    return await revlabJson<RevlabADBDisconnectResult>("/devices/disconnect", {
      method: "POST",
      body: JSON.stringify({ host_id: hostId, address: address.trim() }),
    });
  } catch (e) {
    if (isMissingRouteError(e)) {
      throw new ApiError(
        t("This ARTEX server has no /api/revlab/devices/disconnect yet; update the server."),
        (e as ApiError).status,
      );
    }
    throw e;
  }
}

export async function installSampleOnDevice(
  hostId: string,
  deviceId: string,
  taskId: string | undefined,
  relPath: string,
): Promise<RevlabInstallResult> {
  // Task ids are int64 on the server; a non-numeric id would fail JSON decoding there,
  // so it is dropped and the server resolves rel_path against the shared uploads dir.
  const numericTask = taskId && /^\d+$/.test(taskId) ? Number(taskId) : undefined;
  return revlabJson<RevlabInstallResult>(`/devices/${enc(deviceId)}/install`, {
    method: "POST",
    body: JSON.stringify({
      host_id: hostId,
      rel_path: relPath,
      ...(numericTask ? { task_id: numericTask } : {}),
    }),
  });
}

/** Installed packages on an online Android device; system apps only when includeSystem. */
export async function listDevicePackages(
  hostId: string,
  deviceId: string,
  opts?: { includeSystem?: boolean },
): Promise<RevlabDevicePackageList> {
  const params = new URLSearchParams({ host_id: hostId, include_system: opts?.includeSystem ? "1" : "0" });
  const res = await revlabJson<Partial<RevlabDevicePackageList> | null>(
    `/devices/${enc(deviceId)}/packages?${params.toString()}`,
  );
  // A host that has never run `pm list` answers packages: null; the picker should show "empty", not crash.
  const packages = (Array.isArray(res?.packages) ? res.packages : []).filter(
    (p): p is RevlabDevicePackage => !!p && typeof p.package === "string" && p.package !== "",
  );
  return { device_id: res?.device_id ?? deviceId, host_id: res?.host_id ?? hostId, packages };
}

/**
 * `adb pull` the package's base.apk into the workspace and register it as a target.
 * With launch, the host also starts the app's launcher activity after pulling.
 */
export async function pullApkFromDevice(
  hostId: string,
  deviceId: string,
  pkg: string,
  opts?: { taskId?: string; launch?: boolean },
): Promise<RevlabPullApkResult> {
  return revlabJson<RevlabPullApkResult>(`/devices/${enc(deviceId)}/pull-apk`, {
    method: "POST",
    body: JSON.stringify({
      host_id: hostId,
      package: pkg,
      ...(opts?.taskId ? { task_id: opts.taskId } : {}),
      ...(opts?.launch ? { launch: true } : {}),
    }),
  });
}

export async function runAppAction(
  hostId: string,
  deviceId: string,
  pkg: string,
  action: "launch" | "stop",
): Promise<RevlabAppActionResult> {
  return revlabJson<RevlabAppActionResult>(`/devices/${enc(deviceId)}/app-action`, {
    method: "POST",
    body: JSON.stringify({ host_id: hostId, package: pkg, action }),
  });
}

export async function getAppDebugInfo(hostId: string, deviceId: string, pkg: string): Promise<RevlabAppDebugInfo> {
  return revlabJson<RevlabAppDebugInfo>(`/devices/${enc(deviceId)}/app-action`, {
    method: "POST",
    body: JSON.stringify({ host_id: hostId, package: pkg, action: "debug_info" }),
  });
}

/**
 * Workspace-relative path of an uploaded sample. Mirrors revlabUploadSample on the
 * server: task-bound uploads land in "revlab/<file>", unbound ones in "uploads/<file>".
 */
export function sampleRelPath(target: RevlabTarget): string | undefined {
  if (target.rel_path?.trim()) return target.rel_path;
  const file = target.filename?.trim() || target.label?.trim();
  if (!file) return undefined;
  return target.task_id ? `revlab/${file}` : `uploads/${file}`;
}

function num(v: unknown): number | undefined {
  return typeof v === "number" && Number.isFinite(v) ? v : undefined;
}

// The server may wrap the report ({report} / {reports:[...]}) and older builds
// may omit counters; recompute them from checks so the summary never shows NaN.
function normalizeDoctorReport(payload: unknown, fallbackOS: RevlabHostOS): DoctorReport {
  let raw: Record<string, unknown> = {};
  if (payload && typeof payload === "object") {
    const rec = payload as Record<string, unknown>;
    if (Array.isArray(rec.checks)) raw = rec;
    else if (rec.report && typeof rec.report === "object") raw = rec.report as Record<string, unknown>;
    else if (Array.isArray(rec.reports) && rec.reports[0] && typeof rec.reports[0] === "object") {
      raw = rec.reports[0] as Record<string, unknown>;
    }
  }
  const checks = (Array.isArray(raw.checks) ? (raw.checks as DoctorCheckResult[]) : [])
    .filter((c) => c && typeof c === "object" && typeof c.id === "string")
    .map((c) => ({ ...c, guide: c.guide ?? {} }));
  const applicable = checks.filter((c) => c.status !== "not_applicable");
  const ready = applicable.filter((c) => c.status === "ok").length;
  const total = num(raw.total_applicable) ?? applicable.length;
  const readyCount = num(raw.ready_count) ?? ready;
  return {
    host_id: typeof raw.host_id === "string" ? raw.host_id : "",
    host_name: typeof raw.host_name === "string" ? raw.host_name : "",
    os: (raw.os as RevlabHostOS | undefined) ?? fallbackOS,
    arch: raw.arch as DoctorReport["arch"],
    online: raw.online === true,
    ready_count: readyCount,
    missing_required: num(raw.missing_required) ?? applicable.filter((c) => c.status === "missing").length,
    missing_optional: num(raw.missing_optional) ?? applicable.filter((c) => c.status === "optional_missing").length,
    total_applicable: total,
    score_percent: num(raw.score_percent) ?? (total > 0 ? Math.floor((readyCount * 100) / total) : 0),
    checks,
  };
}

/**
 * Environment readiness for a host (hostId) or, with only os, the install template
 * for a machine that has no revlab-hostd yet. With neither, the server picks.
 */
export async function getDoctorReport(opts?: { hostId?: string; os?: RevlabHostOS }): Promise<DoctorReport> {
  const params = new URLSearchParams();
  if (opts?.hostId) params.set("host_id", opts.hostId);
  if (opts?.os) params.set("os", opts.os);
  const qs = params.toString();
  const res = await revlabJson<unknown>(`/doctor${qs ? `?${qs}` : ""}`);
  return normalizeDoctorReport(res, opts?.os ?? "darwin");
}

// hostd owns the file, so tolerate partial payloads (older builds, empty config)
// instead of letting a missing map crash the editor.
function stringMap(v: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  if (v && typeof v === "object" && !Array.isArray(v)) {
    for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
      if (typeof val === "string") out[k] = val;
    }
  }
  return out;
}

function normalizeHostToolConfig(payload: unknown): RevlabHostToolConfig {
  let raw: Record<string, unknown> = {};
  if (payload && typeof payload === "object") {
    const rec = payload as Record<string, unknown>;
    raw = rec.config && typeof rec.config === "object" ? (rec.config as Record<string, unknown>) : rec;
  }
  const customTools = (Array.isArray(raw.custom_tools) ? raw.custom_tools : [])
    .filter(
      (c): c is RevlabCustomToolSpec => !!c && typeof c === "object" && typeof (c as { id?: unknown }).id === "string",
    )
    .map((c) => ({ ...c, read_only: c.read_only !== false, category: c.category || "custom", binary: c.binary ?? "" }));
  return {
    config_path: typeof raw.config_path === "string" ? raw.config_path : undefined,
    overrides: stringMap(raw.overrides),
    env: stringMap(raw.env),
    custom_tools: customTools,
    sources: stringMap(raw.sources),
    probed_tools: Array.isArray(raw.probed_tools)
      ? raw.probed_tools.filter((x): x is string => typeof x === "string")
      : undefined,
    tool_paths: stringMap(raw.tool_paths),
  };
}

/** Tool path overrides, path env vars and custom tools stored by the host's revlab-hostd. */
export async function getHostToolConfig(hostId: string): Promise<RevlabHostToolConfig> {
  return normalizeHostToolConfig(await revlabJson<unknown>(`/hosts/${enc(hostId)}/tool-config`));
}

/**
 * Replaces the host's tool config; hostd hot-reloads and re-probes, and the response
 * carries the fresh probe results (sources, tool_paths, custom tool availability).
 * Empty override/env values are dropped so clearing a field restores auto-detection.
 */
export async function updateHostToolConfig(
  hostId: string,
  config: RevlabHostToolConfigUpdate,
): Promise<RevlabHostToolConfig> {
  const compact = (m: Record<string, string>) =>
    Object.fromEntries(
      Object.entries(m)
        .map(([k, v]) => [k.trim(), v.trim()] as const)
        .filter(([k, v]) => k && v),
    );
  const body: RevlabHostToolConfigUpdate = {
    overrides: compact(config.overrides),
    env: compact(config.env),
    // Probe-result fields are hostd's output, not configuration.
    custom_tools: config.custom_tools.map(
      ({ id, name, category, binary, version_args, platforms, read_only, purpose }) => ({
        id,
        name,
        category,
        binary,
        version_args: version_args?.length ? version_args : undefined,
        platforms: platforms?.length ? platforms : undefined,
        read_only,
        purpose: purpose?.trim() || undefined,
      }),
    ),
  };
  const res = await revlabJson<unknown>(`/hosts/${enc(hostId)}/tool-config`, {
    method: "PUT",
    body: JSON.stringify(body),
  });
  return normalizeHostToolConfig(res ?? body);
}

export function openDeviceStream(hostId: string, deviceId: string): SSEStream {
  const qs = hostId ? `?host_id=${enc(hostId)}` : "";
  return openSSE(`/api/revlab/devices/${enc(deviceId)}/stream${qs}`);
}

export function getCACertDownloadUrl(): string {
  return "/api/revlab/proxy/ca.pem";
}

export const CA_CERT_FILENAME = "artex-mitmproxy-ca-cert.pem";

/** PEM text of the recording proxy's CA. 404/5xx usually means mitmproxy has not generated it yet. */
export async function fetchCACertText(): Promise<string> {
  const r = await apiFetch("/revlab/proxy/ca.pem", { method: "GET" });
  if (!r.ok) {
    throw new ApiError(await errorMessage(r, `GET /revlab/proxy/ca.pem: ${r.status}`), r.status);
  }
  return r.text();
}

export interface PushCACertResult {
  ok: boolean;
  host_id?: string;
  device_id?: string;
  /** Always /sdcard/Download/artex-mitmproxy-ca.crt today; shown verbatim so the operator can find it. */
  remote_path: string;
  sha256?: string;
  bytes?: number;
}

/** adb-push the CA onto an Android device so it can be installed from Settings without a file transfer. */
export async function pushCACertToDevice(deviceId: string, hostId?: string): Promise<PushCACertResult> {
  return revlabJson<PushCACertResult>(`/devices/${enc(deviceId)}/push-ca`, {
    method: "POST",
    body: JSON.stringify(hostId ? { host_id: hostId } : {}),
  });
}

/**
 * Triggers a browser download of PEM text. Desktop (Tauri / WKWebView) may silently
 * swallow blob downloads, so callers must offer push/copy as alternatives.
 */
export function savePemFile(pem: string, filename = CA_CERT_FILENAME): void {
  const url = URL.createObjectURL(new Blob([pem], { type: "application/x-pem-file" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  // Revoking synchronously can cancel the download in Safari/WebKit before it starts.
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

/** Kept for existing callers: fetch + download in one step. */
export async function downloadCACert(): Promise<void> {
  savePemFile(await fetchCACertText());
}

// ---------- Research workspace (goal, lines, evidence entries, snapshot import) ----------

function researchProjectQuery(projectId?: string): string {
  const pid = projectId?.trim();
  return pid ? `?project_id=${enc(pid)}` : "";
}

export async function getProjectResearch(targetId: string, projectId?: string): Promise<RevlabResearchWorkspace> {
  const res = await revlabJson<Partial<RevlabResearchWorkspace> | null>(
    `/targets/${enc(targetId)}/research${researchProjectQuery(projectId)}`,
  );
  return {
    target_id: res?.target_id ?? targetId,
    research_goal: typeof res?.research_goal === "string" ? res.research_goal : "",
    lines: Array.isArray(res?.lines)
      ? res.lines.map((line) => ({
          ...line,
          entries: Array.isArray(line.entries) ? line.entries : [],
        }))
      : [],
  };
}

export async function updateProjectResearchGoal(
  targetId: string,
  goal: string,
  projectId?: string,
): Promise<{ target_id: string; research_goal: string }> {
  return revlabJson<{ target_id: string; research_goal: string }>(
    `/targets/${enc(targetId)}/research/goal${researchProjectQuery(projectId)}`,
    {
      method: "PUT",
      body: JSON.stringify({ goal }),
    },
  );
}

export async function createResearchLine(
  targetId: string,
  input: { title: string; summary?: string; status?: RevlabResearchLineStatus; project_id?: string },
  projectId?: string,
): Promise<RevlabResearchLine> {
  const pid = (projectId ?? input.project_id)?.trim() || undefined;
  const body = {
    title: input.title,
    ...(input.summary !== undefined ? { summary: input.summary } : {}),
    ...(input.status !== undefined ? { status: input.status } : {}),
    ...(pid ? { project_id: pid } : {}),
  };
  const line = await revlabJson<RevlabResearchLine>(
    `/targets/${enc(targetId)}/research/lines${researchProjectQuery(pid)}`,
    {
      method: "POST",
      body: JSON.stringify(body),
    },
  );
  return { ...line, entries: Array.isArray(line.entries) ? line.entries : [] };
}

export async function updateResearchLine(
  targetId: string,
  lineId: string,
  patch: { title?: string; summary?: string; status?: RevlabResearchLineStatus },
  projectId?: string,
): Promise<RevlabResearchLine> {
  const line = await revlabJson<RevlabResearchLine>(
    `/targets/${enc(targetId)}/research/lines/${enc(lineId)}${researchProjectQuery(projectId)}`,
    {
      method: "PATCH",
      body: JSON.stringify(patch),
    },
  );
  return { ...line, entries: Array.isArray(line?.entries) ? line.entries : [] };
}

export async function deleteResearchLine(targetId: string, lineId: string, projectId?: string): Promise<void> {
  await revlabJson<unknown>(
    `/targets/${enc(targetId)}/research/lines/${enc(lineId)}${researchProjectQuery(projectId)}`,
    {
      method: "DELETE",
    },
  );
}

export async function createResearchEntry(
  targetId: string,
  lineId: string,
  input: { kind: RevlabResearchKind; title: string; body: string; source: string; task_id?: number },
  projectId?: string,
): Promise<RevlabResearchEntry> {
  return revlabJson<RevlabResearchEntry>(
    `/targets/${enc(targetId)}/research/lines/${enc(lineId)}/entries${researchProjectQuery(projectId)}`,
    {
      method: "POST",
      body: JSON.stringify(input),
    },
  );
}

export async function updateResearchEntry(
  targetId: string,
  entryId: string,
  patch: {
    line_id?: string;
    kind?: RevlabResearchKind;
    title?: string;
    body?: string;
    source?: string;
    task_id?: number;
  },
  projectId?: string,
): Promise<RevlabResearchEntry> {
  return revlabJson<RevlabResearchEntry>(
    `/targets/${enc(targetId)}/research/entries/${enc(entryId)}${researchProjectQuery(projectId)}`,
    {
      method: "PATCH",
      body: JSON.stringify(patch),
    },
  );
}

export async function deleteResearchEntry(targetId: string, entryId: string, projectId?: string): Promise<void> {
  await revlabJson<unknown>(
    `/targets/${enc(targetId)}/research/entries/${enc(entryId)}${researchProjectQuery(projectId)}`,
    {
      method: "DELETE",
    },
  );
}

export async function importResearchSnapshot(
  targetId: string,
  payload: unknown,
  projectId?: string,
): Promise<RevlabResearchImportResult> {
  return revlabJson<RevlabResearchImportResult>(
    `/targets/${enc(targetId)}/research/import${researchProjectQuery(projectId)}`,
    {
      method: "POST",
      body: JSON.stringify(payload),
    },
  );
}

export async function updateRevlabResearchEntryLedger(
  targetId: string,
  entryId: string,
  payload: RevlabResearchEntryReviewPayload,
  projectId?: string,
): Promise<RevlabResearchEntry> {
  const body = buildResearchEntryReviewBody(payload);
  return revlabJson<RevlabResearchEntry>(
    `/targets/${enc(targetId)}/research/entries/${enc(entryId)}/review${researchProjectQuery(projectId)}`,
    {
      method: "PATCH",
      body: JSON.stringify(body),
    },
  );
}

export async function getRevlabResearchEntryReplay(
  targetId: string,
  entryId: string,
  projectId?: string,
): Promise<RevlabResearchEntryReplay> {
  return revlabJson<RevlabResearchEntryReplay>(
    `/targets/${enc(targetId)}/research/entries/${enc(entryId)}/replay${researchProjectQuery(projectId)}`,
  );
}

// ---------- Multi-object business projects & version diff ----------

export async function listBusinessProjects(): Promise<RevlabBusinessProject[]> {
  const res = await revlabJson<unknown>("/projects");
  return unwrapList<RevlabBusinessProject>(res, ["projects", "items"]).map((p) => ({
    ...p,
    objects: Array.isArray(p.objects) ? p.objects : [],
  }));
}

export async function createBusinessProject(input: {
  name: string;
  description?: string;
  research_goal?: string;
  default_device_id?: string;
  default_host_id?: string;
  target_ids?: string[];
}): Promise<RevlabBusinessProject> {
  const p = await revlabJson<RevlabBusinessProject>("/projects", {
    method: "POST",
    body: JSON.stringify(input),
  });
  return { ...p, objects: Array.isArray(p.objects) ? p.objects : [] };
}

export async function updateBusinessProject(
  projectId: string,
  patch: {
    name?: string;
    description?: string;
    research_goal?: string;
    status?: "active" | "archived";
    default_device_id?: string;
    default_host_id?: string;
  },
): Promise<RevlabBusinessProject> {
  const p = await revlabJson<RevlabBusinessProject>(`/projects/${enc(projectId)}`, {
    method: "PATCH",
    body: JSON.stringify(patch),
  });
  return { ...p, objects: Array.isArray(p.objects) ? p.objects : [] };
}

export async function deleteBusinessProject(projectId: string): Promise<void> {
  await revlabJson<unknown>(`/projects/${enc(projectId)}`, { method: "DELETE" });
}

export async function attachBusinessProjectObject(
  projectId: string,
  input: { target_id: string; role?: RevlabProjectObjectRole; version_tag?: string; notes?: string },
): Promise<RevlabBusinessProject> {
  const p = await revlabJson<RevlabBusinessProject>(`/projects/${enc(projectId)}/objects`, {
    method: "POST",
    body: JSON.stringify(input),
  });
  return { ...p, objects: Array.isArray(p.objects) ? p.objects : [] };
}

export async function detachBusinessProjectObject(projectId: string, targetId: string): Promise<void> {
  await revlabJson<unknown>(`/projects/${enc(projectId)}/objects/${enc(targetId)}`, {
    method: "DELETE",
  });
}

export async function diffTargets(projectId: string, baseId: string, headId: string): Promise<RevlabTargetDiff> {
  const params = new URLSearchParams({ base: baseId, head: headId });
  return revlabJson<RevlabTargetDiff>(`/projects/${enc(projectId || "compare")}/diff?${params.toString()}`);
}

export async function getRevlabVersionInheritance(
  projectId: string,
  fromTargetId: string,
  toTargetId: string,
): Promise<RevlabVersionInheritancePreview> {
  const params = new URLSearchParams({
    from: fromTargetId,
    to: toTargetId,
    from_target_id: fromTargetId,
    to_target_id: toTargetId,
  });
  const raw = await revlabJson<
    Partial<RevlabVersionInheritancePreview> & {
      buckets?: Partial<
        Pick<RevlabVersionInheritancePreview, "reusable" | "needs_confirm" | "invalidated" | "new_findings">
      >;
    }
  >(`/projects/${enc(projectId || "compare")}/inheritance?${params.toString()}`);
  const reusable = Array.isArray(raw?.reusable)
    ? raw.reusable
    : Array.isArray(raw?.buckets?.reusable)
      ? raw.buckets.reusable
      : [];
  const needsConfirm = Array.isArray(raw?.needs_confirm)
    ? raw.needs_confirm
    : Array.isArray(raw?.buckets?.needs_confirm)
      ? raw.buckets.needs_confirm
      : [];
  const invalidated = Array.isArray(raw?.invalidated)
    ? raw.invalidated
    : Array.isArray(raw?.buckets?.invalidated)
      ? raw.buckets.invalidated
      : [];
  const newFindings = Array.isArray(raw?.new_findings)
    ? raw.new_findings
    : Array.isArray(raw?.buckets?.new_findings)
      ? raw.buckets.new_findings
      : [];
  return {
    project_id: raw?.project_id ?? projectId,
    from_target_id: raw?.from_target_id ?? fromTargetId,
    to_target_id: raw?.to_target_id ?? toTargetId,
    from_label: raw?.from_label,
    to_label: raw?.to_label,
    generated_at: raw?.generated_at,
    diff_summary: raw?.diff_summary,
    summary: {
      reusable: raw?.summary?.reusable ?? reusable.length,
      needs_confirm: raw?.summary?.needs_confirm ?? needsConfirm.length,
      invalidated: raw?.summary?.invalidated ?? invalidated.length,
      new_findings: raw?.summary?.new_findings ?? newFindings.length,
      total_evaluated:
        raw?.summary?.total_evaluated ??
        reusable.length + needsConfirm.length + invalidated.length + newFindings.length,
    },
    reusable,
    needs_confirm: needsConfirm,
    invalidated,
    new_findings: newFindings,
  };
}

export async function applyRevlabVersionInheritance(
  projectId: string,
  payload: RevlabVersionInheritanceApplyPayload,
): Promise<RevlabVersionInheritanceApplyResult> {
  const body = buildVersionInheritanceApplyBody(payload);
  return revlabJson<RevlabVersionInheritanceApplyResult>(`/projects/${enc(projectId || "compare")}/inheritance/apply`, {
    method: "POST",
    body: JSON.stringify(body),
  });
}

// ---------- Code / decompilation reader & semantic symbol mappings ----------

export async function getCodeTree(targetId: string): Promise<RevlabCodeTree> {
  const res = await revlabJson<Partial<RevlabCodeTree> | null>(`/targets/${enc(targetId)}/code/tree`);
  const files = Array.isArray(res?.files) ? res.files : [];
  const symbols = Array.isArray(res?.symbols) ? res.symbols : [];
  return {
    target_id: res?.target_id ?? targetId,
    files,
    files_truncated: Boolean(res?.files_truncated),
    symbols,
    stats: res?.stats ?? {
      file_count: files.length,
      symbol_count: symbols.length,
      pseudocode_count: symbols.filter((s) => s.has_pseudocode).length,
      reviewed_count: symbols.filter((s) => s.reviewed).length,
    },
  };
}

export async function getCodeFile(
  targetId: string,
  opts: { kind: "symbol" | "archive" | "workspace"; path?: string; nodeId?: string },
): Promise<RevlabCodeFileContent> {
  const params = new URLSearchParams({ kind: opts.kind });
  if (opts.path) params.set("path", opts.path);
  if (opts.nodeId) params.set("node_id", opts.nodeId);
  return revlabJson<RevlabCodeFileContent>(`/targets/${enc(targetId)}/code/file?${params.toString()}`);
}

export async function listSymbols(targetId: string): Promise<RevlabSymbolMapping[]> {
  const res = await revlabJson<unknown>(`/targets/${enc(targetId)}/symbols`);
  return unwrapList<RevlabSymbolMapping>(res, ["symbols", "items"]);
}

export async function upsertSymbol(
  targetId: string,
  input: {
    symbol_id: string;
    original_name?: string;
    semantic_name: string;
    comment?: string;
    reviewed: boolean;
    source?: "human" | "ai" | "inherited";
  },
): Promise<RevlabSymbolMapping> {
  return revlabJson<RevlabSymbolMapping>(`/targets/${enc(targetId)}/symbols`, {
    method: "PUT",
    body: JSON.stringify(input),
  });
}

export async function inheritSymbols(targetId: string, fromTargetId: string): Promise<RevlabSymbolInheritResult> {
  return revlabJson<RevlabSymbolInheritResult>(`/targets/${enc(targetId)}/symbols/inherit`, {
    method: "POST",
    body: JSON.stringify({ from_target_id: fromTargetId }),
  });
}

/** Starts frida-server on the device when it is not running; idempotent, safe to click repeatedly. */
export async function ensureDeviceFrida(deviceId: string, hostId?: string): Promise<RevlabFridaEnsureResult> {
  return revlabJson<RevlabFridaEnsureResult>(`/devices/${enc(deviceId)}/frida/ensure`, {
    method: "POST",
    body: JSON.stringify(hostId ? { host_id: hostId } : {}),
  });
}

/**
 * One-shot dynamic trace: the server picks a device when none is given, ensures frida-server,
 * launches the app if needed, samples hooks for duration_sec and writes hit counts onto the graph.
 * Blocks for roughly duration_sec plus Frida/app startup, so callers should show a spinner.
 */
export async function runDynamicTrace(
  targetId: string,
  opts?: {
    host_id?: string;
    device_id?: string;
    package?: string;
    duration_sec?: number;
    launch_if_stopped?: boolean;
    diff_phase?: "baseline" | "triggered";
  },
): Promise<RevlabDynamicTraceResult> {
  return revlabJson<RevlabDynamicTraceResult>(`/targets/${enc(targetId)}/dynamic-trace`, {
    method: "POST",
    body: JSON.stringify(opts ?? {}),
  });
}

// ---------- RevLab 2.0 Commercial Workbench APIs ----------

export function openTargetEventsStream(targetId: string, sinceSeq = 0): SSEStream {
  const qs = sinceSeq > 0 ? `?since_seq=${sinceSeq}` : "";
  return openSSE(`/api/revlab/targets/${enc(targetId)}/events/stream${qs}`);
}

export async function getTargetTimeline(
  targetId: string,
  opts?: { since_seq?: number; from_seq?: number; kind?: string; limit?: number; signal?: AbortSignal },
): Promise<RevlabTimelineResponse> {
  const q = new URLSearchParams();
  if (opts?.from_seq && opts.from_seq >= 1) q.set("from_seq", String(opts.from_seq));
  else if (opts?.since_seq && opts.since_seq > 0) q.set("since_seq", String(opts.since_seq));
  if (opts?.kind) q.set("kind", opts.kind);
  if (opts?.limit) q.set("limit", String(opts.limit));
  const suffix = q.toString() ? `?${q.toString()}` : "";
  return revlabJson<RevlabTimelineResponse>(
    `/targets/${enc(targetId)}/timeline${suffix}`,
    opts?.signal ? { signal: opts.signal } : undefined,
  );
}

export async function getTopicCallGraph(
  targetId: string,
  lens: RevlabTopicLens,
  opts?: TopicCallGraphQueryOptions,
): Promise<RevlabTopicProjection> {
  const params = new URLSearchParams({ lens });
  if (opts?.taskId && opts.taskId > 0) params.set("task_id", String(opts.taskId));
  if (opts?.intentId && opts.intentId > 0) params.set("intent_id", String(opts.intentId));
  if (opts?.protectionCategory?.trim()) params.set("protection_category", opts.protectionCategory.trim());
  if (opts?.contextHops && opts.contextHops > 0) params.set("context_hops", String(opts.contextHops));
  return revlabJson<RevlabTopicProjection>(
    `/callgraph/${enc(targetId)}/topic?${params.toString()}`,
    opts?.signal ? { signal: opts.signal } : undefined,
  );
}

export async function locateActionDiff(
  targetId: string,
  body: {
    baseline: {
      phase: "baseline";
      hits?: Array<{ dst_id: string; count?: number; dst_name?: string }>;
      blocks?: string[];
    };
    triggered: {
      phase: "triggered";
      hits?: Array<{ dst_id: string; count?: number; dst_name?: string }>;
      blocks?: string[];
    };
  },
): Promise<{ target_id: string; candidates: RevlabDiffCandidate[]; count: number }> {
  return revlabJson(`/targets/${enc(targetId)}/locate/diff`, {
    method: "POST",
    body: JSON.stringify(body),
  });
}

export async function locatePacketBacktrace(
  targetId: string,
  body: {
    packet_id: string;
    direction?: string;
    protocol?: string;
    endpoint?: string;
    payload_preview?: string;
    thread_id?: string;
    stack_frames: string[];
  },
): Promise<{ matched_node_ids: string[]; added_edges: number }> {
  return revlabJson(`/targets/${enc(targetId)}/locate/packet-backtrace`, {
    method: "POST",
    body: JSON.stringify(body),
  });
}

export async function locateWatchpointHits(
  targetId: string,
  hits: Array<{
    address: string;
    access: "read" | "write" | "exec";
    size: number;
    old_value_hex?: string;
    new_value_hex?: string;
    instruction_addr?: string;
    function_name?: string;
    module?: string;
  }>,
): Promise<{ touched_node_ids: string[]; added_edges: number }> {
  return revlabJson(`/targets/${enc(targetId)}/locate/watchpoint`, {
    method: "POST",
    body: JSON.stringify({ hits }),
  });
}

export async function ingestRuntimeDump(
  targetId: string,
  body: { label: string; format?: string; raw_base64: string; source_note?: string },
): Promise<{ added_nodes: number; added_edges: number; conflicts: number }> {
  return revlabJson(`/targets/${enc(targetId)}/ingest-dump`, {
    method: "POST",
    body: JSON.stringify(body),
  });
}

export async function listTargetStructs(targetId: string): Promise<RevlabStructRecord[]> {
  const res = await revlabJson<{ structs?: RevlabStructRecord[] }>(`/targets/${enc(targetId)}/structs`);
  return res.structs ?? [];
}

export async function upsertTargetStruct(
  targetId: string,
  body: {
    id?: string;
    name: string;
    base_addr?: string;
    protocol_hint?: string;
    endian?: "little" | "big";
    pointer_size?: 4 | 8;
    fields: RevlabStructField[];
  },
): Promise<RevlabStructRecord> {
  return revlabJson<RevlabStructRecord>(`/targets/${enc(targetId)}/structs`, {
    method: "POST",
    body: JSON.stringify(body),
  });
}

export async function deleteTargetStruct(targetId: string, structId: string): Promise<void> {
  await revlabJson(`/targets/${enc(targetId)}/structs/${enc(structId)}`, { method: "DELETE" });
}

export async function decodeTargetStruct(
  targetId: string,
  body: {
    struct_id?: string;
    struct_def?: Partial<RevlabStructRecord>;
    hex: string;
    endian?: "little" | "big";
    pointer_size?: 4 | 8;
    auto_infer?: boolean;
  },
): Promise<RevlabStructDecodeResult> {
  return revlabJson<RevlabStructDecodeResult>(`/targets/${enc(targetId)}/structs/decode`, {
    method: "POST",
    body: JSON.stringify(body),
  });
}

export async function readRevlabLiveMemory(
  targetId: string,
  payload: RevlabLiveMemoryReadRequest,
): Promise<RevlabLiveMemoryReadResult> {
  const body = buildLiveMemoryReadBody(payload);
  return revlabJson<RevlabLiveMemoryReadResult>(`/targets/${enc(targetId)}/memory/read`, {
    method: "POST",
    body: JSON.stringify(body),
  });
}

export async function importAdapterSymbols(
  targetId: string,
  adapter: "unity_il2cpp" | "unreal_sdk" | "lua" | "quickjs" | "v8",
  payloadJson: unknown,
): Promise<RevlabAdapterImportResult> {
  return revlabJson<RevlabAdapterImportResult>(`/targets/${enc(targetId)}/adapters/import`, {
    method: "POST",
    body: JSON.stringify({ adapter, payload_json: payloadJson }),
  });
}

export async function exportToolBridge(
  targetId: string,
  tool: "ida" | "ghidra" | "jadx",
): Promise<{ bundle: RevlabToolBridgeBundle; script: string }> {
  return revlabJson(`/targets/${enc(targetId)}/bridge/sync?tool=${enc(tool)}`);
}

export async function importToolBridge(
  targetId: string,
  body: { bundle: RevlabToolBridgeBundle; apply?: boolean; force_overwrite_reviewed?: boolean },
): Promise<{ preview: RevlabBridgeSyncPreview; applied_count: number }> {
  return revlabJson(`/targets/${enc(targetId)}/bridge/sync`, {
    method: "POST",
    body: JSON.stringify(body),
  });
}

export async function searchTargetWorkbench(
  targetId: string,
  query: string,
  scope = "all",
  signal?: AbortSignal,
  projectId?: string,
): Promise<RevlabSearchResponse> {
  const params = new URLSearchParams({ q: query, scope });
  if (projectId?.trim()) params.set("project_id", projectId.trim());
  return revlabJson<RevlabSearchResponse>(`/targets/${enc(targetId)}/search?${params.toString()}`, { signal });
}

export async function getRevlabCapabilities(): Promise<RevlabCapabilitiesResponse> {
  return revlabJson<RevlabCapabilitiesResponse>("/capabilities");
}

export async function getTargetPolicy(targetId: string): Promise<RevlabTargetPolicy> {
  return revlabJson<RevlabTargetPolicy>(`/targets/${enc(targetId)}/policy`);
}

export async function updateTargetPolicy(
  targetId: string,
  patch: Partial<RevlabTargetPolicy>,
): Promise<RevlabTargetPolicy> {
  return revlabJson<RevlabTargetPolicy>(`/targets/${enc(targetId)}/policy`, {
    method: "PUT",
    body: JSON.stringify(patch),
  });
}

export async function buildNodeAIContext(
  targetId: string,
  body: {
    node_id: string;
    line_id?: string;
    lens?: string;
    action?: string;
    user_prompt?: string;
    project_id?: string;
  },
  projectId?: string,
): Promise<RevlabAIContextResponse> {
  const pid = (projectId ?? body.project_id)?.trim() || undefined;
  const payload = { ...body, ...(pid ? { project_id: pid } : {}) };
  return revlabJson<RevlabAIContextResponse>(`/targets/${enc(targetId)}/ai-context${researchProjectQuery(pid)}`, {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function listVerificationPlans(
  targetId: string,
): Promise<{ target_id: string; policy: RevlabTargetPolicy; plans: RevlabVerificationPlan[] }> {
  return revlabJson(`/targets/${enc(targetId)}/verifications`);
}

export type RevlabVerificationPlanMode =
  | "differential_readonly"
  | "emulate_boundary"
  | "controlled_arg_test"
  | "controlled_field_test"
  | "controlled_fault_test";

export async function createVerificationPlan(
  targetId: string,
  body: {
    line_id?: string;
    node_id: string;
    title: string;
    mode: RevlabVerificationPlanMode;
    test_kind?: RevlabVerificationPlanMode;
    test_matrix?: Array<Record<string, unknown>>;
  },
): Promise<RevlabVerificationPlan> {
  return revlabJson<RevlabVerificationPlan>(`/targets/${enc(targetId)}/verifications`, {
    method: "POST",
    body: JSON.stringify(body),
  });
}

export async function approveVerificationPlan(
  targetId: string,
  planId: string,
  body: { approved_by: string; approval_note?: string; decision?: "approve" | "reject" },
): Promise<RevlabVerificationPlan> {
  return revlabJson<RevlabVerificationPlan>(`/targets/${enc(targetId)}/verifications/${enc(planId)}/approve`, {
    method: "POST",
    body: JSON.stringify(body),
  });
}

export async function runVerificationPlan(
  targetId: string,
  planId: string,
  body: { trials?: RevlabVerificationTrial[]; restore_verified?: boolean },
): Promise<RevlabVerificationPlan> {
  return revlabJson<RevlabVerificationPlan>(`/targets/${enc(targetId)}/verifications/${enc(planId)}/run`, {
    method: "POST",
    body: JSON.stringify(body),
  });
}

export async function listBaselines(targetId: string): Promise<RevlabBaselineRecord[]> {
  const res = await revlabJson<{ baselines?: RevlabBaselineRecord[] }>(`/targets/${enc(targetId)}/baselines`);
  return res.baselines ?? [];
}

export async function createBaseline(targetId: string, label: string): Promise<RevlabBaselineRecord> {
  return revlabJson<RevlabBaselineRecord>(`/targets/${enc(targetId)}/baselines`, {
    method: "POST",
    body: JSON.stringify({ label }),
  });
}

export async function runRegressionAgainstBaseline(
  targetId: string,
  baselineId: string,
  baselineTargetId?: string,
  projectId?: string,
): Promise<RevlabRegressionResult> {
  const pid = projectId?.trim() || undefined;
  return revlabJson<RevlabRegressionResult>(`/targets/${enc(targetId)}/regression${researchProjectQuery(pid)}`, {
    method: "POST",
    body: JSON.stringify({
      baseline_id: baselineId,
      baseline_target_id: baselineTargetId,
      ...(pid ? { project_id: pid } : {}),
    }),
  });
}

export async function exportAudienceReport(
  targetId: string,
  audience: "rd" | "security" | "executive" | "ci",
  projectId?: string,
  delivery: "preview" | "formal" = "preview",
): Promise<string> {
  const params = new URLSearchParams({ audience, raw: "1" });
  if (delivery === "formal") params.set("delivery", delivery);
  if (projectId?.trim()) params.set("project_id", projectId.trim());
  const r = await apiFetch(`/revlab/targets/${enc(targetId)}/export-report?${params.toString()}`, {
    method: "GET",
    cache: "no-store",
  });
  if (!r.ok) {
    throw new ApiError(await errorMessage(r, `GET /revlab/targets/${targetId}/export-report: ${r.status}`), r.status);
  }
  if (delivery === "formal" && r.headers.get("X-Revlab-Report-Delivery") !== "formal") {
    throw new ApiError("Server did not confirm formal delivery", 409);
  }
  return r.text();
}

export async function getReportQualityAssessment(
  targetId: string,
  projectId?: string,
): Promise<RevlabReportQualityAssessment> {
  const params = new URLSearchParams({ audience: "security" });
  if (projectId?.trim()) params.set("project_id", projectId.trim());
  return revlabJson<RevlabReportQualityAssessment>(`/targets/${enc(targetId)}/export-report?${params.toString()}`);
}

export async function listRevlabPlaybooks(targetId?: string): Promise<RevlabPlaybook[]> {
  const qs = targetId?.trim() ? `?target_id=${enc(targetId.trim())}` : "";
  const res = await revlabJson<{ playbooks?: RevlabPlaybook[] }>(`/playbooks${qs}`);
  return (res.playbooks ?? []).map((pb) => ({
    ...pb,
    title: pb.title || pb.name || pb.id,
    prompt_template: pb.prompt_template || pb.prompt_templates?.[0] || "",
  }));
}

export const revlabApi = {
  getStatus,
  listHosts,
  probeHost,
  listCatalog,
  listTargets,
  uploadSample,
  getCallGraph,
  analyzeStaticCallGraph,
  findCallGraphPaths,
  getCallGraphReport,
  createAnalysisTask,
  deleteTarget,
  updateTarget,
  launchProjectTask,
  listProjectTasks,
  getProjectResearch,
  updateProjectResearchGoal,
  createResearchLine,
  updateResearchLine,
  deleteResearchLine,
  createResearchEntry,
  updateResearchEntry,
  deleteResearchEntry,
  importResearchSnapshot,
  updateRevlabResearchEntryLedger,
  getRevlabResearchEntryReplay,
  listBusinessProjects,
  createBusinessProject,
  updateBusinessProject,
  deleteBusinessProject,
  attachBusinessProjectObject,
  detachBusinessProjectObject,
  diffTargets,
  getRevlabVersionInheritance,
  applyRevlabVersionInheritance,
  getCodeTree,
  getCodeFile,
  listSymbols,
  upsertSymbol,
  inheritSymbols,
  listDevices,
  controlDevice,
  sendDeviceInput,
  setDeviceProxy,
  listEmulators,
  listEmulatorsWithErrors,
  emulatorAction,
  connectADBDevice,
  disconnectADBDevice,
  installSampleOnDevice,
  listDevicePackages,
  pullApkFromDevice,
  runAppAction,
  getAppDebugInfo,
  sampleRelPath,
  getDoctorReport,
  getHostToolConfig,
  updateHostToolConfig,
  openDeviceStream,
  getCACertDownloadUrl,
  downloadCACert,
  fetchCACertText,
  pushCACertToDevice,
  savePemFile,
  ensureDeviceFrida,
  runDynamicTrace,
  openTargetEventsStream,
  getTargetTimeline,
  getTopicCallGraph,
  locateActionDiff,
  locatePacketBacktrace,
  locateWatchpointHits,
  ingestRuntimeDump,
  listTargetStructs,
  upsertTargetStruct,
  deleteTargetStruct,
  decodeTargetStruct,
  readRevlabLiveMemory,
  importAdapterSymbols,
  exportToolBridge,
  importToolBridge,
  searchTargetWorkbench,
  getRevlabCapabilities,
  getTargetPolicy,
  updateTargetPolicy,
  buildNodeAIContext,
  listVerificationPlans,
  createVerificationPlan,
  approveVerificationPlan,
  runVerificationPlan,
  listBaselines,
  createBaseline,
  runRegressionAgainstBaseline,
  exportAudienceReport,
  getReportQualityAssessment,
  listRevlabPlaybooks,
};

// Runtime control uses the existing authenticated REST transport.
export async function runtimeExperimentRequest(
  path: string,
  body?: unknown,
  signal?: AbortSignal,
  method = body === undefined ? "GET" : "POST",
) {
  const response = await apiFetch(path, {
    method,
    cache: "no-store",
    headers: { "Content-Type": "application/json" },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    signal,
  });
  if (!response.ok) throw Error(await errorMessage(response, t("Runtime request failed")));
  return response.json();
}
