import type { Run, Runtime, RuntimeBinding } from "./analysis-runs";

export const SNAPSHOT_CAPTURE_TIMEOUT_MS = 210_000;

type Owner = Pick<Run, "target_id" | "project_id" | "id" | "task_id">;
type Phase = "baseline" | "authenticated";
export type RuntimeModule = {
  id: string;
  name: string;
  path: string;
  size: number;
  base?: string | number;
  sha256?: string;
  artifact_rel_path?: string;
  target_id?: string;
  component_target_id?: string;
  status: "captured" | "metadata_only" | "unreadable";
  is_new: boolean;
  error?: string;
};

export type Snapshot = RuntimeBinding & {
  schema_version?: number;
  process_identity?: {
    package: string;
    pid: number;
    uid: number;
    start_ticks: string;
    boot_id: string;
    host_epoch: string;
    process_instance: string;
  };
  installation?: {
    package: string;
    base_apk_path: string;
    base_apk_sha256: string;
    status: "partial";
    missing: string[];
  };
  id: string;
  target_id: string;
  project_id: string;
  run_id: string;
  task_id: string;
  phase: Phase;
  baseline_id?: string;
  created_at: string;
  modules: RuntimeModule[];
  warnings: string[];
};

function snapshotEndpoint(owner: Owner) {
  return `/revlab/targets/${encodeURIComponent(owner.target_id)}/runtime-snapshots`;
}

export function snapshotPath(owner: Owner) {
  const query = new URLSearchParams({ project_id: owner.project_id, run_id: owner.id });
  return `${snapshotEndpoint(owner)}?${query}`;
}

export function bindingKey(value: RuntimeBinding) {
  return JSON.stringify([value.host_id, value.device_id, value.package, value.branch]);
}

function record(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

function identifier(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value.trim() === value;
}

function validModule(value: unknown): value is RuntimeModule {
  return (
    record(value) &&
    identifier(value.id) &&
    typeof value.name === "string" &&
    typeof value.path === "string" &&
    typeof value.size === "number" &&
    Number.isSafeInteger(value.size) &&
    value.size >= 0 &&
    (value.base === undefined || typeof value.base === "string" || typeof value.base === "number") &&
    [value.sha256, value.artifact_rel_path, value.target_id, value.component_target_id, value.error].every(
      (v) => v === undefined || typeof v === "string",
    ) &&
    (value.status === "captured" || value.status === "metadata_only" || value.status === "unreadable") &&
    typeof value.is_new === "boolean"
  );
}

function validIdentity(value: Record<string, unknown>) {
  if (value.schema_version === undefined || value.schema_version === 0)
    return value.process_identity === undefined && value.installation === undefined;
  const p = value.process_identity,
    i = value.installation;
  return (
    value.schema_version === 1 &&
    record(p) &&
    record(i) &&
    p.package === value.package &&
    i.package === value.package &&
    Number.isSafeInteger(p.pid) &&
    Number(p.pid) >= 2 &&
    Number.isSafeInteger(p.uid) &&
    Number(p.uid) >= 10000 &&
    [p.start_ticks, p.boot_id, p.host_epoch, p.process_instance, i.base_apk_path, i.base_apk_sha256].every(
      identifier,
    ) &&
    /^[0-9a-f]{64}$/.test(String(i.base_apk_sha256)) &&
    /^[0-9a-f]{64}$/.test(String(p.process_instance)) &&
    i.status === "partial" &&
    Array.isArray(i.missing) &&
    i.missing.every(identifier)
  );
}
function validSnapshot(value: unknown, owner: Owner): value is Snapshot {
  return (
    record(value) &&
    validIdentity(value) &&
    identifier(value.id) &&
    value.target_id === owner.target_id &&
    value.project_id === owner.project_id &&
    value.run_id === owner.id &&
    typeof value.task_id === "string" &&
    (!owner.task_id || value.task_id === owner.task_id) &&
    [value.host_id, value.device_id, value.package, value.branch].every(identifier) &&
    ((value.phase === "baseline" && (value.baseline_id === undefined || value.baseline_id === "")) ||
      (value.phase === "authenticated" && identifier(value.baseline_id) && value.id !== value.baseline_id)) &&
    typeof value.created_at === "string" &&
    Number.isFinite(Date.parse(value.created_at)) &&
    Array.isArray(value.modules) &&
    value.modules.every(validModule) &&
    new Set(value.modules.map((module) => module.id)).size === value.modules.length &&
    Array.isArray(value.warnings) &&
    value.warnings.every((warning) => typeof warning === "string")
  );
}

export function readSnapshots(data: unknown, owner: Owner): Snapshot[] | null {
  if (!record(data) || !Array.isArray(data.snapshots) || !data.snapshots.every((item) => validSnapshot(item, owner)))
    return null;
  const items = data.snapshots;
  const byId = new Map(items.map((item) => [item.id, item]));
  if (byId.size !== items.length) return null;
  for (const item of items) {
    if (item.phase === "baseline") continue;
    if (!item.baseline_id) return null;
    const baseline = byId.get(item.baseline_id);
    if (baseline?.phase !== "baseline" || bindingKey(baseline) !== bindingKey(item)) return null;
  }
  return [...items].sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at));
}

export function captureRequest(owner: Owner, runtime: Runtime, phase: Phase, items: Snapshot[], baselineId?: string) {
  const { host_id, device_id, package: pkg, branch } = runtime;
  if (runtime.consent !== true || ![host_id, device_id, pkg, branch].every(identifier)) return null;
  if (phase === "authenticated") {
    const baseline = items.find((item) => item.id === baselineId);
    if (
      !validSnapshot(baseline, owner) ||
      baseline.phase !== "baseline" ||
      bindingKey(baseline) !== bindingKey(runtime)
    )
      return null;
  } else if (phase !== "baseline" || baselineId !== undefined) return null;
  return {
    path: snapshotEndpoint(owner),
    body: {
      project_id: owner.project_id,
      run_id: owner.id,
      host_id,
      device_id,
      package: pkg,
      branch,
      phase,
      consent: true,
      ...(phase === "authenticated" ? { baseline_id: baselineId } : {}),
    },
  };
}

export function readCapture(data: unknown, owner: Owner, post: NonNullable<ReturnType<typeof captureRequest>>) {
  if (!record(data) || !validSnapshot(data.snapshot, owner)) return null;
  const item = data.snapshot;
  return bindingKey(item) === bindingKey(post.body) &&
    item.phase === post.body.phase &&
    (item.baseline_id ?? "") === (post.body.baseline_id ?? "")
    ? item
    : null;
}

export function moduleHref(targetId: string, projectId: string) {
  const query = new URLSearchParams({ view: "workspace", project: targetId, sub: "overview" });
  if (projectId) query.set("bp", projectId);
  return `/function/revlab?${query}`;
}

// Module IDs and load addresses can change between captures. Compare only unambiguous files.
export function moduleChanges(current: Snapshot, baseline: Snapshot) {
  if (
    current.phase !== "authenticated" ||
    baseline.phase !== "baseline" ||
    current.baseline_id !== baseline.id ||
    current.target_id !== baseline.target_id ||
    current.project_id !== baseline.project_id ||
    current.run_id !== baseline.run_id ||
    bindingKey(current) !== bindingKey(baseline)
  )
    return [];
  const previous = new Map<string, RuntimeModule | null>();
  for (const item of baseline.modules) {
    if (item.path) previous.set(item.path, previous.has(item.path) ? null : item);
  }
  return current.modules.filter((item) => {
    if (item.is_new) return true;
    const old = previous.get(item.path);
    if (!old) return false;
    if (old.sha256 && item.sha256) return old.sha256.toLowerCase() !== item.sha256.toLowerCase();
    return old.size > 0 && item.size > 0 && old.size !== item.size;
  });
}
