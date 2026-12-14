import type { RevlabCodeTree } from "./types";

export type SourceRef = { kind: "workspace" | "symbol"; key: string };
export type RecoveryScope = { target: string; project: string };
export type RecoverySource = SourceRef & {
  current_version_id?: string;
  source_sha256: string;
  language: string;
  source_tool: string;
  original: string;
};
export type Rename = { from: string; to: string };
export type RecoveryNotes = { tool: string; steps: string; logic: string; inferred: string; pending: string };
export type RecoveryVersion = RecoverySource &
  RecoveryNotes & {
    parent_version_id?: string;
    restored_from_version_id?: string;
    restore_note?: string;
    evidence_manifest_sha?: string;
    experiment_refs?: {
      run_id: string;
      experiment_id: string;
      execution_id: string;
      review_id: string;
      event_watermark: number;
      script_sha256: string;
      verdict: string;
    }[];
    observation_refs?: { run_id: string; observation_id: string; sha256: string }[];
    id: string;
    project_id: string;
    target_id: string;
    recovered: string;
    recovered_sha256: string;
    created_at: string;
    nodes: string[] | null;
    verification: "pending" | "lexical_only";
    vm_semantics: "unknown";
    replacements: number;
    mapping?: Rename;
  };
export type RecoveryHistory = { versions: Omit<RecoveryVersion, "original" | "recovered">[]; next: string };
export type RecoveryTab = { kind: string; path?: string; nodeId?: string };

export function recoverySources(tree: RevlabCodeTree | null): SourceRef[] {
  if (!tree) return [];
  return [
    ...tree.files.filter((f) => f.kind === "workspace").map((f) => ({ kind: "workspace" as const, key: f.path })),
    ...tree.symbols.filter((n) => n.has_pseudocode).map((n) => ({ kind: "symbol" as const, key: n.id })),
  ];
}

export function matchesTab(ref: SourceRef, tab?: RecoveryTab | null) {
  return tab?.kind === ref.kind && ref.key === (ref.kind === "workspace" ? tab.path : tab.nodeId);
}

export function recoveryURL(
  scope: RecoveryScope,
  route: "source" | "preview" | "save" | "history" | "version" | "export",
  ref?: SourceRef,
  id?: string,
) {
  const params = new URLSearchParams({ project_id: scope.project });
  let path = `/revlab/targets/${encodeURIComponent(scope.target)}/code/recovery`;
  if (route === "source" || route === "preview" || route === "save") {
    if (!ref) throw new Error("Missing source");
    params.set("kind", ref.kind);
    params.set(ref.kind === "symbol" ? "node_id" : "path", ref.key);
    if (route !== "save") path += `/${route}`;
  } else if (route === "history") {
    if (id) params.set("before", id);
  } else {
    if (!id || !/^\d{19}-[A-Z2-7]{26,64}$/.test(id)) throw new Error("Invalid version ID");
    path += `/${id}${route === "export" ? "/export" : ""}`;
  }
  return `${path}?${params}`;
}

export function checkRecoveryVersion(scope: RecoveryScope, version: RecoveryVersion, id?: string) {
  if (
    version.target_id !== scope.target ||
    version.project_id !== scope.project ||
    (id && id !== version.id) ||
    typeof version.original !== "string" ||
    typeof version.recovered !== "string"
  )
    throw new Error("Unexpected recovery version");
  return version;
}

export function restoreVersionRequest(scope: RecoveryScope, version: RecoveryVersion, note: string, key: string) {
  checkRecoveryVersion(scope, version);
  const head = version.current_version_id;
  if (
    !head ||
    head === version.id ||
    !/^\d{19}-[A-Z2-7]{26,64}$/.test(head) ||
    !note.trim() ||
    !key.trim() ||
    !/^[a-f0-9]{64}$/.test(version.source_sha256)
  )
    throw Error("Invalid recovery precondition");
  return {
    path: `${recoveryURL(scope, "version", undefined, version.id).split("?")[0]}/restore`,
    body: {
      project_id: scope.project,
      expected_current_version_id: head,
      source_sha256: version.source_sha256,
      note: note.trim(),
      idempotency_key: key,
    },
  };
}
