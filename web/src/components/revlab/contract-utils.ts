// Pure V2.2 frontend/backend contract serializers, guards, and parity helpers.
// Kept free of Next.js / "@/..." path aliases so node --test can import and test
// the exact production serializers directly.

import type {
  CallGraphData,
  RevlabInheritanceItem,
  RevlabLiveMemoryReadRequest,
  RevlabProtectionTechniqueSummary,
  RevlabReplayCitedNode,
  RevlabReplayDetectedTechnique,
  RevlabResearchEntry,
  RevlabResearchEntryReplay,
  RevlabResearchEntryReviewPayload,
  RevlabVersionInheritanceApplyItemResult,
  RevlabVersionInheritanceApplyPayload,
  RevlabVersionInheritanceApplyResult,
} from "./types.ts";

// ---------- 1. P0-01: Version Inheritance Apply Request Serializer ----------

export interface StrictVersionInheritanceApplyBody {
  from_target_id: string;
  to_target_id: string;
  item_ids: string[];
  target_line_id?: string;
  idempotency_key?: string;
}

/**
 * Serializes the POST /projects/{id}/inheritance/apply payload using ONLY the
 * canonical backend-declared fields so Go's json.Decoder.DisallowUnknownFields()
 * never rejects the request with HTTP 400.
 */
export function buildVersionInheritanceApplyBody(
  payload: RevlabVersionInheritanceApplyPayload,
): StrictVersionInheritanceApplyBody {
  const seen = new Set<string>();
  const itemIds: string[] = [];
  for (const raw of Array.isArray(payload.item_ids) ? payload.item_ids : []) {
    const id = typeof raw === "string" ? raw.trim() : "";
    if (!id || seen.has(id)) continue;
    seen.add(id);
    itemIds.push(id);
  }
  const body: StrictVersionInheritanceApplyBody = {
    from_target_id: payload.from_target_id.trim(),
    to_target_id: payload.to_target_id.trim(),
    item_ids: itemIds,
  };
  const targetLineId = payload.target_line_id?.trim();
  if (targetLineId) {
    body.target_line_id = targetLineId;
  }
  const idempotencyKey = payload.idempotency_key?.trim();
  if (idempotencyKey) {
    body.idempotency_key = idempotencyKey;
  }
  return body;
}

// ---------- 2. P2-03: Inheritance Preview Guard & Honest Apply Summary ----------

export interface InheritancePreviewToken {
  projectId: string;
  fromTargetId: string;
  toTargetId: string;
  seq: number;
}

export interface InheritancePreviewGuard {
  next(projectId: string, fromTargetId: string, toTargetId: string): InheritancePreviewToken;
  invalidate(projectId?: string, fromTargetId?: string, toTargetId?: string): number;
  isCurrent(token: InheritancePreviewToken): boolean;
  currentSeq(): number;
}

/**
 * Generation + identity guard binding every inheritance preview request to
 * (projectId, fromTargetId, toTargetId, seq). Switching business project,
 * source version, or destination target immediately invalidates stale responses.
 */
export function createInheritancePreviewGuard(
  initialProjectId = "",
  initialFromTargetId = "",
  initialToTargetId = "",
): InheritancePreviewGuard {
  let activeSeq = 0;
  let activeProjectId = initialProjectId;
  let activeFromTargetId = initialFromTargetId;
  let activeToTargetId = initialToTargetId;

  return {
    next(projectId: string, fromTargetId: string, toTargetId: string): InheritancePreviewToken {
      activeSeq += 1;
      activeProjectId = projectId;
      activeFromTargetId = fromTargetId;
      activeToTargetId = toTargetId;
      return {
        projectId,
        fromTargetId,
        toTargetId,
        seq: activeSeq,
      };
    },
    invalidate(projectId?: string, fromTargetId?: string, toTargetId?: string): number {
      activeSeq += 1;
      if (projectId !== undefined) activeProjectId = projectId;
      if (fromTargetId !== undefined) activeFromTargetId = fromTargetId;
      if (toTargetId !== undefined) activeToTargetId = toTargetId;
      return activeSeq;
    },
    isCurrent(token: InheritancePreviewToken): boolean {
      return (
        token.seq === activeSeq &&
        token.projectId === activeProjectId &&
        token.fromTargetId === activeFromTargetId &&
        token.toTargetId === activeToTargetId
      );
    },
    currentSeq(): number {
      return activeSeq;
    },
  };
}

export interface InheritanceApplySummary {
  appliedCount: number | null;
  skippedCount: number | null;
  failedCount: number | null;
  countsUnknown: boolean;
  results: RevlabVersionInheritanceApplyItemResult[];
}

/**
 * Summarizes an inheritance apply response honestly from per-item `results`
 * and explicit server counts. Never fabricates "all succeeded" from the request
 * length when server counts and results are missing.
 */
export function summarizeInheritanceApplyResult(
  res: RevlabVersionInheritanceApplyResult | null | undefined,
): InheritanceApplySummary {
  const results = Array.isArray(res?.results) ? res.results : [];
  const hasResults = results.length > 0;
  const hasExplicitCounts =
    typeof res?.applied_count === "number" ||
    typeof res?.skipped_count === "number" ||
    typeof res?.failed_count === "number";

  if (!hasResults && !hasExplicitCounts) {
    return {
      appliedCount: null,
      skippedCount: null,
      failedCount: null,
      countsUnknown: true,
      results: [],
    };
  }

  let appliedFromResults = 0;
  let skippedFromResults = 0;
  let failedFromResults = 0;
  for (const item of results) {
    const st = String(item?.status ?? "").toLowerCase();
    if (st === "applied") appliedFromResults += 1;
    else if (st === "skipped") skippedFromResults += 1;
    else failedFromResults += 1;
  }

  const appliedCount =
    typeof res?.applied_count === "number" && Number.isFinite(res.applied_count)
      ? res.applied_count
      : appliedFromResults;
  const skippedCount =
    typeof res?.skipped_count === "number" && Number.isFinite(res.skipped_count)
      ? res.skipped_count
      : skippedFromResults;
  const failedCount =
    typeof res?.failed_count === "number" && Number.isFinite(res.failed_count)
      ? res.failed_count
      : failedFromResults;

  return {
    appliedCount,
    skippedCount,
    failedCount,
    countsUnknown: false,
    results,
  };
}

// ---------- 3. Research Entry Review Request Serializer ----------

export interface StrictResearchEntryReviewBody {
  ledger_status?: RevlabResearchEntryReviewPayload["ledger_status"];
  status?: RevlabResearchEntryReviewPayload["status"];
  note?: string;
  review_note?: string;
  reason?: string;
  expected_version?: number;
  supporting_refs?: string[];
  contradicting_refs?: string[];
  applicable_target_id?: string | null;
}

/**
 * Serializes PATCH /targets/{id}/research/entries/{entryId}/review without any
 * client-forged `reviewed_by` field (server exclusively stamps reviewer identity)
 * while forwarding `expected_version` for 409 Conflict optimistic concurrency.
 */
export function buildResearchEntryReviewBody(
  payload: RevlabResearchEntryReviewPayload,
): StrictResearchEntryReviewBody {
  const nextStatus = payload.ledger_status ?? payload.status;
  const body: StrictResearchEntryReviewBody = {};
  if (nextStatus) {
    body.ledger_status = nextStatus;
    body.status = nextStatus;
  }
  if (typeof payload.note === "string") body.note = payload.note;
  if (typeof payload.review_note === "string") body.review_note = payload.review_note;
  if (typeof payload.reason === "string") body.reason = payload.reason;
  if (payload.expected_version !== undefined) {
    if (!Number.isSafeInteger(payload.expected_version) || payload.expected_version <= 0) {
      throw new RangeError("expected_version must be a positive integer");
    }
    body.expected_version = payload.expected_version;
  }
  if (Array.isArray(payload.supporting_refs)) {
    body.supporting_refs = payload.supporting_refs;
  }
  if (Array.isArray(payload.contradicting_refs)) {
    body.contradicting_refs = payload.contradicting_refs;
  }
  if (payload.applicable_target_id !== undefined) {
    body.applicable_target_id = payload.applicable_target_id;
  }
  return body;
}

// ---------- 4. Live Memory Read Request Serializer ----------

export interface StrictLiveMemoryReadBody {
  address: string;
  size: number;
  host_id?: string;
  device_id?: string;
  pid?: number;
  package?: string;
  package_name?: string;
  process_name?: string;
  module?: string;
  endian?: "little" | "big";
  endianness?: "little" | "big";
  pointer_size?: 4 | 8;
  ptr_size?: 4 | 8;
  deref_offsets?: number[];
  struct_id?: string;
  struct_def?: RevlabLiveMemoryReadRequest["struct_def"];
}

/**
 * Serializes POST /targets/{id}/memory/read using ONLY backend-handled fields
 * (explicitly omitting legacy unused `process` and `follow_pointers` fields).
 */
export function buildLiveMemoryReadBody(payload: RevlabLiveMemoryReadRequest): StrictLiveMemoryReadBody {
  const body: StrictLiveMemoryReadBody = {
    address: payload.address,
    size: payload.size,
  };
  if (payload.host_id?.trim()) body.host_id = payload.host_id.trim();
  if (payload.device_id?.trim()) body.device_id = payload.device_id.trim();
  if (typeof payload.pid === "number" && Number.isFinite(payload.pid) && payload.pid > 0) {
    body.pid = payload.pid;
  }
  if (payload.package?.trim()) body.package = payload.package.trim();
  if (payload.package_name?.trim()) body.package_name = payload.package_name.trim();
  if (payload.process_name?.trim()) body.process_name = payload.process_name.trim();
  if (payload.module?.trim()) body.module = payload.module.trim();
  if (payload.endian) body.endian = payload.endian;
  if (payload.endianness) body.endianness = payload.endianness;
  if (payload.pointer_size === 4 || payload.pointer_size === 8) body.pointer_size = payload.pointer_size;
  if (payload.ptr_size === 4 || payload.ptr_size === 8) body.ptr_size = payload.ptr_size;
  if (Array.isArray(payload.deref_offsets) && payload.deref_offsets.length > 0) {
    body.deref_offsets = payload.deref_offsets.filter((n) => typeof n === "number" && Number.isFinite(n) && n >= 0);
  }
  if (payload.struct_id?.trim()) body.struct_id = payload.struct_id.trim();
  if (payload.struct_def) body.struct_def = payload.struct_def;
  return body;
}

// ---------- 5. P1-01 & P2-05: Replay DTO & Suspected/Detected Normalization ----------

/**
 * Normalizes structured protection techniques `{id, label, status, evidence_node_count, ...}`
 * with backward-compatible string fallback. Legacy raw strings without structured adjudication
 * default conservatively to `status: "suspected"` so unconfirmed hints are never rendered as
 * confirmed detections.
 */
export function normalizeDetectedTechniques(
  raw?: ReadonlyArray<RevlabReplayDetectedTechnique> | null,
): RevlabProtectionTechniqueSummary[] {
  if (!Array.isArray(raw) || raw.length === 0) return [];
  const out: RevlabProtectionTechniqueSummary[] = [];
  const seen = new Set<string>();
  for (const item of raw) {
    if (typeof item === "string") {
      const label = item.trim();
      if (!label) continue;
      const id = label.toLowerCase();
      if (seen.has(id)) continue;
      seen.add(id);
      out.push({
        id,
        label,
        group: "protection",
        status: "suspected",
        evidence_node_count: 0,
      });
      continue;
    }
    if (!item || typeof item !== "object") continue;
    const id = typeof item.id === "string" && item.id.trim() ? item.id.trim() : item.label?.trim() || "";
    if (!id || seen.has(id)) continue;
    const rawStatus = String(item.status ?? "").toLowerCase();
    if (rawStatus === "not_found") continue;
    const status: "detected" | "suspected" = rawStatus === "detected" ? "detected" : "suspected";
    seen.add(id);
    out.push({
      id,
      label: item.label?.trim() || id,
      group: item.group?.trim() || "protection",
      status,
      evidence_node_count:
        typeof item.evidence_node_count === "number" && Number.isFinite(item.evidence_node_count)
          ? item.evidence_node_count
          : 0,
      dynamic_verified_count:
        typeof item.dynamic_verified_count === "number" && Number.isFinite(item.dynamic_verified_count)
          ? item.dynamic_verified_count
          : undefined,
      matched_signals: Array.isArray(item.matched_signals) ? item.matched_signals : undefined,
      representative_node_ids: Array.isArray(item.representative_node_ids) ? item.representative_node_ids : undefined,
    });
  }
  return out;
}

export interface NormalizedEntryInheritance {
  from_target_id?: string;
  from_target_label?: string;
  from_entry_id?: string;
  from_node_id?: string;
  bucket?: string;
  match_score?: number;
  match_reasons?: string[];
  inherited_at?: string;
}

function metaString(meta: Record<string, unknown> | undefined, key: string): string | undefined {
  const val = meta?.[key];
  return typeof val === "string" && val.trim() ? val.trim() : undefined;
}

function metaNumber(meta: Record<string, unknown> | undefined, key: string): number | undefined {
  const val = meta?.[key];
  return typeof val === "number" && Number.isFinite(val) ? val : undefined;
}

function metaStringArray(meta: Record<string, unknown> | undefined, key: string): string[] | undefined {
  const val = meta?.[key];
  if (!Array.isArray(val)) return undefined;
  const cleaned = val.filter((x): x is string => typeof x === "string" && x.trim().length > 0);
  return cleaned.length > 0 ? cleaned : undefined;
}

/**
 * Extracts inheritance provenance from replay payload, top-level entry fields,
 * AND canonical backend `entry.meta.inherited_from_*` keys.
 */
export function extractEntryInheritance(
  entry?: RevlabResearchEntry | null,
  replayInheritance?: RevlabResearchEntryReplay["inheritance"],
): NormalizedEntryInheritance | null {
  const meta = entry?.meta;
  const fromTargetId =
    replayInheritance?.from_target_id ||
    entry?.inherited_from_target_id ||
    metaString(meta, "inherited_from_target_id") ||
    metaString(meta, "inherited_from_target");
  const fromTargetLabel =
    replayInheritance?.from_target_label || metaString(meta, "inherited_from_label");
  const fromEntryId =
    replayInheritance?.from_entry_id ||
    entry?.inherited_from_entry_id ||
    metaString(meta, "inherited_from_entry_id") ||
    metaString(meta, "inherited_from_entry");
  const fromNodeId =
    metaString(meta, "inherited_from_node_id") || metaString(meta, "inherited_from_node");
  const bucket = metaString(meta, "inheritance_bucket");
  const matchScore =
    replayInheritance?.match_score ??
    entry?.inheritance_score ??
    metaNumber(meta, "inheritance_score");
  const matchReasons =
    replayInheritance?.match_reasons ??
    entry?.inheritance_reasons ??
    metaStringArray(meta, "inheritance_reasons") ??
    metaStringArray(meta, "match_reasons");
  const inheritedAt = replayInheritance?.inherited_at || metaString(meta, "inherited_at");

  if (!fromTargetId && !fromTargetLabel && !fromEntryId && !fromNodeId) {
    return null;
  }
  return {
    from_target_id: fromTargetId,
    from_target_label: fromTargetLabel,
    from_entry_id: fromEntryId,
    from_node_id: fromNodeId,
    bucket,
    match_score: matchScore,
    match_reasons: matchReasons,
    inherited_at: inheritedAt,
  };
}

export interface NormalizedReplayLinkedNode {
  id: string;
  displayName: string;
  name?: string;
  semantic_name?: string;
  layer?: string;
  lang?: string;
  addr?: string;
  dynamic_hits: number;
}

export function normalizeReplayLinkedNode(node: RevlabReplayCitedNode): NormalizedReplayLinkedNode {
  const meta = node.meta;
  const semanticName = node.semantic_name?.trim() || metaString(meta, "semantic_name");
  const name = node.name?.trim() || node.label?.trim();
  const layer = node.layer?.trim() || metaString(meta, "layer");
  const lang = node.lang?.trim() || node.language?.trim();
  const addr = node.addr?.trim() || node.address?.trim();
  const dynamicHits =
    typeof node.dynamic_hits === "number" && Number.isFinite(node.dynamic_hits)
      ? node.dynamic_hits
      : typeof node.hit_count === "number" && Number.isFinite(node.hit_count)
        ? node.hit_count
        : 0;
  return {
    id: node.id,
    displayName: semanticName || name || node.id,
    name,
    semantic_name: semanticName,
    layer,
    lang,
    addr,
    dynamic_hits: dynamicHits,
  };
}

// ---------- 6. Cross-Page Dynamic Verified & Core Node Count Parity ----------

export function isNodeDynamicallyVerified(node: {
  dynamic_verified?: boolean;
  dynamic_hits?: number;
  hit_count?: number;
  evidence?: { dynamic_verified?: boolean; dynamic_hit_count?: number };
}): boolean {
  return Boolean(
    node.dynamic_verified ||
      node.evidence?.dynamic_verified ||
      (typeof node.dynamic_hits === "number" && node.dynamic_hits > 0) ||
      (typeof node.evidence?.dynamic_hit_count === "number" && node.evidence.dynamic_hit_count > 0) ||
      (typeof node.hit_count === "number" && node.hit_count > 0),
  );
}

export function summarizeLedgerEvidence(
  entries: readonly Pick<RevlabResearchEntry, "kind" | "ledger_status" | "review_status" | "status">[],
) {
  let checkpointCount = 0;
  let conflictCount = 0;
  for (const entry of entries) {
    const status = (entry.ledger_status || entry.review_status || entry.status || "").trim().toLowerCase();
    if (entry.kind === "checkpoint" && status === "reviewed") checkpointCount++;
    if (status === "conflicted" || (!status && entry.kind === "conflict")) conflictCount++;
  }
  return { checkpointCount, conflictCount, verified: checkpointCount > 0 && conflictCount === 0 };
}

type CoverageStats = Partial<Pick<NonNullable<CallGraphData["stats"]>, "total_nodes" | "dynamic_verified_count" | "dynamic_verified_nodes">>;

export function graphPanelCoverage(
  loading: boolean,
  error: string | null,
  ...sources: (CoverageStats | null | undefined)[]
) {
  if (error !== null) return { state: "error", coverage: undefined } as const;
  if (loading) return { state: "loading", coverage: undefined } as const;
  const coverage = resolveGraphCoverage(...sources);
  return { state: coverage ? "ready" : "unavailable", coverage } as const;
}

// Keep each pair from one snapshot. Filtered node lists and event counts
// are not equivalent to the number of distinct verified nodes.
export function resolveGraphCoverage(...sources: (CoverageStats | null | undefined)[]) {
  for (const stats of sources) {
    const total = stats?.total_nodes;
    const verified = stats?.dynamic_verified_count ?? stats?.dynamic_verified_nodes;
    if (
      typeof total === "number" && Number.isSafeInteger(total) && total >= 0 &&
      typeof verified === "number" && Number.isSafeInteger(verified) && verified >= 0 && verified <= total
    ) {
      return { total, verified };
    }
  }
  return undefined;
}

export type InheritanceItemLookup = ReadonlyArray<Pick<RevlabInheritanceItem, "id" | "title" | "semantic_name" | "name">>;
