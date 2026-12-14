import type {
  RevlabBaselineRecord,
  RevlabRegressionResult,
  RevlabReportQualityAssessment,
  RevlabResearchWorkspace,
} from "./types";

// A consolidated preview is assembled in the browser. A new clean assessment
// must not authorize an older copy of the ledger, even for the same target.
export function matchesDeliveryLedger(
  targetId: string,
  projectId: string | undefined,
  research: RevlabResearchWorkspace | null,
  quality: RevlabReportQualityAssessment | null,
): boolean {
  const scope = projectId ?? "";
  if (
    !targetId ||
    research?.target_id !== targetId ||
    quality?.target_id !== targetId ||
    quality.project_id !== scope ||
    quality.delivery_ready !== true ||
    quality.assessment?.clean_verified !== true ||
    !Array.isArray(quality.research_entries) ||
    !quality.research_entries.length ||
    !Array.isArray(research.lines)
  )
    return false;
  const remaining = new Map(quality.research_entries.map((e) => [e.id, e]));
  if (remaining.size !== quality.research_entries.length) return false;
  for (const line of research.lines) {
    if (line.target_id !== targetId || (line.project_id ?? "") !== scope || !Array.isArray(line.entries)) return false;
    for (const entry of line.entries) {
      const current = remaining.get(entry.id);
      if (
        !entry.id ||
        !current ||
        current.target_id !== targetId ||
        entry.target_id !== targetId ||
        current.line_id !== line.id ||
        entry.line_id !== line.id ||
        !Number.isSafeInteger(entry.version) ||
        (entry.version ?? 0) < 1 ||
        current.version !== entry.version
      )
        return false;
      remaining.delete(entry.id);
    }
  }
  return remaining.size === 0;
}

export interface RegressionRequestToken {
  reqSeq: number;
  targetId: string;
  baselineId: string;
  baselineTargetId?: string;
}

export interface RegressionGuard {
  next(targetId: string, baselineId: string, baselineTargetId?: string): RegressionRequestToken;
  invalidate(targetId?: string, baselineId?: string, baselineTargetId?: string): number;
  isCurrent(token: RegressionRequestToken): boolean;
  currentSeq(): number;
}

/**
 * Pure generation + identity guard ensuring out-of-order regression diff responses
 * from an earlier target, baseline, or request sequence are never committed.
 */
export function isRegressionResultCurrent(
  reqSeq: number,
  activeSeq: number,
  reqTargetId: string,
  activeTargetId: string,
  reqBaselineId: string,
  activeBaselineId: string,
  reqBaselineTargetId?: string,
  activeBaselineTargetId?: string,
): boolean {
  if (reqSeq !== activeSeq) return false;
  if (!reqTargetId || reqTargetId !== activeTargetId) return false;
  if (!reqBaselineId || reqBaselineId !== activeBaselineId) return false;
  if (reqBaselineTargetId !== undefined || activeBaselineTargetId !== undefined) {
    const resolvedReqSource = [reqBaselineTargetId, reqTargetId].find(Boolean) ?? "";
    const resolvedActiveSource = [activeBaselineTargetId, activeTargetId].find(Boolean) ?? "";
    if (resolvedReqSource !== resolvedActiveSource) return false;
  }
  return true;
}

/**
 * Creates a lightweight generation guard for regression diff async lifecycles.
 * Incrementing via `invalidate()` on target switch, baseline selection change,
 * or baseline freeze immediately rejects any older in-flight response.
 */
export function createRegressionGuard(
  initialTargetId = "",
  initialBaselineId = "",
  initialBaselineTargetId?: string,
): RegressionGuard {
  let activeSeq = 0;
  let activeTargetId = initialTargetId;
  let activeBaselineId = initialBaselineId;
  let activeBaselineTargetId = initialBaselineTargetId;

  return {
    next(targetId: string, baselineId: string, baselineTargetId?: string): RegressionRequestToken {
      activeSeq += 1;
      activeTargetId = targetId;
      activeBaselineId = baselineId;
      activeBaselineTargetId = baselineTargetId;
      return {
        reqSeq: activeSeq,
        targetId,
        baselineId,
        baselineTargetId,
      };
    },
    invalidate(targetId?: string, baselineId?: string, baselineTargetId?: string): number {
      activeSeq += 1;
      if (targetId !== undefined) activeTargetId = targetId;
      if (baselineId !== undefined) activeBaselineId = baselineId;
      if (baselineTargetId !== undefined) activeBaselineTargetId = baselineTargetId;
      return activeSeq;
    },
    isCurrent(token: RegressionRequestToken): boolean {
      return isRegressionResultCurrent(
        token.reqSeq,
        activeSeq,
        token.targetId,
        activeTargetId,
        token.baselineId,
        activeBaselineId,
        token.baselineTargetId,
        activeBaselineTargetId,
      );
    },
    currentSeq(): number {
      return activeSeq;
    },
  };
}

/**
 * Binds the displayed or graph-highlighted regression baseline label strictly to
 * the regression result itself (`result.baseline_label` or matching `result.baseline_id`),
 * never falling back to a live dropdown selection that may have moved on.
 */
export function resolveRegressionBaselineLabel(
  result: Pick<RevlabRegressionResult, "baseline_id" | "baseline_label"> | null | undefined,
  baselines: ReadonlyArray<Pick<RevlabBaselineRecord, "id" | "label">> = [],
): string {
  if (!result) return "";
  const explicit = result.baseline_label?.trim();
  if (explicit) return explicit;
  const matched = baselines.find((b) => b.id === result.baseline_id)?.label?.trim();
  if (matched) return matched;
  return result.baseline_id || "";
}

/**
 * Guard ensuring a late-arriving baseline freeze response only auto-selects the
 * newly frozen baseline (and invalidates regression) if the user has NOT switched
 * target, changed baseline source target, or manually picked another baseline while
 * the freeze request was in flight.
 */
export function shouldApplyFreezeSelection(
  reqTargetId: string,
  currentTargetId: string,
  reqBaselineTargetId: string,
  currentBaselineTargetId: string,
  freezeSelectionSeq: number,
  currentSelectionSeq: number,
): boolean {
  if (!reqTargetId || reqTargetId !== currentTargetId) return false;
  const resolvedReqSource = reqBaselineTargetId || reqTargetId;
  const resolvedCurrentSource = currentBaselineTargetId || currentTargetId;
  if (resolvedReqSource !== resolvedCurrentSource) return false;
  if (freezeSelectionSeq !== currentSelectionSeq) return false;
  return true;
}

/**
 * Guard ensuring a failed baseline-list refresh never clears or overwrites a newer
 * user selection (e.g., when a post-freeze refresh fails transiently or the user
 * switched target / baseline source / baseline selection while the fetch was in flight).
 */
export function shouldClearSelectionOnBaselineLoadError(
  reqTargetId: string,
  currentTargetId: string,
  reqBaselineTargetId: string,
  currentBaselineTargetId: string,
  reqSelectionSeq: number,
  currentSelectionSeq: number,
  preserveSelectionOnError = false,
): boolean {
  if (preserveSelectionOnError) return false;
  return shouldApplyFreezeSelection(
    reqTargetId,
    currentTargetId,
    reqBaselineTargetId,
    currentBaselineTargetId,
    reqSelectionSeq,
    currentSelectionSeq,
  );
}
