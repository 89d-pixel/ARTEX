import type { RevlabTarget } from "./types";

// GET /targets uses the same (created_at, id) order as FindTargetBySHA256.
// Keep an explicitly opened historical version reachable without merging data.
export function visibleProjects(targets: RevlabTarget[], selected?: string | null): RevlabTarget[] {
  const bySample = new Map<string, RevlabTarget>();
  for (const target of targets) {
    const key = target.sha256 ? "sha:" + target.sha256 : "id:" + target.id;
    if (!bySample.has(key) || target.id === selected) bySample.set(key, target);
  }
  return Array.from(bySample.values());
}
