"use client";

import * as React from "react";

import { RefreshCw } from "lucide-react";

import { Button } from "@/components/ui/button";
import { t } from "@/i18n";
import { apiFetch, errorMessage } from "@/lib/api-fetch";

import type { Run } from "./analysis-runs";
import { SnapshotResult } from "./runtime-snapshot-panel";
import { readSnapshots, type Snapshot, snapshotPath } from "./runtime-snapshots";

export function RuntimeHistoryPanel({ run, revision }: { run: Run; revision?: number }) {
  const [items, setItems] = React.useState<Snapshot[] | null>(null);
  const [failure, setFailure] = React.useState("");
  const [loading, setLoading] = React.useState(false);
  const [selection, setSelection] = React.useState("");
  const [reload, setReload] = React.useState(0);
  const { id, target_id, project_id, task_id, updated_at } = run;
  // biome-ignore lint/correctness/useExhaustiveDependencies: Run changes and explicit refreshes invalidate archived history.
  React.useEffect(() => {
    setItems(null);
    setFailure("");
    if (!task_id || !project_id) {
      setLoading(false);
      return;
    }
    const owner = { id, target_id, project_id, task_id };
    const controller = new AbortController();
    let current = true;
    const timer = setTimeout(() => controller.abort(), 30000);
    setLoading(true);
    void (async () => {
      try {
        const response = await apiFetch(snapshotPath(owner), { cache: "no-store", signal: controller.signal });
        if (!response.ok) throw Error(await errorMessage(response, t("Load failed")));
        const rows = readSnapshots(await response.json(), owner);
        if (!rows) throw Error(t("Invalid runtime snapshot response"));
        if (current && !controller.signal.aborted) setItems(rows);
      } catch (error) {
        if (current)
          setFailure(error instanceof Error && !controller.signal.aborted ? error.message : t("Load failed"));
      } finally {
        clearTimeout(timer);
        if (current) setLoading(false);
      }
    })();
    return () => {
      current = false;
      clearTimeout(timer);
      controller.abort();
    };
  }, [id, target_id, project_id, task_id, updated_at, revision, reload]);

  const baselines = items?.filter((item) => item.phase === "baseline") ?? [];
  const baseline = baselines.find((item) => item.id === selection) ?? baselines[0];
  return (
    <section className="min-w-0 space-y-2 py-2" data-testid="runtime-history">
      <p className="text-muted-foreground">{t("This view shows archived evidence only.")}</p>
      {!project_id && <p>{t("Project scope unavailable")}</p>}
      {project_id && !task_id && <p>{t("No linked task yet.")}</p>}
      {project_id && task_id && (
        <>
          <div className="flex flex-wrap items-center gap-2">
            <select
              className="h-8 min-w-0 max-w-full rounded-md border bg-background px-2"
              aria-label={t("Snapshot history")}
              disabled={loading || !baselines.length}
              value={baseline?.id ?? ""}
              onChange={(event) => setSelection(event.target.value)}
            >
              <option value="" disabled>
                {t("Select baseline")}
              </option>
              {baselines.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.branch} · {item.package} · {item.device_id} · {item.host_id} ·{" "}
                  {new Date(item.created_at).toLocaleString()}
                </option>
              ))}
            </select>
            <Button
              type="button"
              variant="ghost"
              size="xs"
              disabled={loading}
              aria-label={t("Refresh")}
              onClick={() => setReload((value) => value + 1)}
            >
              <RefreshCw className={loading ? "animate-spin" : ""} />
            </Button>
          </div>
          {failure && (
            <p role="alert" className="text-destructive [overflow-wrap:anywhere]">
              {failure}
            </p>
          )}
          {loading && <p role="status">{t("Loading...")}</p>}
          {items?.length === 0 && <p>{t("No archived runtime snapshots.")}</p>}
          {baseline && (
            <>
              <SnapshotResult item={baseline} baseline={baseline} />
              {items
                ?.filter((item) => item.baseline_id === baseline.id)
                .map((item) => (
                  <SnapshotResult key={item.id} item={item} baseline={baseline} />
                ))}
            </>
          )}
        </>
      )}
    </section>
  );
}
