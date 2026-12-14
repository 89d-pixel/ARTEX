"use client";

import * as React from "react";

import { ArrowUpRight, Camera, RefreshCw } from "lucide-react";

import { Button } from "@/components/ui/button";
import { t } from "@/i18n";
import { apiFetch, errorMessage } from "@/lib/api-fetch";

import { completeBinding, editRuntime, type Run, type Runtime, runtimeDraft, sameBinding } from "./analysis-runs";
import {
  bindingKey,
  captureRequest,
  moduleChanges,
  moduleHref,
  type RuntimeModule,
  readCapture,
  readSnapshots,
  SNAPSHOT_CAPTURE_TIMEOUT_MS,
  type Snapshot,
  snapshotPath,
} from "./runtime-snapshots";

type BindingProps = { value: Runtime; onChange: (value: Runtime) => void; disabled: boolean };

export function RuntimeFields({ value, onChange, disabled }: BindingProps) {
  const fields = { host_id: t("Host ID"), device_id: t("Device ID"), package: t("Package name"), branch: t("Branch") };
  return (
    <fieldset className="min-w-0 space-y-2" disabled={disabled}>
      <div className="grid grid-cols-[repeat(auto-fit,minmax(min(100%,9rem),1fr))] gap-2">
        {(Object.keys(fields) as (keyof typeof fields)[]).map((key) => (
          <label key={key} className="min-w-0 space-y-1 text-muted-foreground">
            <span>{fields[key]}</span>
            <input
              data-testid={`runtime-${key}`}
              className="h-8 w-full rounded-md border bg-background px-2 text-foreground"
              autoComplete="off"
              spellCheck={false}
              value={value[key]}
              onChange={(e) => onChange(editRuntime(value, { [key]: e.target.value }))}
            />
          </label>
        ))}
      </div>
      <label className="flex items-start gap-2 [overflow-wrap:anywhere]">
        <input
          type="checkbox"
          data-testid="runtime-consent"
          className="mt-0.5 shrink-0"
          checked={value.consent}
          disabled={!completeBinding(value)}
          onChange={(e) => onChange(editRuntime(value, { consent: e.target.checked }))}
        />
        <span>
          {t(
            "I authorize read-only collection for this host, device, package and branch. The tool will not sign in or bypass protections.",
          )}
        </span>
      </label>
    </fieldset>
  );
}

function ModuleList({ modules, projectId }: { modules: RuntimeModule[]; projectId: string }) {
  const labels = { captured: t("Captured"), metadata_only: t("Metadata only"), unreadable: t("Unreadable") };
  return (
    <ul className="max-h-64 divide-y overflow-y-auto [overflow-wrap:anywhere]">
      {modules.map((item) => (
        <li key={item.id} className="space-y-0.5 py-1.5">
          <div className="flex flex-wrap items-center gap-x-2">
            <strong>{item.name || item.id}</strong>
            {item.is_new && <span className="text-emerald-700 dark:text-emerald-400">{t("New")}</span>}
            <span>{labels[item.status]}</span>
            <span className="text-muted-foreground">{item.size.toLocaleString()} B</span>
            {(item.component_target_id ?? item.target_id)?.trim() && (
              <a
                className="inline-flex items-center gap-1 text-indigo-600 hover:underline dark:text-indigo-300"
                href={moduleHref(item.component_target_id ?? item.target_id ?? "", projectId)}
              >
                {t("Open component")}
                <ArrowUpRight className="size-3.5" />
              </a>
            )}
          </div>
          <p className="font-mono text-muted-foreground">{item.path}</p>
          {item.error && <p className="text-destructive">{item.error}</p>}
          {item.artifact_rel_path && <p className="font-mono">{item.artifact_rel_path}</p>}
          {item.sha256 && <p className="select-all font-mono">SHA-256: {item.sha256}</p>}
        </li>
      ))}
    </ul>
  );
}

function snapshotLabel(item: Snapshot) {
  return `${new Date(item.created_at).toLocaleString()} · #${item.id}`;
}

export function SnapshotResult({ item, baseline }: { item: Snapshot; baseline: Snapshot }) {
  const changes = moduleChanges(item, baseline);
  return (
    <div className="min-w-0 space-y-1 border-t pt-2 [overflow-wrap:anywhere]">
      <div className="font-medium">
        {item.phase === "baseline" ? t("Before sign-in") : t("After sign-in")} · {snapshotLabel(item)}
      </div>
      <p className="text-muted-foreground">
        {item.schema_version === 1
          ? t("Process identity recorded; installation identity is partial.")
          : t("Legacy snapshot: process and installation identity unknown.")}
      </p>
      {item.warnings.length > 0 && (
        <p className="whitespace-pre-wrap text-amber-700 dark:text-amber-400">{item.warnings.join("\n")}</p>
      )}
      {item.phase === "authenticated" && (
        <>
          <p>
            {t("New or changed components")} · {changes.length}
          </p>
          <ModuleList modules={changes} projectId={item.project_id} />
        </>
      )}
      <details>
        <summary className="cursor-pointer text-muted-foreground">
          {t("All components")} · {item.modules.length}
        </summary>
        <ModuleList modules={item.modules} projectId={item.project_id} />
      </details>
    </div>
  );
}

type SnapshotProps = BindingProps & {
  run: Run;
  revision?: number;
  onWriting: (writing: boolean) => void;
};

export function RuntimeSnapshotPanel({ run, revision, value, onChange, disabled, onWriting }: SnapshotProps) {
  // The parent keys this component by run, task, and server binding, not by poll responses.
  const [owner] = React.useState(run);
  const [items, setItems] = React.useState<Snapshot[] | null>(null);
  const [selection, setSelection] = React.useState("");
  const [failure, setFailure] = React.useState("");
  const [loading, setLoading] = React.useState(false);
  const [reconciling, setReconciling] = React.useState(false);
  const onWritingRef = React.useRef(onWriting);
  onWritingRef.current = onWriting;
  const mounted = React.useRef(true);
  const reading = React.useRef<AbortController | null>(null);
  const writing = React.useRef<AbortController | null>(null);

  const refresh = React.useCallback(
    async (preserveFailure = false) => {
      if (writing.current) return;
      reading.current?.abort();
      const request = new AbortController();
      reading.current = request;
      const timer = setTimeout(() => request.abort(), 30000);
      setLoading(true);
      try {
        const res = await apiFetch(snapshotPath(owner), { method: "GET", cache: "no-store", signal: request.signal });
        if (!res.ok) throw Error(await errorMessage(res, t("Load failed")));
        const next = readSnapshots(await res.json(), owner);
        if (!next || request.signal.aborted) throw Error(t("Invalid runtime snapshot response"));
        if (reading.current !== request) return;
        setItems(next);
        if (!preserveFailure) setFailure("");
      } catch (error) {
        if (reading.current !== request) return;
        setItems(null);
        setFailure(!request.signal.aborted && error instanceof Error ? error.message : t("Load failed"));
      } finally {
        clearTimeout(timer);
        if (reading.current === request) {
          reading.current = null;
          setLoading(false);
        }
      }
    },
    [owner],
  );

  // biome-ignore lint/correctness/useExhaustiveDependencies: A revision or a run update invalidates the previous GET.
  React.useEffect(() => {
    void refresh();
    return () => {
      reading.current?.abort();
      reading.current = null;
    };
  }, [refresh, revision, run.updated_at]);
  React.useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      writing.current?.abort();
      writing.current = null;
      onWritingRef.current(false);
    };
  }, []);

  const baselines = items?.filter((item) => item.phase === "baseline") ?? [];
  const bindings = new Map(baselines.map((item) => [bindingKey(item), item]));
  const matching = baselines.filter((item) => sameBinding(item, value));
  const onlyBaseline = matching.length === 1 ? matching[0] : undefined;
  const baseline = selection ? matching.find((item) => item.id === selection) : onlyBaseline;
  const ready = !disabled && !loading && !reconciling && !!items && value.consent && completeBinding(value);

  async function capture(phase: Snapshot["phase"]) {
    if (!ready || !items || reading.current || writing.current) return;
    const post = captureRequest(owner, value, phase, items, phase === "authenticated" ? baseline?.id : undefined);
    if (!post) return;
    const request = new AbortController();
    writing.current = request;
    onWritingRef.current(true);
    let failed = false;
    const timer = setTimeout(() => request.abort(), SNAPSHOT_CAPTURE_TIMEOUT_MS);
    try {
      const res = await apiFetch(post.path, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(post.body),
        signal: request.signal,
      });
      if (!res.ok) throw Error(await errorMessage(res, t("Snapshot collection failed")));
      const next = readCapture(await res.json(), owner, post);
      if (!next || request.signal.aborted || items.some((item) => item.id === next.id))
        throw Error(t("Invalid runtime snapshot response"));
      if (writing.current !== request) return;
      setItems([next, ...items]);
      if (next.phase === "baseline") setSelection(next.id);
      setFailure("");
    } catch (error) {
      if (writing.current !== request) return;
      // The device may have completed after a timeout. Reconcile history before allowing another POST.
      failed = true;
      setItems(null);
      setReconciling(true);
      const detail =
        !request.signal.aborted && error instanceof Error ? error.message : t("Snapshot collection failed");
      setFailure(`${t("Snapshot result may be unknown. Refreshing history before another capture.")} ${detail}`);
    } finally {
      clearTimeout(timer);
      if (writing.current === request) {
        writing.current = null;
        if (failed) await refresh(true);
        // An unmounted or superseded scope must never release a new request.
        if (mounted.current && !writing.current) {
          setReconciling(false);
          onWritingRef.current(false);
        }
      }
    }
  }

  return (
    <section className="min-w-0 space-y-2 py-2" data-testid="runtime-snapshots">
      <div className="flex flex-wrap items-center gap-2">
        <select
          className="h-8 min-w-0 max-w-full rounded-md border bg-background px-2"
          disabled={disabled || !bindings.size}
          aria-label={t("Snapshot history")}
          value={bindings.has(bindingKey(value)) ? bindingKey(value) : ""}
          onChange={(e) => {
            const item = bindings.get(e.target.value);
            setSelection("");
            onChange(runtimeDraft(item));
          }}
        >
          <option value="">{t("New branch")}</option>
          {Array.from(bindings, ([key, item]) => (
            <option key={key} value={key}>
              {item.branch} · {item.package} · {item.device_id} · {item.host_id}
            </option>
          ))}
        </select>
        <Button
          type="button"
          variant="ghost"
          size="xs"
          disabled={disabled || loading}
          title={t("Refresh")}
          aria-label={t("Refresh")}
          onClick={() => void refresh()}
        >
          <RefreshCw className={loading ? "animate-spin" : ""} />
        </Button>
      </div>
      <RuntimeFields
        value={value}
        disabled={disabled}
        onChange={(next) => {
          if (!sameBinding(value, next)) setSelection("");
          onChange(next);
        }}
      />
      <div className="flex flex-wrap items-center gap-2">
        <Button
          type="button"
          variant="outline"
          size="xs"
          data-testid="runtime-baseline"
          disabled={!ready}
          onClick={() => void capture("baseline")}
        >
          <Camera />
          1. {t("Capture baseline")}
        </Button>
        <span>2. {t("Sign in manually on the device")}</span>
        <Button
          type="button"
          variant="outline"
          size="xs"
          data-testid="runtime-authenticated"
          disabled={!ready || !baseline}
          onClick={() => void capture("authenticated")}
        >
          <Camera />
          3. {t("Capture after sign-in")}
        </Button>
      </div>
      {failure && (
        <p role="alert" className="text-destructive [overflow-wrap:anywhere]">
          {failure}
        </p>
      )}
      {matching.length > 0 && (
        <select
          className="h-8 max-w-full rounded-md border bg-background px-2"
          disabled={disabled}
          aria-label={t("Select baseline")}
          value={baseline?.id ?? ""}
          onChange={(e) => setSelection(e.target.value)}
        >
          <option value="" disabled>
            {t("Select baseline")}
          </option>
          {matching.map((item) => (
            <option key={item.id} value={item.id}>
              {snapshotLabel(item)}
            </option>
          ))}
        </select>
      )}
      {baseline && (
        <>
          <SnapshotResult key={baseline.id} item={baseline} baseline={baseline} />
          {items
            ?.filter((item) => item.baseline_id === baseline.id)
            .map((item) => (
              <SnapshotResult key={item.id} item={item} baseline={baseline} />
            ))}
        </>
      )}
    </section>
  );
}
