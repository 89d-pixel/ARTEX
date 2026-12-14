"use client";
import * as React from "react";

import { Button } from "@/components/ui/button";
import { t } from "@/i18n";
import { apiFetch, errorMessage } from "@/lib/api-fetch";

import type { Run, Runtime } from "./analysis-runs";
import { runtimeExperimentRequest } from "./api";
import {
  type RuntimeExperiment,
  type RuntimePreflight,
  RuntimeResponseGate,
  readRuntimeExperiment,
  runtimeCanExecute,
  runtimeControlBody,
  runtimeExperimentBase,
  runtimeExperimentPath,
  runtimeStateLabel,
} from "./runtime-experiments";
import { RuntimeFields } from "./runtime-snapshot-panel";
import { RuntimeTestPanel } from "./runtime-test-panel";

type Props = {
  selectedExperimentId?: string;
  onSelected?: (id: string) => void;
  run: Run;
  binding: Runtime;
  onBinding: (value: Runtime) => void;
  nodeId?: string;
  scopeEpoch: number;
  onWriting: (writing: boolean) => void;
};
export function RuntimeExperimentPanel(props: Props) {
  return (
    <ScopedExperimentPanel
      key={JSON.stringify([
        props.run.target_id,
        props.run.project_id,
        props.run.id,
        props.run.task_id,
        props.scopeEpoch,
      ])}
      {...props}
    />
  );
}
function ScopedExperimentPanel({
  run,
  binding,
  onBinding,
  nodeId = "",
  selectedExperimentId = "",
  onSelected,
  onWriting,
}: Props) {
  const [node, setNode] = React.useState(nodeId),
    [kind, setKind] = React.useState("return_override"),
    [targetKey, setTargetKey] = React.useState("local_display_branch"),
    [value, setValue] = React.useState("true"),
    [fixture, setFixture] = React.useState("android-runtime-lab-v1");
  const [preflight, setPreflight] = React.useState<RuntimePreflight | null>(null),
    [experiment, setExperiment] = React.useState<RuntimeExperiment | null>(null),
    [history, setHistory] = React.useState<RuntimeExperiment[]>([]),
    [script, setScript] = React.useState(""),
    [confirmed, setConfirmed] = React.useState(false),
    [busy, setBusy] = React.useState(false),
    [failure, setFailure] = React.useState("");
  const [baselineId, setBaselineId] = React.useState("");
  const [note, setNote] = React.useState(""),
    [evidence, setEvidence] = React.useState(""),
    [events, setEvents] = React.useState<unknown[]>([]);
  const gate = React.useRef(new RuntimeResponseGate()),
    writing = React.useRef(false),
    controller = React.useRef<AbortController | null>(null),
    selected = React.useRef(selectedExperimentId),
    mounted = React.useRef(true),
    report = React.useRef(onWriting);
  report.current = onWriting;
  const base = runtimeExperimentBase(run);
  const writable = run.state !== "cancelled" && run.state !== "failed";
  const scope = {
    project_id: run.project_id,
    run_id: run.id,
    host_id: binding.host_id,
    device_id: binding.device_id,
    package: binding.package,
    branch: binding.branch,
  };
  async function request(path: string, body?: unknown, method = body === undefined ? "GET" : "POST") {
    return runtimeExperimentRequest(path, body, controller.current?.signal, method);
  }
  const refresh = React.useCallback(async () => {
    if (writing.current || !mounted.current) return;
    const token = gate.current.request();
    try {
      const response = await apiFetch(runtimeExperimentPath(run, selected.current), { cache: "no-store" });
      if (!response.ok) throw Error(await errorMessage(response, t("Load failed")));
      const data = await response.json();
      if (!mounted.current || !gate.current.current(token)) return;
      if (selected.current) {
        const e = readRuntimeExperiment(data.experiment, run);
        if (!e) throw Error(t("Invalid runtime experiment response"));
        if (gate.current.accept(token, e)) {
          setExperiment(e);
          setScript(typeof data.script === "string" ? data.script : "");
        }
      } else {
        const rows = Array.isArray(data.experiments)
          ? data.experiments.map((item: unknown) => readRuntimeExperiment(item, run))
          : null;
        if (!rows || rows.some((item: RuntimeExperiment | null) => !item))
          throw Error(t("Invalid runtime experiment response"));
        setHistory(rows as RuntimeExperiment[]);
      }
    } catch (error) {
      if (mounted.current && gate.current.current(token))
        setFailure(error instanceof Error ? error.message : t("Load failed"));
    }
  }, [run]);
  React.useEffect(() => {
    mounted.current = true;
    void refresh();
    const timer = setInterval(() => void refresh(), 2000);
    return () => {
      mounted.current = false;
      gate.current.reset();
      clearInterval(timer);
      controller.current?.abort();
      report.current(false);
    };
  }, [refresh]);
  async function perform(work: () => Promise<void>) {
    if (writing.current) return;
    writing.current = true;
    setBusy(true);
    report.current(true);
    controller.current = new AbortController();
    gate.current.reset();
    const timer = setTimeout(() => controller.current?.abort(), 30000);
    try {
      await work();
    } catch (error) {
      if (mounted.current) {
        setFailure(
          `${t("Runtime result may be unknown. Refresh status before another action.")} ${error instanceof Error ? error.message : ""}`,
        );
        setConfirmed(false);
      }
    } finally {
      clearTimeout(timer);
      writing.current = false;
      if (mounted.current) {
        setBusy(false);
        report.current(false);
        await refresh();
      }
    }
  }
  React.useEffect(() => {
    const executing = experiment
      ? ["queued", "preparing", "running", "collecting"].includes(experiment.lifecycle) ||
        ["stopping", "restarting", "collecting"].includes(experiment.recovery)
      : false;
    report.current(busy || executing);
  }, [busy, experiment]);
  const controlsDisabled = busy || !experiment;
  function apply(data: Record<string, unknown>) {
    if (!mounted.current) return;
    const e = readRuntimeExperiment(data.experiment, run);
    if (!e) throw Error(t("Invalid runtime experiment response"));
    selected.current = e.id;
    onSelected?.(e.id);
    setExperiment(e);
    if (typeof data.script === "string") setScript(data.script);
    setFailure("");
  }
  function control(action: string, fields: Record<string, unknown> = {}) {
    if (!experiment) return;
    void perform(async () => {
      const body = runtimeControlBody(experiment, {
        ...fields,
        ...(["execute", "stop", "restorations", "tests"].includes(action)
          ? { idempotency_key: crypto.randomUUID() }
          : {}),
      });
      apply(
        await request(
          `${base}/${encodeURIComponent(experiment.id)}/${action}`,
          body,
          action === "availability" ? "PATCH" : "POST",
        ),
      );
    });
  }
  function edit() {
    setConfirmed(false);
    setExperiment(null);
    selected.current = "";
    onSelected?.("");
    setEvents([]);
    gate.current.reset();
  }
  return (
    <section className="min-w-0 space-y-3 border-t pt-3 text-xs" data-testid="runtime-experiment-panel">
      <strong>{t("Runtime experiments")}</strong>
      <p>{t("Experiments are limited to registered builds of the owned fixture.")}</p>
      <RuntimeFields value={binding} onChange={onBinding} disabled={busy} />
      <input
        aria-label={t("Baseline observation ID")}
        className="w-full rounded border bg-background p-1"
        value={baselineId}
        disabled={busy}
        onChange={(event) => {
          setBaselineId(event.target.value);
          edit();
        }}
      />
      <div className="flex flex-wrap gap-2">
        <input
          aria-label={t("Runtime node ID")}
          className="min-w-40 rounded border bg-background p-1"
          value={node}
          disabled={busy}
          onChange={(event) => {
            setNode(event.target.value);
            edit();
          }}
        />
        <input
          aria-label={t("Fixture manifest ID")}
          className="rounded border bg-background p-1"
          value={fixture}
          disabled={busy}
          onChange={(event) => {
            setFixture(event.target.value);
            edit();
          }}
        />
        <select
          aria-label={t("Experiment kind")}
          value={kind}
          disabled={busy}
          onChange={(event) => {
            setKind(event.target.value);
            edit();
          }}
        >
          <option value="return_override">{t("Fixed return override")}</option>
          <option value="script">{t("Registered fixture script")}</option>
        </select>
        {kind === "return_override" && (
          <>
            <select
              aria-label={t("Fixture target")}
              disabled={busy}
              value={targetKey}
              onChange={(event) => {
                setTargetKey(event.target.value);
                setValue(event.target.value === "local_display_branch" ? "true" : "25");
                edit();
              }}
            >
              <option value="local_display_branch">currentState()Z</option>
              <option value="branch_result">resultCode(I)I</option>
              <option value="score_event">applyEvent(II)I</option>
              <option value="native_score">scoreDelta</option>
            </select>
            <input
              aria-label={t("Expected return value")}
              value={value}
              disabled={busy}
              onChange={(event) => {
                setValue(event.target.value);
                edit();
              }}
            />
          </>
        )}
        <Button
          size="xs"
          disabled={busy || !writable || !binding.consent || !node}
          onClick={() =>
            void perform(async () => {
              const result = await request(`/revlab/targets/${encodeURIComponent(run.target_id)}/runtime/preflight`, {
                scope,
                node_ids: [node],
                operation_kind: kind,
              });
              if (mounted.current) {
                setPreflight(result);
                setFailure("");
              }
            })
          }
        >
          {t("Read-only preflight")}
        </Button>
        <Button
          size="xs"
          disabled={busy || !writable || !preflight || !binding.consent}
          onClick={() =>
            void perform(async () => {
              const data = await request(`/revlab/targets/${encodeURIComponent(run.target_id)}/runtime-observations`, {
                scope,
                preflight_id: preflight?.id,
                node_ids: [node],
                purpose: "before",
                duration_sec: 3,
                setup_consent: true,
              });
              if (mounted.current && typeof data.observation_id === "string") setBaselineId(data.observation_id);
            })
          }
        >
          {t("Collect baseline observation")}
        </Button>
        <Button
          size="xs"
          disabled={busy || !writable || !preflight}
          onClick={() =>
            void perform(async () => {
              const scriptId = "score_plus_25_v1";
              const operation =
                kind === "return_override"
                  ? {
                      target_key: targetKey,
                      return_type: targetKey === "local_display_branch" ? "boolean" : "int32",
                      value: JSON.parse(value),
                    }
                  : {
                      script_artifact_id: scriptId,
                      script_sha256: preflight?.fixtures?.[fixture]?.runtime_scripts?.[scriptId] ?? "",
                    };
              apply(
                await request(`${base}/preview`, {
                  scope,
                  preflight_id: preflight?.id,
                  kind,
                  fixture_manifest_id: fixture,
                  node_ids: [node],
                  operation,
                  timeout_sec: 15,
                  ...(baselineId ? { baseline_observation_id: baselineId } : {}),
                }),
              );
            })
          }
        >
          {t("Preview fixed experiment")}
        </Button>
      </div>
      <select
        aria-label={t("Experiment history")}
        disabled={busy}
        value={experiment?.id ?? ""}
        onChange={(event) => {
          selected.current = event.target.value;
          onSelected?.(event.target.value);
          setEvents([]);
          setConfirmed(false);
          gate.current.reset();
          void refresh();
        }}
      >
        <option value="">{t("Select experiment")}</option>
        {history.map((e) => (
          <option key={e.id} value={e.id}>
            {e.id} · {runtimeStateLabel(e.lifecycle, t)}
          </option>
        ))}
        {experiment && !history.some((e) => e.id === experiment.id) && (
          <option value={experiment.id}>{experiment.id}</option>
        )}
      </select>
      <Button
        size="xs"
        variant="outline"
        disabled={busy}
        onClick={() => {
          selected.current = "";
          onSelected?.("");
          setEvents([]);
          setExperiment(null);
          void refresh();
        }}
      >
        {t("Refresh experiment history")}
      </Button>
      {failure && (
        <p role="alert" className="text-destructive">
          {failure}
        </p>
      )}
      {preflight?.blockers.map((blocker) => (
        <p key={blocker} className="text-amber-700">
          {t("Execution blocker")}: {blocker}
        </p>
      ))}
      {experiment && (
        <>
          <p className="break-all">
            {experiment.id} · {t("Revision")}: {experiment.revision}
          </p>
          <p>
            {t("Execution")}: {runtimeStateLabel(experiment.execution_state, t)} · {t("Verification")}:{" "}
            {runtimeStateLabel(experiment.verification, t)} · {t("Recovery")}:{" "}
            {runtimeStateLabel(experiment.recovery, t)} · {t("Automatic tests")}:{" "}
            {runtimeStateLabel(experiment.automated_verdict, t)}
          </p>
          <p className="break-all">SHA-256: {experiment.script_sha256}</p>
          <RuntimeTestPanel
            key={experiment.id}
            experiment={experiment}
            busy={busy}
            writable={writable}
            control={control}
            select={setEvidence}
          />
          <p>
            {t("Preview expires")}: {new Date(experiment.expires_at).toLocaleString()}
          </p>
          {experiment.blockers.map((blocker) => (
            <p key={blocker}>
              {t("Execution blocker")}: {blocker}
            </p>
          ))}
          <details open>
            <summary>{t("Fixed script and restoration plan")}</summary>
            <pre className="max-h-60 overflow-auto whitespace-pre-wrap">{script}</pre>
            <pre>{experiment.restore_plan.join("\n")}</pre>
          </details>
          <label className="flex gap-2">
            <input
              type="checkbox"
              checked={confirmed}
              disabled={busy || !writable || !!experiment.execution_id}
              onChange={(event) => setConfirmed(event.target.checked)}
            />
            {t("I confirm this exact script, scope, process, timeout and restoration plan.")}
          </label>
          <div className="flex flex-wrap gap-2">
            <Button
              size="xs"
              disabled={
                controlsDisabled || !writable || !confirmed || !experiment.executable || !!experiment.execution_id
              }
              onClick={() => control("approvals", { consent: true, preview_sha256: experiment.preview_sha256 })}
            >
              {t("Approve fixed preview")}
            </Button>
            <Button
              size="xs"
              disabled={busy || !writable || !runtimeCanExecute(experiment, confirmed)}
              onClick={() =>
                control("execute", { approval_id: experiment.approval?.id, preview_sha256: experiment.preview_sha256 })
              }
            >
              {t("Execute approved experiment")}
            </Button>
            <Button size="xs" disabled={controlsDisabled || !experiment.execution_id} onClick={() => control("stop")}>
              {t("Stop owned executor")}
            </Button>
            <Button
              size="xs"
              disabled={controlsDisabled || !experiment.execution_id}
              onClick={() => control("reconcile", { action: "query_hostd" })}
            >
              {t("Query original execution")}
            </Button>
            <Button
              size="xs"
              disabled={controlsDisabled}
              onClick={() => control("availability", { enabled: !experiment.enabled })}
            >
              {experiment.enabled ? t("Disable future execution") : t("Enable future execution")}
            </Button>
          </div>
          {experiment.execution ? (
            <pre className="max-h-60 overflow-auto whitespace-pre-wrap">
              {JSON.stringify(experiment.execution, null, 2)}
            </pre>
          ) : (
            <p>{t("Output is pending executor completion.")}</p>
          )}
          <textarea
            aria-label={t("Operator review note")}
            value={note}
            onChange={(event) => setNote(event.target.value)}
            className="w-full rounded border bg-background p-2"
          />
          <input
            aria-label={t("Observation evidence IDs")}
            value={evidence}
            onChange={(event) => setEvidence(event.target.value)}
            className="w-full rounded border bg-background p-2"
          />
          <div className="flex flex-wrap gap-2">
            <Button
              size="xs"
              disabled={controlsDisabled || !experiment.execution_id}
              onClick={() => control("reconcile", { action: "start_verification", consent: true })}
            >
              {t("Collect verification observation")}
            </Button>
            <Button
              size="xs"
              disabled={controlsDisabled || !note || !evidence}
              onClick={() =>
                control("reviews", {
                  verdict: "verified",
                  note,
                  evidence_ids: evidence
                    .split(",")
                    .map((x) => x.trim())
                    .filter(Boolean),
                })
              }
            >
              {t("Record verified review")}
            </Button>
            <Button
              size="xs"
              disabled={controlsDisabled || !note || !evidence}
              onClick={() =>
                control("reviews", {
                  claim_scope: "recovery",
                  verdict: "verified",
                  note,
                  evidence_ids: evidence
                    .split(",")
                    .map((id) => id.trim())
                    .filter(Boolean),
                })
              }
            >
              {t("Record verified recovery")}
            </Button>
            <Button
              size="xs"
              disabled={controlsDisabled || !note}
              onClick={() => control("reviews", { verdict: "rejected", note, evidence_ids: [] })}
            >
              {t("Record rejected review")}
            </Button>
            <Button
              size="xs"
              disabled={controlsDisabled || !note || experiment.execution_state !== "unknown"}
              onClick={() => control("reconcile", { action: "reject", note, evidence_ids: [] })}
            >
              {t("Close with execution unknown")}
            </Button>
            <Button
              size="xs"
              disabled={controlsDisabled || !experiment.execution_id}
              onClick={() => control("restorations", { action: "stop_check", consent: true })}
            >
              {t("Check executor stop")}
            </Button>
            <Button
              size="xs"
              disabled={controlsDisabled || !experiment.execution_id || !binding.consent}
              onClick={() => control("restorations", { action: "restart_and_verify", consent: true })}
            >
              {t("Restart fixture and capture baseline")}
            </Button>
            <Button
              size="xs"
              disabled={busy}
              onClick={() =>
                void perform(async () => {
                  const data = await request(runtimeExperimentPath(run, experiment.id, "/events"));
                  if (mounted.current) setEvents(Array.isArray(data.events) ? data.events : []);
                })
              }
            >
              {t("Load experiment events")}
            </Button>
            <Button
              size="xs"
              disabled={busy}
              onClick={() =>
                void perform(async () => {
                  const response = await apiFetch(runtimeExperimentPath(run, experiment.id, "/export"));
                  if (!response.ok) throw Error(await errorMessage(response, t("Export failed")));
                  const objectURL = URL.createObjectURL(await response.blob());
                  const a = document.createElement("a");
                  a.href = objectURL;
                  a.download = `${experiment.id}.zip`;
                  a.click();
                  URL.revokeObjectURL(objectURL);
                })
              }
            >
              {t("Export experiment evidence")}
            </Button>
          </div>
          <p>{t("Restart evidence does not replace behavioral recovery tests.")}</p>
          <pre className="max-h-52 overflow-auto whitespace-pre-wrap">
            {JSON.stringify(
              {
                observations: experiment.observation_ids,
                reviews: experiment.reviews,
                restorations: experiment.restorations,
                events,
              },
              null,
              2,
            )}
          </pre>
        </>
      )}
    </section>
  );
}
