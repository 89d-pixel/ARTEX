"use client";
import * as React from "react";

import { Camera, FileText, Hand, Play } from "lucide-react";

import { Button } from "@/components/ui/button";
import { t } from "@/i18n";
import { apiFetch } from "@/lib/api-fetch";

import { fixtureState, type RuntimeExperiment, runtimeExperimentPath, runtimeStateLabel } from "./runtime-experiments";

function ArchivedEvidence({ e, id, kind }: { e: RuntimeExperiment; id: string; kind: string }) {
  const [open, setOpen] = React.useState(false);
  const [data, setData] = React.useState<string | null>(null);
  React.useEffect(() => {
    if (!open) return;
    const abort = new AbortController();
    let blobURL = "";
    const path = runtimeExperimentPath(
      { id: e.scope.run_id, project_id: e.scope.project_id, target_id: e.scope.target_id },
      e.id,
      "/evidence/" + encodeURIComponent(id),
    );
    async function load() {
      try {
        const response = await apiFetch(path, { cache: "no-store", signal: abort.signal });
        if (!response.ok) throw Error();
        const blob = await response.blob();
        if (abort.signal.aborted) return;
        if (kind === "screenshot") {
          blobURL = URL.createObjectURL(blob);
          setData(blobURL);
        } else {
          const text = await blob.text();
          if (!abort.signal.aborted) setData(text);
        }
      } catch {
        if (!abort.signal.aborted) setData("");
      }
    }
    void load();
    return () => {
      abort.abort();
      if (blobURL) URL.revokeObjectURL(blobURL);
    };
  }, [open, e.scope.run_id, e.scope.project_id, e.scope.target_id, e.id, id, kind]);
  return (
    <details
      onToggle={(event) => {
        if (!event.currentTarget.open) setData(null);
        setOpen(event.currentTarget.open);
      }}
    >
      <summary>{t("Preview")}</summary>
      {open && data === null && t("Loading...")}
      {open && data === "" && t("Evidence missing")}
      {open && data && kind === "screenshot" && (
        // biome-ignore lint/performance/noImgElement: Authenticated attachment uses a temporary local URL.
        <img src={data} className="h-auto max-h-96 max-w-full object-contain" alt={t("Screenshot")} />
      )}
      {open && data && kind === "logcat" && <pre className="max-h-56 overflow-auto whitespace-pre-wrap">{data}</pre>}
    </details>
  );
}

type Props = {
  experiment: RuntimeExperiment;
  busy: boolean;
  writable: boolean;
  control: (action: string, fields?: Record<string, unknown>) => void;
  select: (id: string) => void;
};
export function RuntimeTestPanel({ experiment: e, busy, writable, control, select }: Props) {
  const { phase, conflict, failed, recoveryFailed, canStart, missing } = fixtureState(e);
  const [approve, setApprove] = React.useState(false);
  const [reference, setReference] = React.useState({ finding: "", domain: "", traffic: "" });
  const [pick, setPick] = React.useState({ phase: "", id: "" });
  const ids = phase === "baseline" ? [e.baseline_observation_id].filter((id): id is string => !!id) : e.observation_ids;
  const observation = pick.phase === phase && ids.includes(pick.id) ? pick.id : (ids.at(-1) ?? "");
  const blocked = busy || !!e.test_active || !observation || (!writable && phase !== "recovery");
  const send = (action: string, fields: Record<string, unknown> = {}) =>
    control("evidence", { phase, observation_id: observation, action, consent: true, ...fields });
  const phases = [
    ["baseline", t("Baseline")],
    ["experiment", t("Experiment")],
    ["recovery", t("Recovery")],
  ];
  const names: Record<string, string> = {
    debug_info: t("Check app process"),
    instrumentation: t("Score sequence"),
    screenshot: t("Screenshot"),
    logcat: "Logcat",
    back: t("Back"),
    traffic: t("Traffic reference"),
  };
  return (
    <section className="space-y-2 border-y py-3 text-xs">
      <h4 className="font-semibold">{t("Automatic tests")}</h4>
      <div aria-live="polite" className="space-y-1">
        {conflict && <p className="text-destructive">{t("Review conflict")} · review_conflict</p>}
        {failed && <p className="text-destructive">{t("Automatic test failed")}</p>}
        {recoveryFailed && <p className="text-destructive">{t("Recovery failed or unconfirmed")}</p>}
        {e.manual_takeover && <p role="alert">{t("Manual control · binding retained")}</p>}
        {missing && <p className="text-muted-foreground">{t("Evidence missing")}</p>}
      </div>
      <div className="grid gap-3 lg:grid-cols-3">
        {phases.map(([key, label]) => (
          <div key={key} className="min-w-0 space-y-2 break-all">
            <strong>{label}</strong>
            {!(e.tests ?? []).some((row) => row.phase === key) && <p>{t("Not run")}</p>}
            {(e.tests ?? [])
              .filter((row) => row.phase === key)
              .map((row) => (
                <div key={row.id} className="space-y-1 border-l pl-2">
                  <p>
                    {row.case_id} · {runtimeStateLabel(row.automated_verdict, t)}
                  </p>
                  <p>
                    {t("Expected")}: {row.assertions.join(" → ")}
                  </p>
                  <p>
                    {t("Observed")}: {row.observations?.fixture_score?.join(" → ") ?? t("Evidence missing")}
                  </p>
                  <p>
                    fixture_event_seq: {row.observations?.fixture_event_seq?.join(" → ")} · reset_generation:{" "}
                    {row.observations?.reset_generation ?? "?"}
                  </p>
                  <p>
                    {row.observation_id} · {row.process_instance}
                  </p>
                  {row.steps.map((step) => (
                    <details key={step.action}>
                      <summary>
                        {names[step.action]} · {runtimeStateLabel(step.state, t)}
                      </summary>
                      <p>
                        {step.started_at} → {step.finished_at} · {t("Deadline")}: {step.deadline}
                      </p>
                      <p>{step.attachment_id ?? step.detail}</p>
                    </details>
                  ))}
                </div>
              ))}
            {(e.evidence ?? [])
              .filter((a) => a.phase === key)
              .map((a) => (
                <details key={a.id}>
                  <summary>
                    {names[a.kind]} · {a.source} {a.candidate && t("Candidate only")} {a.truncated && t("Truncated")}
                  </summary>
                  <p>
                    {new Date(a.captured_at).toLocaleString()} ·{" "}
                    {a.width && a.height ? `${a.width} × ${a.height} · ` : ""}
                    {a.size} B · {a.filter}
                  </p>
                  <p>
                    {a.id} · {a.observation_id} · {a.scope.process_identity.process_instance}
                  </p>
                  <p>APK: {a.scope.installation.base_apk_sha256}</p>
                  <p>SHA-256: {a.sha256}</p>
                  {!a.candidate && <ArchivedEvidence e={e} id={a.id} kind={a.kind} />}
                </details>
              ))}
            {key === "recovery" &&
              e.restorations.map((r) => (
                <p key={r.id}>
                  {r.action} · {runtimeStateLabel(r.state, t)} ·{" "}
                  {runtimeStateLabel(r.automated_verdict ?? "not_run", t)} · {r.snapshot_id} {r.after?.process_instance}{" "}
                  {r.error}
                </p>
              ))}
          </div>
        ))}
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <select
          aria-label={t("Observation evidence IDs")}
          className="max-w-full rounded border bg-background p-1"
          value={observation}
          onChange={(ev) => {
            setPick({ phase, id: ev.target.value });
            select(ev.target.value);
          }}
        >
          {!ids.length && <option value="">{t("Evidence missing")}</option>}
          {ids.map((id) => (
            <option key={id} value={id}>
              {id}
            </option>
          ))}
        </select>
        <Button size="xs" disabled={blocked} onClick={() => send("screenshot")}>
          <Camera />
          {t("Archive fresh screenshot")}
        </Button>
        <Button size="xs" disabled={blocked} onClick={() => send("logcat")}>
          <FileText />
          {t("Archive filtered logcat")}
        </Button>
      </div>
      <details>
        <summary>{t("Traffic reference")}</summary>
        <div className="flex flex-wrap gap-2">
          {(
            [
              ["finding", t("Finding ID")],
              ["traffic", t("Traffic ID")],
              ["domain", t("Domain")],
            ] as const
          ).map(([key, label]) => (
            <input
              key={key}
              className="max-w-full rounded border bg-background p-1"
              aria-label={label}
              placeholder={label}
              value={reference[key]}
              onChange={(ev) => setReference({ ...reference, [key]: ev.target.value })}
            />
          ))}
          <Button
            size="xs"
            disabled={
              blocked ||
              !reference.traffic ||
              !reference.domain ||
              !Number.isSafeInteger(Number(reference.finding)) ||
              Number(reference.finding) <= 0
            }
            onClick={() =>
              send("traffic", {
                finding_id: Number(reference.finding),
                traffic_id: reference.traffic,
                domain: reference.domain,
              })
            }
          >
            {t("Link candidate")}
          </Button>
        </div>
      </details>
      <div className="flex flex-wrap items-center gap-2">
        {phase === "experiment" && (
          <label className="flex items-center gap-2">
            <input type="checkbox" checked={approve} onChange={(event) => setApprove(event.target.checked)} />
            {t("Approve restart and fresh baseline on failure")}
          </label>
        )}
        <Button
          size="xs"
          disabled={blocked || !canStart}
          onClick={() => {
            control("tests", {
              action: e.manual_takeover ? "continue" : "start",
              phase,
              observation_id: observation,
              consent: true,
              approve_recovery: phase === "experiment" && approve,
            });
            setApprove(false);
          }}
        >
          <Play />
          {e.manual_takeover ? t("Recheck and restart case") : t("Run score test")} ·{" "}
          {phases.find(([id]) => id === phase)?.[1]}
        </Button>
        {e.test_active && (
          <Button
            variant="outline"
            size="xs"
            disabled={busy}
            onClick={() => control("takeover", { test_id: e.test_active })}
          >
            <Hand />
            {t("Take control")}
          </Button>
        )}
      </div>
    </section>
  );
}
