"use client";
import * as React from "react";

import { Activity, Eye, RefreshCw } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { t } from "@/i18n";

import type { Run } from "./analysis-runs";
import { runtimeExperimentRequest as request } from "./api";
import {
  type CheckName,
  nativeTraceBody,
  type PlatformMatrix,
  platformBody,
  platformScope,
  readCheck,
  readNativeAdmission,
  readNativeObservation,
  readPlatformMatrix,
  readPlatformObservation,
} from "./runtime-platforms";

function attachLabel(key: string) {
  if (key === "existing_only") return t("Existing session");
  if (key === "local") return t("Local process");
  return t("No");
}

function nativeStateLabel(key: string) {
  if (key === "completed") return t("Completed");
  if (key === "collecting") return t("Collecting");
  return t("Reconciliation required");
}

function readLabel(key: string) {
  switch (key) {
    case "artifact":
      return t("Sample identity");
    case "artifact_session":
      return t("Sample or session");
    case "trace":
      return t("Frida trace");
    case "boundary":
      return t("Emulated only");
    case "references":
      return t("Candidate references");
    case "unavailable":
      return t("Tool unavailable");
    default:
      return t("Not supported");
  }
}

export function RuntimePlatformPanel({ run, host, nodeId }: { run: Run; host: string; nodeId?: string }) {
  const [matrix, setMatrix] = React.useState<PlatformMatrix | null>(null);
  const [session, setSession] = React.useState("");
  const [pid, setPID] = React.useState("");
  const [nativeResult, setNativeResult] = React.useState<ReturnType<typeof readNativeObservation>>(null);
  const [result, setResult] = React.useState<ReturnType<typeof readPlatformObservation>>(null);
  const [check, setCheck] = React.useState<ReturnType<typeof readCheck>>(null);
  const [busy, setBusy] = React.useState(false);
  const [failed, setFailed] = React.useState(false);
  const active = React.useRef<AbortController | null>(null);
  React.useEffect(() => () => active.current?.abort(), []);
  const scope = platformScope(run, host);
  const root = `/revlab/targets/${encodeURIComponent(run.target_id)}`;
  async function selfCheck(adapter: CheckName) {
    if (!scope || busy || !matrix || matrix.legacy || !matrix.checks) return;
    const controller = new AbortController();
    active.current?.abort();
    active.current = controller;
    setBusy(true);
    setFailed(false);
    setCheck(null);
    setResult(null);
    try {
      const raw: unknown = await request(
        `${root}/runtime-observations/platform-check`,
        { ...scope, adapter, confirm_self_check: true },
        controller.signal,
      );
      const value = readCheck(raw, run, host, adapter);
      if (!value) throw Error();
      if (!controller.signal.aborted) setCheck(value);
    } catch {
      if (!controller.signal.aborted) setFailed(true);
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }
  async function pollNative(path: string, controller: AbortController) {
    for (let attempt = 0; attempt < 180; attempt++) {
      const raw: unknown = await request(path, undefined, controller.signal);
      const next = readNativeObservation(raw, run, host);
      if (!next) throw Error();
      if (next.state !== "collecting") return next;
      await new Promise((resolve) => setTimeout(resolve, 250));
      if (controller.signal.aborted) throw Error();
    }
    throw Error();
  }
  async function traceNative() {
    const body = nativeTraceBody(run, host, nodeId ?? "", Number(pid));
    if (!body || busy || !matrix || matrix.legacy || matrix.rows[1].attach !== "local") return;
    const controller = new AbortController();
    active.current?.abort();
    active.current = controller;
    setBusy(true);
    setFailed(false);
    setCheck(null);
    setResult(null);
    setNativeResult(null);
    try {
      const raw: unknown = await request(`${root}/runtime-observations/native-frida`, body, controller.signal);
      const admitted = readNativeAdmission(raw, run, host);
      if (!admitted) throw Error();
      const next = await pollNative(admitted.statusPath, controller);
      if (!controller.signal.aborted) setNativeResult(next);
    } catch {
      if (!controller.signal.aborted) setFailed(true);
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }
  async function restoreNative() {
    if (
      !scope ||
      busy ||
      !nativeResult ||
      nativeResult.state !== "completed" ||
      nativeResult.recovery === "restart_trace_verified"
    )
      return;
    const controller = new AbortController();
    active.current?.abort();
    active.current = controller;
    setBusy(true);
    setFailed(false);
    try {
      const raw: unknown = await request(
        `${root}/runtime-observations/${nativeResult.id}/native-restore`,
        { scope, expected_revision: nativeResult.revision, confirm_restart: true },
        controller.signal,
      );
      const next = readNativeObservation(raw, run, host);
      if (next?.recovery !== "restart_trace_verified") throw Error();
      if (!controller.signal.aborted) setNativeResult(next);
    } catch {
      if (!controller.signal.aborted) setFailed(true);
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }
  async function load(adapter?: "ios" | "native") {
    if (!scope || busy) return;
    const controller = new AbortController();
    active.current?.abort();
    active.current = controller;
    setFailed(false);
    setBusy(true);
    setResult(null);
    setCheck(null);
    setNativeResult(null);
    try {
      if (!adapter) {
        setMatrix(null);
        setSession("");
        setPID("");
        const data: unknown = await request(
          `${root}/runtime-platforms?${new URLSearchParams(scope)}`,
          undefined,
          controller.signal,
        );
        const next = readPlatformMatrix(data, run, host);
        if (!next) throw Error();
        if (!controller.signal.aborted) setMatrix(next);
      } else if (matrix) {
        const body = platformBody(run, host, matrix, adapter, session);
        if (!body) throw Error();
        const data: unknown = await request(`${root}/runtime-observations/platform`, body, controller.signal);
        const next = readPlatformObservation(data, run, host, matrix, adapter, session);
        if (!next) throw Error();
        if (!controller.signal.aborted) setResult(next);
      }
    } catch {
      if (!controller.signal.aborted) {
        setFailed(true);
        setMatrix(null);
      }
    } finally {
      if (!controller.signal.aborted) setBusy(false);
    }
  }
  return (
    <section aria-busy={busy} className="my-3 space-y-2 border-y py-3 text-xs">
      <header className="flex flex-wrap items-center gap-2">
        <h3 className="font-semibold text-sm">{t("Platform adapters")}</h3>
        <span className="break-all text-muted-foreground">{host || t("Host required")}</span>
        <Button className="ml-auto" size="xs" variant="outline" disabled={!scope || busy} onClick={() => void load()}>
          <RefreshCw className={busy ? "animate-spin" : ""} />
          {t("Refresh")}
        </Button>
      </header>
      {failed && (
        <p role="alert" className="text-destructive">
          {t("Runtime request failed")}
        </p>
      )}
      {matrix?.legacy && <p role="status">{t("Legacy host: read-only history")}</p>}
      {matrix && !matrix.legacy && (
        <>
          <div className="overflow-x-auto">
            <table className="w-full text-left">
              <thead>
                <tr className="border-b text-muted-foreground">
                  {[
                    t("Platform"),
                    t("Attach"),
                    t("Spawn"),
                    t("Read"),
                    t("Modify"),
                    t("Restore"),
                    t("Verification"),
                  ].map((label) => (
                    <th key={label} className="p-1 font-medium">
                      {label}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {matrix.rows.map((row) => (
                  <tr className="border-b" key={row.id}>
                    <th scope="row" className="p-1 font-medium">
                      {
                        (
                          {
                            ios: "iOS",
                            native: "Native",
                            unicorn: "Unicorn",
                            unidbg: "Unidbg",
                            traffic: t("Traffic"),
                          } as Record<string, string>
                        )[row.id]
                      }
                    </th>
                    <td className="p-1">{attachLabel(row.attach)}</td>
                    <td className="p-1">{t("No")}</td>
                    <td className="p-1">
                      {row.id === "unidbg" && matrix.checks?.unidbg ? t("Self-check only") : readLabel(row.read)}
                    </td>
                    <td className="p-1">{t("No")}</td>
                    <td className="p-1">{row.restore ? t("Restart and trace") : t("No")}</td>
                    <td className="p-1">
                      {row.acceptance === "unsupported" && !matrix.checks?.unidbg ? t("Not supported") : t("Not run")}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="break-words text-muted-foreground">
            {t("Detected tools")}: {matrix.tools.join(", ") || t("None")} · iOS:{" "}
            {matrix.iosOnline ? t("Device detected") : t("No device confirmed")}
          </p>
          <p>{t("A sample is not an installation. Closing a session does not prove recovery.")}</p>
          <div className="flex flex-wrap items-center gap-2">
            {platformBody(run, host, matrix, "native") && matrix.rows[1].attach === "existing_only" && (
              <Input
                className="h-7 w-56 max-w-full text-xs"
                aria-label={t("Optional debug session ID")}
                placeholder={t("Optional debug session ID")}
                value={session}
                disabled={busy}
                onChange={(e) => {
                  setSession(e.target.value);
                  setResult(null);
                }}
              />
            )}
            {(["ios", "native"] as const).map(
              (adapter) =>
                platformBody(run, host, matrix, adapter) && (
                  <Button
                    size="xs"
                    variant="outline"
                    key={adapter}
                    disabled={busy || !platformBody(run, host, matrix, adapter, session)}
                    onClick={() => void load(adapter)}
                  >
                    <Eye />
                    {adapter === "ios" ? "iOS" : "Native"} ·{" "}
                    {session && adapter === "native" ? t("Record session") : t("Record sample")}
                  </Button>
                ),
            )}
          </div>
          {matrix.rows[1].attach === "local" && (
            <div className="space-y-2 border-l-2 pl-2" data-native-frida="ready">
              <p className="text-muted-foreground">
                {t("Selected node")}: <code>{nodeId?.length ? nodeId : t("Select a native graph node first")}</code>
              </p>
              <div className="flex flex-wrap items-center gap-2">
                <Input
                  className="h-7 w-36 text-xs"
                  inputMode="numeric"
                  aria-label={t("Native process ID")}
                  placeholder={t("Native process ID")}
                  value={pid}
                  disabled={busy}
                  onChange={(event) => {
                    setPID(event.target.value);
                    setNativeResult(null);
                  }}
                />
                <Button
                  size="xs"
                  variant="outline"
                  disabled={busy || !nodeId || !nativeTraceBody(run, host, nodeId, Number(pid))}
                  onClick={() => void traceNative()}
                >
                  <Activity />
                  {t("Attach and trace")}
                </Button>
                {nativeResult?.state === "completed" && nativeResult.recovery !== "restart_trace_verified" && (
                  <Button size="xs" variant="outline" disabled={busy} onClick={() => void restoreNative()}>
                    <RefreshCw />
                    {t("Restart and verify trace")}
                  </Button>
                )}
              </div>
              {nativeResult && (
                <output className="block break-all" data-native-state={nativeResult.state}>
                  {nativeResult.id} · {nativeStateLabel(nativeResult.state)} · PID {nativeResult.pid || "…"} ·{" "}
                  {t("Hits")}: {nativeResult.hits}
                  {nativeResult.recovery === "restart_trace_verified" && (
                    <span> · {t("Restart and recovery trace verified")}</span>
                  )}
                </output>
              )}
            </div>
          )}
          {matrix.checks && (
            <div className="flex flex-wrap items-center gap-2">
              {(["native", "unidbg", "ios"] as const).map((id) => (
                <Button
                  key={id}
                  data-check={id}
                  size="xs"
                  variant="outline"
                  disabled={busy || (id !== "ios" && !matrix.checks?.[id])}
                  onClick={() => void selfCheck(id)}
                >
                  <Activity />
                  {
                    {
                      native: t("Run native fixture"),
                      ios: t("Check iOS readiness"),
                      unidbg: t("Check Unidbg runtime"),
                    }[id]
                  }
                </Button>
              ))}
            </div>
          )}
          {check && (
            <output data-result={check.adapter} className="block break-all">
              {
                {
                  fixture: t("Fixture stopped and retested"),
                  emulated: t("ARM64 emulator closed"),
                  not_run: t("Not run"),
                  unsupported: t("Not supported"),
                }[check.state]
              }{" "}
              {check.state === "fixture" && <span>PID {check.pids.join(" → ")}</span>} <code>{check.id}</code>
            </output>
          )}
          {result && (
            <output className="block break-all font-mono">
              {result.id} · {result.backend} {"pid" in result && result.pid ? `PID ${result.pid}` : ""}{" "}
              {"mode" in result && result.mode} · SHA-256 {result.identity}
            </output>
          )}
        </>
      )}
    </section>
  );
}
