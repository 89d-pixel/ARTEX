"use client";
import * as React from "react";

import { Archive, Download, Hammer, PackageCheck, PackagePlus, RefreshCw, Undo2 } from "lucide-react";

import { Button } from "@/components/ui/button";
import { t } from "@/i18n";
import { apiFetch } from "@/lib/api-fetch";

import type { Run, Runtime } from "./analysis-runs";
import { runtimeExperimentRequest as request } from "./api";
import {
  boundPackage,
  type InstallationSet,
  installationIdentity,
  originalIdentity,
  type PackageRecord,
  packageActions,
  packageOperation,
  parsePackage,
  singleProfile,
  splitProfile,
} from "./package-versions";
import { useRuntimeSession } from "./runtime-session-context";

type Project = {
  template_id: string;
  original_installation_set?: InstallationSet;
  export_id: string;
  scope: { target_sha256: string };
  source_version_ids: string[];
  source_diff: string;
  build_status: string;
  missing: string[];
};
function SetDetails({ label, set }: { label: string; set?: InstallationSet }) {
  if (!set) return null;
  return (
    <details className="min-w-0 text-xs" open>
      <summary className="cursor-pointer font-medium">
        {label} · {set.package} · versionCode {set.version_code}
      </summary>
      <dl className="mt-1 grid gap-1 break-all font-mono sm:grid-cols-[auto_minmax(0,1fr)]">
        <dt>installation_set_sha256</dt>
        <dd>{set.installation_set_sha256}</dd>
        {[set.base, ...set.splits].map((part) => (
          <React.Fragment key={part.config}>
            <dt>
              {part.split ?? "base"} · {part.abis.join(", ") || part.config}
            </dt>
            <dd>{part.sha256}</dd>
          </React.Fragment>
        ))}
      </dl>
    </details>
  );
}

function key() {
  return `pkg-${crypto.randomUUID()}`;
}
export function PackageVersionPanel({ run, binding }: { run: Run; binding: Runtime }) {
  const session = useRuntimeSession();
  const [rows, setRows] = React.useState<PackageRecord[]>([]);
  const [ids, setIds] = React.useState("");
  const [project, setProject] = React.useState<Project>();
  const [profile, setProfile] = React.useState(singleProfile);
  const [error, setError] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [open, setOpen] = React.useState(false);
  const alive = React.useRef(true);
  const active = React.useRef(false);
  const root = `/revlab/targets/${encodeURIComponent(run.target_id)}`;
  const base = `${root}/package-versions`;
  const exportsPath = `${root}/code/recovery/project-exports`;
  const scope = {
    project_id: run.project_id,
    run_id: run.id,
    host_id: binding.host_id,
    device_id: binding.device_id,
    package: binding.package,
    branch: binding.branch,
  };
  const query = new URLSearchParams({ project_id: run.project_id, run_id: run.id }).toString();
  const load = React.useCallback(async () => {
    const data: unknown = await request(`${base}?${query}`);
    if (!Array.isArray(data)) throw Error(t("Runtime request failed"));
    const list = data.map((raw) => {
      const row = parsePackage(raw);
      if (!row) throw Error(t("Invalid APK installation set"));
      return row;
    });
    if (alive.current) setRows(list.filter((v) => boundPackage(v, run, binding)));
  }, [base, query, binding, run]);
  const writing = session?.writing;
  const setWriting = session?.setWriting;
  const perform = React.useCallback(
    async (work: () => Promise<void>, write = true) => {
      if (active.current) return;
      active.current = true;
      setBusy(true);
      setError("");
      if (write) setWriting?.(true);
      try {
        await work();
      } catch (e) {
        if (alive.current) setError(String(e));
      } finally {
        active.current = false;
        if (alive.current) setBusy(false);
        if (write) setWriting?.(false);
      }
    },
    [setWriting],
  );
  React.useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);
  React.useEffect(() => {
    if (open) void perform(load, false);
  }, [open, load, perform]);
  React.useEffect(() => {
    if (
      !open ||
      busy ||
      error ||
      !rows.some((v) => ["building", "backing_up", "installing", "verifying", "rolling_back"].includes(v.state))
    )
      return;
    const timer = window.setTimeout(() => void perform(load, false), 2500);
    return () => window.clearTimeout(timer);
  }, [open, busy, error, rows, load, perform]);
  const disabled = busy || writing || !run.task_id || !binding.device_id || !binding.host_id;
  const labels: Record<string, string> = {
    build: t("Build signed APK"),
    backup: t("Back up APK"),
    install: t("Install candidate"),
    verify: t("Verify installation"),
    rollback: t("Restore original APK"),
  };
  const icons: Record<string, typeof Hammer> = {
    build: Hammer,
    backup: Archive,
    install: PackagePlus,
    verify: PackageCheck,
    rollback: Undo2,
  };
  function actionLabel(v: PackageRecord, action: string) {
    if (v.original_installation_set) {
      if (action === "backup") return t("Back up installation set");
      if (action === "rollback") return t("Restore original set");
      if (action === "build") return t("Build signed APK set");
    }
    return labels[action];
  }
  async function apply(v: PackageRecord, action: string) {
    const path = `${base}/${v.version_id}`;
    if (
      !window.confirm(
        [
          actionLabel(v, action),
          binding.device_id,
          v.version_id,
          installationIdentity(v.original_installation_set, v.target_sample_sha),
          installationIdentity(v.candidate_installation_set, v.candidate_apk_sha),
          t("APK backup excludes app data. No automatic uninstall."),
        ].join("\n"),
      )
    )
      return;
    const approved = parsePackage(
      await request(`${path}/approve`, {
        scope,
        action,
        confirmed: true,
        expected_revision: v.revision,
        idempotency_key: key(),
      }),
    );
    const operation = approved && packageOperation(v, approved, action);
    if (!alive.current || !operation || !boundPackage(approved, run, binding)) throw Error(t("Runtime request failed"));
    const started = parsePackage(
      await request(`${path}/${action}`, {
        scope,
        ...operation,
        idempotency_key: key(),
      }),
    );
    if (
      !started ||
      !boundPackage(started, run, binding) ||
      started.version_id !== v.version_id ||
      started.revision !== operation.expected_revision + 1
    )
      throw Error(t("Runtime request failed"));
    await load();
  }
  async function download(id: string) {
    const res = await apiFetch(`${exportsPath}/${id}/download?project_id=${encodeURIComponent(run.project_id)}`);
    if (!res.ok) throw Error(t("Runtime request failed"));
    const url = URL.createObjectURL(await res.blob());
    const a = document.createElement("a");
    a.href = url;
    a.download = `${id}.zip`;
    a.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
  return (
    <details className="mt-4 border-t py-3 text-sm" onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary className="cursor-pointer font-medium">{t("Owned fixture APK versions")}</summary>
      <div className="my-3 flex flex-wrap items-center gap-2">
        <label className="flex items-center gap-2">
          <input
            type="checkbox"
            checked={profile === splitProfile}
            disabled={disabled}
            onChange={(event) => {
              setProfile(event.target.checked ? splitProfile : singleProfile);
              setProject(undefined);
              setError("");
            }}
          />
          {t("Split APK fixture (base + en + fr)")}
        </label>
        <input
          value={ids}
          disabled={disabled}
          className="min-w-0 grow rounded border bg-background px-2 py-1"
          placeholder={t("Recovery version IDs")}
          aria-label={t("Recovery version IDs")}
          onChange={(e) => {
            setIds(e.target.value);
            setProject(undefined);
          }}
        />
        <Button
          size="xs"
          variant="outline"
          disabled={disabled || !ids.trim()}
          onClick={() =>
            perform(async () => {
              setProject(undefined);
              const result: Project | null = await request(exportsPath, {
                project_id: run.project_id,
                version_ids: ids.trim().split(/[,\s]+/),
                template_id: profile,
                idempotency_key: key(),
              });
              if (
                result?.template_id !== profile ||
                !result.scope ||
                !originalIdentity(profile, result.scope.target_sha256, result.original_installation_set)
              )
                throw Error(t("Invalid APK installation set"));
              if (alive.current) setProject(result);
            })
          }
        >
          {t("Export reconstruction")}
        </Button>
        <Button
          size="xs"
          variant="outline"
          disabled={disabled}
          onClick={() => perform(load, false)}
          aria-label={t("Refresh")}
          title={t("Refresh")}
        >
          <RefreshCw className="size-4" />
        </Button>
      </div>
      {error && (
        <p role="alert" className="break-all text-destructive">
          {error}
        </p>
      )}
      {project && (
        <div className="space-y-2 break-all">
          <code>
            {project.source_diff} · {project.build_status}
          </code>
          <p>{project.missing.join("; ")}</p>
          <Button
            size="xs"
            variant="outline"
            onClick={() => perform(() => download(project.export_id), false)}
            disabled={disabled}
            title={t("Export reconstruction")}
            aria-label={t("Export reconstruction")}
          >
            <Download className="size-4" />
          </Button>
          <Button
            size="xs"
            disabled={disabled || !!error}
            onClick={() =>
              perform(async () => {
                if (!window.confirm(`${t("Confirm source change")}\n${project.source_diff}`)) return;
                const original = originalIdentity(
                  profile,
                  project.scope.target_sha256,
                  project.original_installation_set,
                );
                if (!original) throw Error(t("Invalid APK installation set"));
                const created = parsePackage(
                  await request(`${base}/candidates`, {
                    scope,
                    confirmed: true,
                    build_profile_id: profile,
                    source_version_ids: project.source_version_ids,
                    source_patch_artifact_id: project.export_id,
                    expected_original_installation_sha: original,
                    idempotency_key: key(),
                  }),
                );
                if (
                  !created ||
                  !boundPackage(created, run, binding) ||
                  installationIdentity(created.original_installation_set, created.target_sample_sha) !== original
                )
                  throw Error(t("Invalid APK installation set"));
                await load();
              })
            }
          >
            {t("Create APK candidate")}
          </Button>
        </div>
      )}
      <SetDetails label={t("Original installation set")} set={project?.original_installation_set} />
      <p className="my-2 text-muted-foreground">{t("APK backup excludes app data. No automatic uninstall.")}</p>
      {rows.map((v) => (
        <section key={v.version_id} className="space-y-2 border-t py-3">
          <p className="break-all font-medium">
            {v.version_id} · {v.state} · {v.build_status}
          </p>
          <dl className="grid gap-1 text-xs sm:grid-cols-[auto_minmax(0,1fr)]">
            {(
              [
                "target_sample_sha",
                "candidate_apk_sha",
                "current_installation_sha",
                "source_patch_version",
                "signature",
                "rollback_state",
                "source_version_ids",
              ] as const
            ).map((k) => (
              <React.Fragment key={k}>
                <dt className="text-muted-foreground">{k === "rollback_state" ? t("APK rollback status") : k}</dt>
                <dd className="break-all font-mono">{String(v[k] || "—")}</dd>
              </React.Fragment>
            ))}
          </dl>
          <SetDetails label={t("Original installation set")} set={v.original_installation_set} />
          <SetDetails label={t("Candidate installation set")} set={v.candidate_installation_set} />
          <SetDetails label={t("Current installation set")} set={v.current_installation_set} />
          {v.original_installation_set && !v.current_installation_set && (
            <p className="text-xs">{t("Current installation set")}: —</p>
          )}
          {v.result?.error && (
            <p className="text-destructive">
              {v.result.stage}: {v.result.error}
            </p>
          )}
          <div className="flex flex-wrap gap-2">
            {packageActions(v).map((action) => {
              const Icon = icons[action];
              return (
                <Button
                  key={action}
                  size="xs"
                  variant="outline"
                  disabled={disabled || !!error}
                  onClick={() => perform(() => apply(v, action))}
                >
                  <Icon className="size-4" />
                  {actionLabel(v, action)}
                </Button>
              );
            })}
            <Button
              size="xs"
              variant="outline"
              disabled={disabled}
              onClick={() => perform(() => download(v.source_patch_artifact_id), false)}
              title={t("Export reconstruction")}
              aria-label={t("Export reconstruction")}
            >
              <Download className="size-4" />
            </Button>
          </div>
        </section>
      ))}
    </details>
  );
}
