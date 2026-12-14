"use client";

import * as React from "react";

import {
  CheckIcon,
  DownloadIcon,
  FileCode2Icon,
  HistoryIcon,
  Loader2Icon,
  PencilIcon,
  ReplaceIcon,
  RotateCcwIcon,
  SaveIcon,
  XIcon,
} from "lucide-react";

import { compareLines } from "@/components/text-review/line-review";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { apiFetch, errorMessage } from "@/lib/api-fetch";

import {
  checkRecoveryVersion,
  matchesTab,
  type RecoveryHistory,
  type RecoveryNotes,
  type RecoverySource,
  type RecoveryTab,
  type RecoveryVersion,
  type Rename,
  recoverySources,
  recoveryURL,
  restoreVersionRequest,
  type SourceRef,
} from "./code-recovery";
import type { RevlabCodeTree } from "./types";

interface Props {
  target: string;
  project?: string;
  active?: RecoveryTab | null;
  tree: RevlabCodeTree | null;
  onNode: (id: string) => void;
}

async function request(path: string, body?: unknown) {
  const response = await apiFetch(
    path,
    body
      ? { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }
      : { cache: "no-store" },
  );
  if (!response.ok) throw new Error(await errorMessage(response, `HTTP ${response.status}`));
  return response;
}

function RecoveryDiff({ original, recovered }: { original: string; recovered: string }) {
  const deferred = React.useDeferredValue(recovered);
  const chunks = React.useMemo(() => compareLines(original, deferred), [original, deferred]);
  const rows = React.useRef(new Map<string, HTMLDivElement>());
  const changes = chunks.filter((c) => c.changed);
  return (
    <div className="min-w-0" aria-busy={deferred !== recovered}>
      <div className="flex items-center gap-2 overflow-x-auto py-1">
        <span className="shrink-0 text-muted-foreground">
          {t("Changes")} ({changes.length})
        </span>
        {changes.map((c) => (
          <button
            type="button"
            key={c.id}
            className="shrink-0 font-mono underline"
            onClick={() => rows.current.get(c.id)?.scrollIntoView({ block: "nearest" })}
          >
            -{c.oldLine} +{c.newLine}
          </button>
        ))}
      </div>
      <div className="grid grid-cols-2 border-b bg-muted px-2 py-1 font-medium">
        <span>{t("Original")}</span>
        <span>{t("Recovered code")}</span>
      </div>
      <div className="max-h-96 overflow-auto border-b font-mono leading-5">
        {chunks.map((c) => (
          <div
            className="grid grid-cols-2 divide-x"
            key={c.id}
            ref={(el) => {
              if (el) rows.current.set(c.id, el);
              else rows.current.delete(c.id);
            }}
          >
            <pre
              className={`min-w-0 whitespace-pre-wrap px-2 [overflow-wrap:anywhere] ${c.changed ? "bg-red-500/10" : ""}`}
            >
              {c.before}
            </pre>
            <pre
              className={`min-w-0 whitespace-pre-wrap px-2 [overflow-wrap:anywhere] ${c.changed ? "bg-emerald-500/10" : ""}`}
            >
              {c.after}
            </pre>
          </div>
        ))}
      </div>
    </div>
  );
}

const emptyNotes: RecoveryNotes = { tool: "researcher", steps: "", logic: "", inferred: "", pending: "" };
const selectStyle = "h-8 min-w-0 max-w-full flex-1 rounded-md border bg-background px-2 text-xs";

export function CodeRecoveryPanel(props: Props) {
  return <ScopedRecoveryPanel key={JSON.stringify([props.target, props.project])} {...props} />;
}

function ScopedRecoveryPanel({ target, project, active, tree, onNode }: Props) {
  const uid = React.useId();
  const scope = { target, project: project ?? "" };
  const scopeLabel = project === "" ? t("Unscoped") : project;
  const sources = React.useMemo(() => recoverySources(tree), [tree]);
  const [choice, setChoice] = React.useState<SourceRef>();
  const selected = sources.find((ref) => ref.kind === choice?.kind && ref.key === choice.key);
  const automatic = sources.find((ref) => matchesTab(ref, active)) ?? sources[0];
  const current = selected ?? automatic;
  const automaticLabel = automatic ? `${automatic.kind} · ${automatic.key}` : t("No decompiled text or pseudocode");
  const [source, setSource] = React.useState<RecoverySource>();
  const [version, setVersion] = React.useState<RecoveryVersion>();
  const [history, setHistory] = React.useState<RecoveryHistory>();
  const [text, setText] = React.useState("");
  const [notes, setNotes] = React.useState(emptyNotes);
  const [nodes, setNodes] = React.useState<string[]>([]);
  const [rename, setRename] = React.useState<Rename>({ from: "", to: "" });
  const [preview, setPreview] = React.useState<{ mapping: Rename; replacements: number }>();
  const [error, setError] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const pending = React.useRef(false);
  const [restoreNote, setRestoreNote] = React.useState("");
  const intent = React.useRef({ body: "", key: "" });
  const keyFor = (body: unknown) => {
    const value = JSON.stringify(body);
    if (intent.current.body !== value) intent.current = { body: value, key: crypto.randomUUID() };
    return intent.current.key;
  };
  const [visible, setVisible] = React.useState(true);
  const dirty = source && !version && (text !== source.original || notes !== emptyNotes || nodes.length > 0);
  const replaceDraft = () => !dirty || window.confirm(t("Discard unsaved recovery edits?"));
  const labels = {
    tool: t("Recovery tool"),
    steps: t("Transformation steps"),
    logic: t("Logic explanation"),
    inferred: t("Inferences"),
    pending: t("Pending verification"),
  };
  const run = async (action: () => Promise<void>) => {
    if (pending.current) return;
    pending.current = true;
    setError("");
    setBusy(true);
    try {
      await action();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      pending.current = false;
      setBusy(false);
    }
  };

  const readSource = async () => {
    if (!current || !replaceDraft()) return;
    const src: RecoverySource = await (await request(recoveryURL(scope, "source", current))).json();
    if (src.key !== current.key || src.kind !== current.kind || !src.original)
      throw new Error(t("Invalid recovery source"));
    setVersion(undefined);
    setSource(src);
    setText(src.original);
    setNotes(emptyNotes);
    setNodes([]);
    setPreview(undefined);
    setRename({ from: "", to: "" });
    setVisible(true);
  };
  const list = async (before?: string) => {
    const page: RecoveryHistory = await (await request(recoveryURL(scope, "history", undefined, before))).json();
    if (!page.versions.every((v) => v.project_id === scope.project && v.target_id === target))
      throw new Error(t("Invalid recovery source"));
    setHistory({
      next: page.next,
      versions: before ? [...(history?.versions ?? []), ...page.versions] : page.versions,
    });
  };
  const showVersion = (v: RecoveryVersion) => {
    setRestoreNote("");
    setVersion(v);
    setSource(v);
    setText(v.recovered);
    setPreview(undefined);
    setNodes(v.nodes ?? []);
    setVisible(true);
    setHistory(undefined);
  };
  const open = async (id: string) => {
    if (!replaceDraft()) return;
    const data = await (await request(recoveryURL(scope, "version", undefined, id))).json();
    showVersion(checkRecoveryVersion(scope, data, id));
  };
  const applyRename = async () => {
    if (!source || (text !== source.original && !window.confirm(t("Replace draft with a rename of the original?"))))
      return;
    const response = await request(recoveryURL(scope, "preview", source), {
      source_sha256: source.source_sha256,
      mapping: rename,
    });
    const data: { recovered: string; replacements: number } = await response.json();
    setText(data.recovered);
    setPreview({ mapping: rename, replacements: data.replacements });
  };
  const save = async () => {
    if (!source) return;
    const body = {
      ...notes,
      nodes,
      expected_current_version_id: source.current_version_id,
      source_sha256: source.source_sha256,
      recovered: text,
      mapping: preview?.mapping,
    };
    const response = await request(recoveryURL(scope, "save", source), {
      ...body,
      idempotency_key: keyFor([source.kind, source.key, body]),
    });
    const v = checkRecoveryVersion(scope, await response.json());
    if (
      v.source_sha256 !== source.source_sha256 ||
      v.key !== source.key ||
      v.kind !== source.kind ||
      v.recovered !== text
    )
      throw new Error(t("Invalid recovery source"));
    showVersion(v);
  };
  const restore = async () => {
    if (!version) return;
    const post = restoreVersionRequest(
      scope,
      version,
      restoreNote,
      keyFor([version.id, version.current_version_id, restoreNote]),
    );
    const result = checkRecoveryVersion(scope, await (await request(post.path, post.body)).json());
    if (
      result.restored_from_version_id !== version.id ||
      result.parent_version_id !== version.current_version_id ||
      result.recovered !== version.recovered ||
      result.source_sha256 !== version.source_sha256 ||
      result.key !== version.key ||
      result.kind !== version.kind
    )
      throw Error(t("Invalid recovery source"));
    showVersion(result);
  };
  const download = async () => {
    if (!version) return;
    const response = await request(recoveryURL(scope, "export", undefined, version.id));
    if (!response.headers.get("Content-Type")?.startsWith("application/zip"))
      throw new Error(t("Invalid recovery archive"));
    const link = document.createElement("a");
    link.download = `recovery-${version.id}.zip`;
    link.href = URL.createObjectURL(await response.blob());
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 30000);
  };
  const continueEditing = () => {
    if (!version) return;
    setNotes({
      tool: "researcher",
      steps: "",
      logic: version.logic,
      inferred: version.inferred,
      pending: version.pending,
    });
    setRename({ from: "", to: "" });
    setVersion(undefined);
  };
  return (
    <fieldset disabled={busy || project === undefined} className="min-w-0 space-y-2 rounded-lg border p-2 text-xs">
      <div className="flex min-w-0 flex-wrap items-center gap-2">
        <strong>{t("Code recovery")}</strong>
        <select
          aria-label={t("Recovery source")}
          className={`${selectStyle} basis-48`}
          value={selected ? JSON.stringify(selected) : ""}
          onChange={(e) => setChoice(sources.find((s) => JSON.stringify(s) === e.target.value))}
        >
          <option value="">{selected ? t("Active file") : automaticLabel}</option>
          {sources.map((ref) => (
            <option key={JSON.stringify(ref)} value={JSON.stringify(ref)}>
              {ref.kind} · {ref.key}
            </option>
          ))}
        </select>
        <Button type="button" size="xs" variant="outline" disabled={!current} onClick={() => void run(readSource)}>
          <FileCode2Icon />
          {t("Open source")}
        </Button>
        <Button
          type="button"
          size="xs"
          variant="outline"
          aria-expanded={!!history}
          onClick={() => (history ? setHistory(undefined) : void run(() => list()))}
        >
          <HistoryIcon />
          {t("Recovery versions")}
        </Button>
        {busy && <Loader2Icon className="size-4 animate-spin" />}
        {source && (
          <Button type="button" size="xs" variant="ghost" aria-expanded={visible} onClick={() => setVisible(!visible)}>
            {visible ? <XIcon /> : <PencilIcon />}
            {visible ? t("Collapse") : t("Expand")}
          </Button>
        )}
      </div>
      <div className="flex flex-wrap gap-2 text-muted-foreground">
        <span>{t("VM semantics unknown · equivalence unverified")}</span>
        <span className="break-all">{scopeLabel ?? t("Project scope unavailable")}</span>
      </div>
      {error && (
        <p role="alert" className="break-words text-destructive">
          {error}
        </p>
      )}
      {history && (
        <div className="max-h-56 divide-y overflow-y-auto border-y">
          {!history.versions.length && <p className="p-2 text-muted-foreground">{t("No recovery versions")}</p>}
          {history.versions.map((v) => (
            <button
              type="button"
              key={v.id}
              className="flex w-full min-w-0 flex-wrap items-center gap-2 p-2 text-left hover:bg-muted"
              onClick={() => void run(() => open(v.id))}
            >
              <span>{new Date(v.created_at).toLocaleString()}</span>
              <strong className="min-w-0 flex-1 truncate" title={v.key}>
                {v.key}
              </strong>
              <span className="max-w-40 truncate">{v.tool}</span>
              <code>{v.recovered_sha256.slice(0, 12)}</code>
            </button>
          ))}
          {history.next && (
            <Button type="button" size="xs" variant="outline" onClick={() => void run(() => list(history.next))}>
              {t("Load more")}
            </Button>
          )}
        </div>
      )}
      {source && visible && (
        <div className="min-w-0 space-y-2 border-t pt-2">
          <div className="flex flex-wrap items-center gap-2">
            <strong className="min-w-0 break-all">
              {source.kind} · {source.key}
            </strong>
            <span className="break-all">{source.source_tool}</span>
            {version && (
              <>
                <span>{new Date(version.created_at).toLocaleString()}</span>
                <Button type="button" size="xs" variant="outline" onClick={continueEditing}>
                  <PencilIcon />
                  {t("Edit as new version")}
                </Button>
                <Button type="button" size="xs" onClick={() => void run(download)}>
                  <DownloadIcon />
                  {t("Export version ZIP")}
                </Button>
              </>
            )}
          </div>
          <p className="break-all font-mono text-muted-foreground">
            {t("Original")} SHA-256: {source.source_sha256}
          </p>
          {version && (
            <p className="break-all font-mono text-muted-foreground">
              {t("Recovered code")} SHA-256: {version.recovered_sha256}
            </p>
          )}
          {version && (
            <div className="space-y-1 break-all border-y py-2">
              <p>
                {t("Parent version")}: <code>{version.parent_version_id ?? "—"}</code>
              </p>
              {version.restored_from_version_id && (
                <p>
                  {t("Restored from")}: <code>{version.restored_from_version_id}</code> · {version.restore_note}
                </p>
              )}
              <p>
                {t("Evidence index")}: <code>{version.evidence_manifest_sha ?? t("Unavailable")}</code>
              </p>
              {version.experiment_refs?.map((ref) => (
                <p key={ref.experiment_id}>
                  {ref.run_id} · {ref.experiment_id} #{ref.event_watermark} · {ref.review_id} · {ref.verdict}
                </p>
              ))}
              {version.observation_refs?.map((ref) => (
                <p key={ref.observation_id}>
                  {ref.observation_id} · <code>{ref.sha256}</code>
                </p>
              ))}
              {version.current_version_id && version.current_version_id !== version.id && (
                <div className="flex flex-wrap items-center gap-2">
                  <Input
                    className="h-8 min-w-36 flex-1"
                    aria-label={t("Restoration note")}
                    placeholder={t("Restoration note")}
                    value={restoreNote}
                    maxLength={512}
                    onChange={(event) => setRestoreNote(event.target.value)}
                  />
                  <Button
                    type="button"
                    size="xs"
                    variant="outline"
                    disabled={!restoreNote.trim()}
                    onClick={() => void run(restore)}
                  >
                    <RotateCcwIcon />
                    {t("Restore as a new version")}
                  </Button>
                </div>
              )}
            </div>
          )}
          {!version && source.language === "c" && (
            <div className="flex flex-wrap items-center gap-2">
              <Input
                className="h-8 min-w-0 flex-1 basis-32 font-mono"
                placeholder={t("Old identifier")}
                aria-label={t("Old identifier")}
                value={rename.from}
                onChange={(e) => setRename({ ...rename, from: e.target.value })}
              />
              <Input
                className="h-8 min-w-0 flex-1 basis-32 font-mono"
                placeholder={t("New identifier")}
                aria-label={t("New identifier")}
                value={rename.to}
                onChange={(e) => setRename({ ...rename, to: e.target.value })}
              />
              <Button
                type="button"
                size="xs"
                variant="outline"
                disabled={!rename.from || !rename.to}
                onClick={() => void run(applyRename)}
              >
                <ReplaceIcon />
                {t("Preview C rename")}
              </Button>
            </div>
          )}
          {preview && (
            <p className="break-all font-mono">
              {preview.mapping.from} → {preview.mapping.to} × {preview.replacements}
            </p>
          )}
          {!version && (
            <label className="block" htmlFor={`${uid}-code`}>
              {t("Recovered code")}
              <Textarea
                id={`${uid}-code`}
                className="mt-1 h-40 max-h-96 resize-y font-mono text-xs md:text-xs"
                spellCheck={false}
                value={text}
                onChange={(e) => {
                  setText(e.target.value);
                  setPreview(undefined);
                }}
              />
            </label>
          )}
          <RecoveryDiff original={source.original} recovered={text} />
          <div className="grid min-w-0 gap-2 sm:grid-cols-2">
            {(Object.keys(labels) as (keyof RecoveryNotes)[]).map((k) => {
              if (version)
                return (
                  <div key={k} className="min-w-0 whitespace-pre-wrap break-words">
                    <strong>{labels[k]}: </strong>
                    {version[k] || "—"}
                  </div>
                );
              if (preview && (k === "tool" || k === "steps")) return null;
              return (
                <label className="min-w-0" key={k} htmlFor={`${uid}-${k}`}>
                  {labels[k]}
                  {(k === "tool" || k === "steps" || k === "logic") && " *"}
                  <Textarea
                    id={`${uid}-${k}`}
                    className="mt-1 min-h-12 resize-y md:text-xs"
                    rows={2}
                    value={notes[k]}
                    onChange={(e) => setNotes({ ...notes, [k]: e.target.value })}
                  />
                </label>
              );
            })}
            <div className="min-w-0 space-y-1">
              <strong>{t("Referenced nodes")}</strong>
              {!version && (
                <select
                  aria-label={t("Referenced nodes")}
                  className={`${selectStyle} block w-full`}
                  value=""
                  onChange={(e) => {
                    if (e.target.value) setNodes([...nodes, e.target.value]);
                  }}
                  disabled={nodes.length >= 32}
                >
                  <option value="">+</option>
                  {tree?.symbols
                    .filter((s) => !nodes.includes(s.id))
                    .map((s) => (
                      <option value={s.id} key={s.id}>
                        {s.id}
                      </option>
                    ))}
                </select>
              )}
              {nodes.map((id) => (
                <div key={id} className="flex items-center gap-2">
                  <button type="button" className="truncate underline" title={id} onClick={() => onNode(id)}>
                    {id}
                  </button>
                  {!version && (
                    <button type="button" title={t("Remove")} onClick={() => setNodes(nodes.filter((n) => n !== id))}>
                      <XIcon className="size-3" />
                    </button>
                  )}
                </div>
              ))}
            </div>
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2">
            {version?.verification === "lexical_only" ? (
              <span className="flex items-center gap-1">
                <CheckIcon className="size-3" />
                {t("Lexical match only")} × {version.replacements}
              </span>
            ) : (
              <span>{t("Pending verification")}</span>
            )}
            {!version && (
              <Button
                type="button"
                size="sm"
                disabled={
                  !text.trim() ||
                  text === source.original ||
                  !notes.logic.trim() ||
                  (!preview && (!notes.tool.trim() || !notes.steps.trim()))
                }
                onClick={() => void run(save)}
              >
                <SaveIcon />
                {t("Save recovery version")}
              </Button>
            )}
          </div>
        </div>
      )}
    </fieldset>
  );
}
