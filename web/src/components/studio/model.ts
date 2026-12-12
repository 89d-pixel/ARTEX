"use client";

import { useEffect, useState } from "react";

import { auth } from "../../lib/auth";

const kinds = ["fact", "hypothesis", "conflict", "todo", "checkpoint"] as const;

export type Entry = {
  id: string;
  title: string;
  body: string;
  source: string;
  kind: (typeof kinds)[number];
  createdAt: string;
};
export type Line = { id: string; title: string; entries: Entry[] };
export type Project = { id: string; title: string; targetId?: string; lines: Line[] };
export type Notebook = { projects: Project[]; projectId: string; lineId: string };

type NotebookState = { book: Notebook; ready: boolean; error: string; update: (next: Notebook) => void };
type Row = Record<string, unknown>;

export const NOTEBOOK_KEY = "artex.studio.notebook";
const VERSION = 1;
const NO_IDENTITY = "无法确认登录身份，未读写本地存储。修改仅保留在本页，请先复制备份。";
const UNAVAILABLE = "无法访问浏览器本地存储。修改仅保留在本页，请先复制备份。";
const CONFLICT = "其他标签页已修改笔记，已暂停保存。请先复制本页修改，再刷新查看最新内容。";
const CORRUPT = "本地笔记格式损坏或版本不兼容，原数据未覆盖。请先备份数据，本页修改不会保存。";
const initial: NotebookState = {
  book: { projects: [], projectId: "", lineId: "" },
  ready: false,
  error: "",
  update: () => undefined,
};
const expired: NotebookState = { ...initial, ready: true, error: "登录用户已变更，请刷新页面重新打开笔记。" };

function row(value: unknown): Row {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new TypeError();
  return value as Row;
}

function text(value: unknown): string {
  if (typeof value !== "string") throw new TypeError();
  return value;
}

// Only persist notebook fields. IDs must be unambiguous within their parent.
function rows<T>(value: unknown, fields: (item: Row) => T) {
  if (!Array.isArray(value)) throw new TypeError();
  const ids = new Set<string>();
  return Array.from(value, (item: unknown) => {
    const data = row(item);
    const id = text(data.id);
    if (!id.trim() || ids.has(id)) throw new TypeError();
    ids.add(id);
    return { id, title: text(data.title), ...fields(data) };
  });
}

const timestamp = /^\d{4}-\d{2}-\d{2}T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;

function entryFields(item: Row) {
  const kind = kinds.find((k) => k === item.kind);
  const createdAt = text(item.createdAt);
  const day = createdAt.slice(0, 10);
  if (!kind || !timestamp.test(createdAt) || !Number.isFinite(Date.parse(createdAt))) throw new TypeError();
  if (!new Date(day).toISOString().startsWith(day)) throw new TypeError();
  return { body: text(item.body), source: text(item.source), kind, createdAt };
}

function notebook(input: unknown): Notebook {
  const data = row(input);
  const projects = rows(data.projects, (p) => ({
    ...(p.targetId === undefined ? {} : { targetId: text(p.targetId) }),
    lines: rows(p.lines, (line) => ({ entries: rows(line.entries, entryFields) })),
  }));
  const project = projects.find((p) => p.id === data.projectId) ?? projects[0];
  const line = project?.lines.find((l) => l.id === data.lineId) ?? project?.lines[0];
  return { projects, projectId: project?.id ?? "", lineId: line?.id ?? "" };
}

function decode(raw: string | null): Notebook {
  if (raw === null) return { projects: [], projectId: "", lineId: "" };
  const data = row(JSON.parse(raw));
  if (data.version !== VERSION) throw new TypeError();
  return notebook(data.book);
}

function encode(book: Notebook) {
  return JSON.stringify({ version: VERSION, book });
}

function storageKey(mode?: "preview"): string | undefined {
  if (mode === "preview") return `${NOTEBOOK_KEY}:preview`;
  try {
    const user = auth.getCurrentUser();
    const name = user?.username;
    if (typeof name !== "string" || !name.trim() || user?.explicitSubject === false) return;
    // The adapter's id is constant. Older clients also wrote missing subjects to
    // :user:ARTEX, so even an explicit ARTEX account cannot claim that old key.
    if (name === "ARTEX") return user?.explicitSubject === true ? `${NOTEBOOK_KEY}:subject:ARTEX` : undefined;
    return `${NOTEBOOK_KEY}:user:${encodeURIComponent(name)}`;
  } catch {
    return undefined;
  }
}

export function subscribeNotebook(publish: (state: NotebookState) => void, mode?: "preview") {
  return watchNotebook(storageKey(mode), mode, publish);
}

// One owner per mounted editor. A storage event can lag behind a click, so
// compare the exact snapshot again inside the write, including removal and clear().
function watchNotebook(key: string | undefined, mode: "preview" | undefined, publish: (state: NotebookState) => void) {
  let base: string | null | undefined;
  let book = decode(null);
  let revision = 0;
  let lastEdit = 0;
  let blocked = "";
  let dirty = false;
  let queued = false;
  let active = true;

  function show(error = blocked) {
    const seen = revision;
    if (active) publish({ book, ready: true, error, update: (next) => update(next, seen) });
  }

  function pause(message: string) {
    // A competing write may have displaced a previously confirmed save.
    if (message === CONFLICT) dirty = true;
    blocked = message;
    show();
  }

  function sameUser() {
    if (!active) return false;
    if (key === storageKey(mode)) return true;
    active = false;
    dirty = false;
    base = undefined;
    book = decode(null);
    publish(expired);
    return false;
  }

  function refresh(event?: Event) {
    if (!sameUser() || !key || (blocked && dirty)) return;
    try {
      const raw = window.localStorage.getItem(key);
      if (!blocked && raw === base) {
        // setItem may have succeeded even though its verification read threw.
        if (dirty && raw === encode(book)) {
          dirty = false;
          show();
        }
        return;
      }
      if (dirty) return pause(CONFLICT);
      // Without Web Locks, two writers may have read the same parent snapshot.
      if (!blocked && event?.type === "storage") {
        const change = event as StorageEvent;
        if (change.key === key && change.newValue === raw && change.oldValue !== base) return pause(CONFLICT);
      }
      try {
        book = decode(raw);
      } catch {
        return pause(CORRUPT);
      }
      base = raw;
      blocked = "";
      revision++;
      show();
    } catch {
      if (dirty) return show(UNAVAILABLE);
      pause(UNAVAILABLE);
    }
  }

  function failed(error: unknown) {
    queued = false;
    if (!sameUser() || blocked) return;
    const quota = error instanceof Error && error.name === "QuotaExceededError";
    show(quota ? "浏览器存储空间不足。修改仅保留在本页，请先复制备份，腾出空间后再次保存。" : UNAVAILABLE);
  }

  function commit() {
    queued = false;
    if (!sameUser() || !key || blocked || !dirty) return;
    const raw = encode(book);
    const storage = window.localStorage;
    if (storage.getItem(key) !== base) return pause(CONFLICT);
    storage.setItem(key, raw);
    base = raw;
    if (storage.getItem(key) !== raw) return pause(CONFLICT);
    dirty = false;
    show();
  }

  function update(next: Notebook, seen: number) {
    // Never replace a newer local edit with an old callback. A remote revision
    // can still leave us a draft to rescue, but must not be overwritten on disk.
    if (!sameUser() || seen < lastEdit) return;
    try {
      book = notebook(next);
    } catch {
      return show(blocked || "笔记内容格式不正确，未保存此次修改。");
    }
    const stale = seen !== revision;
    lastEdit = ++revision;
    dirty = true;
    if (blocked || !key) return show();
    if (stale) return pause(CONFLICT);
    try {
      const locks = window.navigator?.locks;
      if (!locks) return commit();
      show();
      if (queued) return;
      queued = true;
      void locks.request(key, commit).catch(failed);
    } catch (error) {
      failed(error);
    }
  }

  function warnUnsaved(event: BeforeUnloadEvent) {
    if (dirty) event.preventDefault();
  }

  if (key) refresh();
  else pause(NO_IDENTITY);
  window.addEventListener("storage", refresh);
  window.addEventListener("focus", refresh);
  window.addEventListener("pageshow", refresh);
  window.document?.addEventListener("visibilitychange", refresh);
  window.addEventListener("beforeunload", warnUnsaved);
  return () => {
    active = false;
    window.removeEventListener("storage", refresh);
    window.removeEventListener("focus", refresh);
    window.removeEventListener("pageshow", refresh);
    window.document?.removeEventListener("visibilitychange", refresh);
    window.removeEventListener("beforeunload", warnUnsaved);
  };
}

/** For a standalone fixture, seed `${NOTEBOOK_KEY}:preview` with JSON.stringify({version: 1, book})
 * before mounting useNotebook("preview"). This namespace never consults auth or production notes. */
export function useNotebook(mode?: "preview"): NotebookState {
  const [view, setView] = useState<{ mode?: "preview"; key?: string; state: NotebookState }>();
  // Effects run after render, and same-tab login changes don't fire storage events.
  const current = view?.mode === mode ? view : undefined;
  const changed = current !== undefined && (current.state === expired || current.key !== storageKey(mode));
  useEffect(() => {
    if (changed) {
      setView({ mode, state: expired });
      return;
    }
    const key = storageKey(mode);
    return watchNotebook(key, mode, (state) => setView({ mode, key, state }));
  }, [mode, changed]);
  if (changed) return expired;
  return current?.state ?? initial;
}
