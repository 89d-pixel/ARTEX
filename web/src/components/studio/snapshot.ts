import type { Project } from "./model";

type Entry = Project["lines"][number]["entries"][number];
type Row = Record<string, unknown>;

const VERSION = 1;
const MAX_BYTES = 2 * 1024 * 1024;
const kinds: readonly Entry["kind"][] = ["fact", "hypothesis", "conflict", "todo", "checkpoint"];
const timestamp = /^\d{4}-\d{2}-\d{2}T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/;

function checkSize(raw: string) {
  if (raw.length > MAX_BYTES || new TextEncoder().encode(raw).byteLength > MAX_BYTES) {
    throw new RangeError("项目快照不能超过 2 MiB。");
  }
}

function invalid(): never {
  throw new TypeError("项目快照格式无效。");
}

function record(value: unknown, keys: string[]): Row {
  if (!value || typeof value !== "object" || Array.isArray(value)) invalid();
  const proto = Object.getPrototypeOf(value);
  if (proto !== Object.prototype && proto !== null) invalid();
  if (Reflect.ownKeys(value).length !== keys.length) invalid();
  for (const key of keys) {
    const field = Object.getOwnPropertyDescriptor(value, key);
    if (!field || !("value" in field)) invalid();
  }
  return value as Row;
}

function list<T>(value: unknown, read: (item: unknown) => T): T[] {
  if (!Array.isArray(value) || Reflect.ownKeys(value).length !== value.length + 1) invalid();
  return Array.from(value, read);
}

function text(value: unknown): string {
  if (typeof value !== "string") invalid();
  return value;
}

function date(value: unknown): string {
  const createdAt = text(value);
  const day = createdAt.slice(0, 10);
  // Date.parse can normalize an impossible day. Check the local calendar date before applying the offset.
  if (
    !timestamp.test(createdAt) ||
    !Number.isFinite(Date.parse(createdAt)) ||
    new Date(day).toJSON()?.slice(0, 10) !== day
  ) {
    throw new TypeError("项目快照中的记录时间无效。");
  }
  return createdAt;
}

function rekey(project: Project, originalIds: ReadonlySet<string>) {
  // One random namespace per import; getRandomValues also works outside secure contexts.
  const prefix = crypto.getRandomValues(new Uint32Array(4)).join("-");
  let counter = 0;
  function freshId(): string {
    let id: string;
    do {
      id = `${prefix}-${counter++}`;
    } while (originalIds.has(id));
    return id;
  }
  project.id = freshId();
  for (const line of project.lines) {
    line.id = freshId();
    for (const entry of line.entries) entry.id = freshId();
  }
}

function readProject(value: unknown, mode: "export" | "import"): Project {
  const ids = new Set<string>();
  function identity(row: Row) {
    const id = text(row.id);
    if (!id.trim() || ids.has(id)) throw new TypeError("项目快照中的标识为空或重复。");
    ids.add(id);
    return { id, title: text(row.title) };
  }

  function readEntry(item: unknown): Entry {
    const row = record(item, ["id", "title", "body", "source", "kind", "createdAt"]);
    const kind = kinds.find((k) => k === row.kind);
    if (!kind) invalid();
    return { ...identity(row), body: text(row.body), source: text(row.source), kind, createdAt: date(row.createdAt) };
  }

  function readLine(item: unknown) {
    const row = record(item, ["id", "title", "entries"]);
    return { ...identity(row), entries: list(row.entries, readEntry) };
  }

  // Only the in-memory source may have a local link. Never copy it into either result.
  const linked = mode === "export" && value != null && Object.hasOwn(value, "targetId");
  const row = record(value, linked ? ["id", "title", "lines", "targetId"] : ["id", "title", "lines"]);
  if (linked && row.targetId !== undefined) text(row.targetId);
  const project = { ...identity(row), lines: list(row.lines, readLine) };
  if (mode === "import") rekey(project, ids);
  return project;
}

export function encodeSnapshot(project: Project): string {
  const raw = JSON.stringify({ version: VERSION, project: readProject(project, "export") });
  checkSize(raw);
  return raw;
}

export function decodeSnapshot(raw: string): Project {
  if (typeof raw !== "string") invalid();
  checkSize(raw);
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new SyntaxError("项目快照不是有效的 JSON。");
  }
  const archive = record(parsed, ["version", "project"]);
  if (archive.version !== VERSION) throw new TypeError("不支持此项目快照版本。");
  return readProject(archive.project, "import");
}
