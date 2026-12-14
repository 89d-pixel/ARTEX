export type BuildCatalog = {
  appId: string;
  version: string;
  sha256?: string;
  modules: { id: string; title: string; description: string }[];
  features: { id: string; title: string; question: string; source: string; moduleIds: string[] }[];
};

// Lengths count UTF-16 code units, including the raw JSON limit checked before parsing.
const limits = {
  json: 1_048_576,
  modules: 1_000,
  features: 1_000,
  references: 128,
  id: 128,
  appId: 256,
  version: 128,
  title: 256,
  description: 8_192,
  question: 4_096,
  source: 200_000,
};

function record(value: unknown, path: string, keys: string[]): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error(`${path}: expected object`);
  if (Object.keys(value).some((key) => !keys.includes(key))) throw new Error(`${path}: unknown field`);
  return value as Record<string, unknown>;
}

function list(value: unknown, path: string, max: number): unknown[] {
  if (!Array.isArray(value) || value.length > max) throw new Error(`${path}: expected array of at most ${max} items`);
  return value;
}

function field(value: unknown, path: string, max: number, allowEmpty = false): string {
  if (typeof value !== "string" || value.length > max || (!allowEmpty && !value.trim()) || value.includes("\0")) {
    throw new Error(`${path}: invalid text (max ${max})`);
  }
  return value;
}

function identifier(value: unknown, path: string, max = limits.id): string {
  const id = field(value, path, max);
  if (!/^[\p{L}\p{N}_.:-]+$/u.test(id)) throw new Error(`${path}: invalid identifier`);
  return id;
}

function uniqueId(value: unknown, path: string, seen: Set<string>): string {
  const id = identifier(value, path);
  if (seen.has(id)) throw new Error(`${path}: duplicate id`);
  seen.add(id);
  return id;
}

export function parseBuildCatalog(text: string): BuildCatalog {
  if (typeof text !== "string" || text.length > limits.json) throw new Error("catalog: invalid input or too large");
  const root = record(JSON.parse(text), "catalog", ["appId", "version", "sha256", "modules", "features"]);
  const appId = identifier(root.appId, "appId", limits.appId);
  const version = field(root.version, "version", limits.version);
  const { sha256 } = root;
  if (sha256 !== undefined && (typeof sha256 !== "string" || !/^[a-fA-F0-9]{64}$/.test(sha256))) {
    throw new Error("sha256: expected 64 hexadecimal digits");
  }

  const moduleIds = new Set<string>();
  const modules = list(root.modules, "modules", limits.modules).map((value, i) => {
    const path = `modules[${i}]`;
    const item = record(value, path, ["id", "title", "description"]);
    return {
      id: uniqueId(item.id, `${path}.id`, moduleIds),
      title: field(item.title, `${path}.title`, limits.title),
      description: field(item.description, `${path}.description`, limits.description),
    };
  });

  const featureIds = new Set<string>();
  const features = list(root.features, "features", limits.features).map((value, i) => {
    const path = `features[${i}]`;
    const item = record(value, path, ["id", "title", "question", "source", "moduleIds"]);
    const refs = list(item.moduleIds, `${path}.moduleIds`, limits.references);
    const seen = new Set<string>();
    return {
      id: uniqueId(item.id, `${path}.id`, featureIds),
      title: field(item.title, `${path}.title`, limits.title),
      question: field(item.question, `${path}.question`, limits.question),
      source: field(item.source, `${path}.source`, limits.source, true),
      moduleIds: refs.map((ref, j) => {
        const refPath = `${path}.moduleIds[${j}]`;
        const id = uniqueId(ref, refPath, seen);
        if (!moduleIds.has(id)) throw new Error(`${refPath}: unknown module`);
        return id;
      }),
    };
  });

  return { appId, version, ...(sha256 === undefined ? {} : { sha256 }), modules, features };
}

// Report in after order, except for removals (before order). Never sort the input arrays.
export function diffBuildCatalog(before: BuildCatalog, after: BuildCatalog) {
  if (before.appId !== after.appId) throw new Error("appId mismatch");

  const oldModules = new Map(before.modules.map((item) => [item.id, item]));
  const sameModules = new Set<string>();
  for (const item of after.modules) {
    const old = oldModules.get(item.id);
    if (old && old.title === item.title && old.description === item.description) sameModules.add(item.id);
  }

  const remaining = new Map(before.features.map((feature) => [feature.id, feature]));
  const added: string[] = [];
  const changed: string[] = [];
  const unchanged: string[] = [];
  for (const feature of after.features) {
    const old = remaining.get(feature.id);
    if (!old) {
      added.push(feature.id);
      continue;
    }
    remaining.delete(feature.id);
    const refs = new Set(old.moduleIds);
    const same =
      old.title === feature.title &&
      old.question === feature.question &&
      old.source === feature.source &&
      refs.size === feature.moduleIds.length &&
      feature.moduleIds.every((id) => refs.has(id) && sameModules.has(id));
    (same ? unchanged : changed).push(feature.id);
  }
  return { added, removed: [...remaining.keys()], changed, unchanged };
}

export const exampleCatalog: BuildCatalog = {
  appId: "org.example.bookclub",
  version: "1.0.0",
  modules: [
    { id: "calendar", title: "Calendar", description: "Dates and times for book club meetings." },
    { id: "books", title: "Reading list", description: "Chapters selected for each meeting." },
  ],
  features: [
    {
      id: "next-meeting",
      title: "Next meeting",
      question: "When does the club meet next?",
      source: "The club meets on Saturday at 10:00 in the library.",
      moduleIds: ["calendar"],
    },
    {
      id: "reading-plan",
      title: "Reading plan",
      question: "Which chapters should we read before Saturday?",
      source: "Read chapters 3 and 4 before the next meeting.",
      moduleIds: ["calendar", "books"],
    },
  ],
};
