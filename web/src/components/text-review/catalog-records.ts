import type { BuildCatalog } from "./build-catalog";
import type { ReviewRecord } from "./review-store";

export type Feature = BuildCatalog["features"][number];
export type CatalogEntry = { fingerprint: string; catalog: BuildCatalog; importedAt: number };
export const reviewScope = (owner: string, hash: string) => JSON.stringify(["release-review-v3", owner, hash]);
export async function digest(content: BufferSource) {
  const bytes = new Uint8Array(await crypto.subtle.digest("SHA-256", content));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}
export async function catalogFingerprint(catalog: BuildCatalog) {
  const byId = (a: { id: string }, b: { id: string }) => (a.id < b.id ? -1 : a.id === b.id ? 0 : 1);
  const modules = [...catalog.modules].sort(byId).map((m) => [m.id, m.title, m.description]);
  const features = [...catalog.features]
    .sort(byId)
    .map((f) => [f.id, f.title, f.question, f.source, [...f.moduleIds].sort()]);
  return digest(
    new TextEncoder().encode(
      JSON.stringify([catalog.appId, catalog.version, catalog.sha256?.toLowerCase(), modules, features]),
    ),
  );
}
export function featureRecord(row: Feature, stored?: ReviewRecord): ReviewRecord {
  if (stored) {
    if (stored.id !== row.id || stored.before !== row.source) throw Error("inconsistent-source");
    return stored;
  }
  return {
    id: row.id,
    version: 0,
    updatedAt: 0,
    title: row.title,
    question: row.question,
    before: row.source,
    after: row.source,
    note: "",
    decisions: {},
    locked: false,
  };
}
// Only selected feature ids can reach a focused report, even when no record exists yet.
export function selectedFeatures(build: BuildCatalog, selected: string | null) {
  if (selected === null) return build.features;
  const item = build.features.find((f) => f.id === selected);
  if (!item) throw Error("missing-feature");
  return [item];
}
export function attachedModules(build: BuildCatalog, selected: string | null) {
  if (selected === null) return build.modules;
  const ids = new Set(selectedFeatures(build, selected)[0].moduleIds);
  return build.modules.filter((m) => ids.has(m.id));
}
async function database(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open("artex-release-library", 1);
    open.onupgradeneeded = () => open.result.createObjectStore("builds");
    open.onerror = () => reject(open.error);
    open.onsuccess = () => resolve(open.result);
  });
}
export async function loadCatalogs(owner: string): Promise<CatalogEntry[]> {
  const db = await database();
  try {
    return await new Promise<CatalogEntry[]>((resolve, reject) => {
      const tx = db.transaction("builds");
      const req = tx.objectStore("builds").getAll(IDBKeyRange.bound([owner], [owner, []], false, true));
      tx.onabort = () => reject(tx.error);
      tx.oncomplete = () => resolve(req.result.sort((a: CatalogEntry, b: CatalogEntry) => b.importedAt - a.importedAt));
    });
  } finally {
    db.close();
  }
}
export async function importCatalog(owner: string, catalog: BuildCatalog): Promise<CatalogEntry> {
  const entry = { catalog, fingerprint: await catalogFingerprint(catalog), importedAt: Date.now() };
  const db = await database();
  try {
    return await new Promise<CatalogEntry>((resolve, reject) => {
      const tx = db.transaction("builds", "readwrite");
      const store = tx.objectStore("builds");
      const key = [owner, entry.fingerprint];
      const req = store.get(key);
      req.onsuccess = () => {
        if (!req.result) store.add(entry, key);
      };
      tx.oncomplete = () => resolve(req.result ?? entry);
      tx.onabort = () => reject(tx.error);
    });
  } finally {
    db.close();
  }
}
