export const outcomeFields = ["question", "answer", "sourceLine", "unresolved", "blocker", "conflict"] as const;
export type OutcomeField = (typeof outcomeFields)[number];
export type ReviewData = Partial<Record<OutcomeField, string>> & {
  title: string;
  before: string;
  after: string;
  note: string;
  sections?: Record<string, string>;
  decisions: Record<string, "accept" | "reject">;
  locked: boolean;
};

export type ReviewRecord = ReviewData & {
  id: string;
  version: number;
  updatedAt: number;
  answerAt?: number;
  reviewedVersion?: number;
  restoredFrom?: number;
};
export type SaveAction = { kind: "review" } | { kind: "restore"; version: number };

// Read the cited line from this snapshot only. Avoid allocating a huge array for long documents.
export function citedLine(doc: ReviewData): string {
  const value = doc.sourceLine?.trim() ?? "";
  if (!/^[1-9]\d*$/.test(value)) return "";
  const number = Number(value);
  if (number > doc.before.length + 1) return "";
  let n = 1,
    start = 0;
  for (const match of doc.before.matchAll(/\r\n|[\r\n\u2028\u2029]/g)) {
    if (n === number) return doc.before.slice(start, match.index);
    start = match.index + match[0].length;
    n++;
  }
  return n === number ? doc.before.slice(start) : "";
}
export function outcomeStatus(doc: ReviewRecord, dirty = false) {
  if (doc.conflict?.trim()) return "conflict";
  if (doc.blocker?.trim()) return "blocked";
  if (!doc.question?.trim() || !doc.answer?.trim()) return "unanswered";
  if (doc.unresolved?.trim() || !citedLine(doc).trim()) return "partial";
  return !dirty && doc.version > 0 && doc.reviewedVersion === doc.version ? "reviewed" : "ready";
}

function sameContent(a: ReviewData, b: ReviewData) {
  return (
    a.title === b.title &&
    a.before === b.before &&
    a.after === b.after &&
    a.note === b.note &&
    sameEntries(a.decisions, b.decisions) &&
    sameEntries(a.sections ?? {}, b.sections ?? {}) &&
    outcomeFields.every((field) => (a[field] ?? "") === (b[field] ?? ""))
  );
}

function reviewKey(scope: string, id: string): [string, string] {
  return [scope, id];
}

function sameEntries(a: Record<string, string>, b: Record<string, string>): boolean {
  const keys = Object.keys(a);
  return keys.length === Object.keys(b).length && keys.every((key) => Object.hasOwn(b, key) && a[key] === b[key]);
}

function nextReview(
  current: ReviewRecord | undefined,
  id: string,
  expectedVersion: number,
  data: ReviewData,
  now: number,
  action?: SaveAction,
): ReviewRecord {
  if (expectedVersion !== (current?.version ?? 0)) throw new Error("conflict");

  const { title, before, after, note, decisions, locked } = data;
  if (current?.locked && (action || locked !== false || !sameContent(current, data))) throw new Error("locked");
  if (
    action?.kind === "review" &&
    (!current || locked || !sameContent(current, data) || outcomeStatus(current) !== "ready")
  )
    throw new Error("review-unavailable");
  const fields: Partial<Record<OutcomeField, string>> = {};
  for (const name of outcomeFields) if (typeof data[name] === "string" && data[name]) fields[name] = data[name];
  const newAnswer = Boolean(fields.answer?.trim()) && fields.answer !== current?.answer;
  const answerAt = action?.kind === "restore" ? (data as ReviewRecord).answerAt : newAnswer ? now : current?.answerAt;

  return {
    title,
    before,
    after,
    note,
    decisions: { ...decisions },
    ...(data.sections && { sections: { ...data.sections } }),
    locked,
    id,
    version: expectedVersion + 1,
    updatedAt: now,
    ...fields,
    ...(answerAt ? { answerAt } : {}),
    ...(action?.kind === "review" ? { reviewedVersion: expectedVersion + 1 } : {}),
    ...(action?.kind === "restore" ? { restoredFrom: action.version } : {}),
  };
}

/** @internal Pure rules shared with the Node tests. */
export const __test = { reviewKey, nextReview };

function openDatabase(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open("artex-text-review", 1);
    request.onupgradeneeded = () => {
      request.result.createObjectStore("latest");
      request.result.createObjectStore("history");
    };
    request.onerror = () => reject(request.error);
    request.onsuccess = () => resolve(request.result);
  });
}

async function readRecords(store: "latest" | "history", prefix: string[]): Promise<ReviewRecord[]> {
  // The next key part is a string (id) or number (version), both ordered before arrays.
  const range = IDBKeyRange.bound(prefix, [...prefix, []], false, true);
  const db = await openDatabase();
  try {
    return await new Promise<ReviewRecord[]>((resolve, reject) => {
      const tx = db.transaction(store, "readonly");
      const request = tx.objectStore(store).getAll(range);
      tx.oncomplete = () => resolve(request.result);
      tx.onabort = () => reject(tx.error);
    });
  } finally {
    db.close();
  }
}

export async function listReviews(scope: string): Promise<ReviewRecord[]> {
  const records = await readRecords("latest", [scope]);
  return records.sort((a, b) => b.updatedAt - a.updatedAt);
}

export async function reviewHistory(scope: string, id: string): Promise<ReviewRecord[]> {
  const records = await readRecords("history", reviewKey(scope, id));
  return records.reverse();
}

export async function saveReview(
  scope: string,
  id: string,
  expectedVersion: number,
  data: ReviewData,
  action?: SaveAction,
): Promise<ReviewRecord> {
  const snapshot = { ...data, sections: data.sections && { ...data.sections }, decisions: { ...data.decisions } };
  const key = reviewKey(scope, id);
  const db = await openDatabase();
  try {
    return await new Promise<ReviewRecord>((resolve, reject) => {
      // Overlapping writers serialize the version check and both writes, even across tabs.
      const tx = db.transaction(["latest", "history"], "readwrite");
      const latest = tx.objectStore("latest");
      const request = latest.get(key);
      let saved: ReviewRecord;
      tx.oncomplete = () => resolve(saved);
      tx.onabort = () => reject(tx.error ?? new Error("aborted"));

      const write = (data: ReviewData) => {
        try {
          saved = nextReview(request.result, id, expectedVersion, data, Date.now(), action);
          tx.objectStore("history").add(saved, [...key, saved.version]);
          latest.put(saved, key);
        } catch (error) {
          tx.abort();
          reject(error);
        }
      };
      request.onsuccess = () => {
        if (action?.kind !== "restore") {
          write(snapshot);
          return;
        }
        if (!Number.isSafeInteger(action.version) || action.version < 1 || action.version >= expectedVersion) {
          tx.abort();
          reject(new Error("invalid-history"));
          return;
        }
        const prior = tx.objectStore("history").get([...key, action.version]);
        prior.onsuccess = () => {
          const row: ReviewRecord | undefined = prior.result;
          if (!row || row.id !== id || row.version !== action.version) {
            tx.abort();
            reject(new Error("invalid-history"));
            return;
          }
          write({ ...row, locked: false });
        };
      };
    });
  } finally {
    db.close();
  }
}
