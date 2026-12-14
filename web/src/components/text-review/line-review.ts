import { diffLines } from "diff";

export type ReviewChunk = {
  id: string;
  before: string;
  after: string;
  oldLine: number;
  newLine: number;
  changed: boolean;
};

const MAX_COMBINED_LENGTH = 1_048_576;
const MAX_LINES = 20_000;
const MAX_EDITS = 512;

// Bound token allocation even for files consisting entirely of blank lines.
function tooManyLines(text: string): boolean {
  let start = 0;
  for (let lines = 0; lines < MAX_LINES; lines++) {
    const end = text.indexOf("\n", start);
    if (end === -1) return false;
    start = end + 1;
  }
  return start < text.length;
}

export function compareLines(before: string, after: string): ReviewChunk[] {
  const changed = before !== after;
  if (
    !changed ||
    !before ||
    !after ||
    before.length + after.length > MAX_COMBINED_LENGTH ||
    tooManyLines(before) ||
    tooManyLines(after)
  ) {
    return [{ id: "line-1-1", before, after, oldLine: 1, newLine: 1, changed }];
  }

  // An edit budget, unlike a timeout, gives repeatable chunks and IDs.
  const parts = diffLines(before, after, { maxEditLength: MAX_EDITS });
  if (!parts) {
    return [{ id: "line-1-1", before, after, oldLine: 1, newLine: 1, changed }];
  }

  const chunks: ReviewChunk[] = [];
  let oldLine = 1;
  let newLine = 1;
  for (const part of parts) {
    const isEdit = part.added || part.removed;
    let chunk = chunks[chunks.length - 1];
    if (!chunk || chunk.changed !== isEdit) {
      chunk = {
        id: `line-${oldLine}-${newLine}`,
        before: "",
        after: "",
        oldLine,
        newLine,
        changed: isEdit,
      };
      chunks.push(chunk);
    }
    if (!part.added) {
      chunk.before += part.value;
      oldLine += part.count;
    }
    if (!part.removed) {
      chunk.after += part.value;
      newLine += part.count;
    }
  }
  return chunks;
}

export function composeReview(chunks: ReviewChunk[], decisions: Record<string, "accept" | "reject">): string {
  return chunks.map((chunk) => (decisions[chunk.id] === "accept" ? chunk.after : chunk.before)).join("");
}

export function revisionSummary(before: string, after: string, decisions: Record<string, "accept" | "reject">) {
  const chunks = compareLines(before, after);
  let accepted = 0,
    rejected = 0,
    pending = 0;
  for (const chunk of chunks) {
    if (!chunk.changed) continue;
    if (decisions[chunk.id] === "accept") accepted++;
    else if (decisions[chunk.id] === "reject") rejected++;
    else pending++;
  }
  return { accepted, rejected, pending, reviewedText: composeReview(chunks, decisions) };
}
