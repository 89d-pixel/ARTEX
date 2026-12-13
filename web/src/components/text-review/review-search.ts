export type TextHit = {
  id: string;
  side: "before" | "after" | "note" | "title";
  line: number;
  column: number;
  excerpt: string;
};

type Review = { id: string; title: string; before: string; after: string; note: string };
const sides = ["title", "before", "after", "note"] as const;

function breakWidth(text: string, i: number): number {
  const c = text.charCodeAt(i);
  if (c === 13) return text.charCodeAt(i + 1) === 10 ? 2 : 1;
  return c === 10 || c === 0x2028 || c === 0x2029 ? 1 : 0;
}

// Fold one code point at a time so case expansions cannot shift offsets.
function fold(c: string): string {
  if (c <= "\x7f") return c.toLowerCase();
  if (c === "\u0131") return c;
  const lower = c.toLowerCase();
  if (lower.length !== c.length) return c;
  const upper = lower.toUpperCase();
  return upper.length === c.length ? upper.toLowerCase() : lower;
}

function excerptAt(text: string, index: number): string {
  let start = index;
  let end = index;
  while (start > 0 && index - start < 60 && !breakWidth(text, start - 1)) start--;
  while (end < text.length && end - index < 120 && !breakWidth(text, end)) end++;
  // Keep surrogate pairs intact at both preview edges.
  if (start > 0 && (text.charCodeAt(start) & 0xfc00) === 0xdc00) start--;
  if (end < text.length && (text.charCodeAt(end) & 0xfc00) === 0xdc00) end++;
  return text.slice(start, end);
}

/** Non-overlapping literal matches, with one-based Unicode code-point columns. */
export function searchReviews(
  docs: ReadonlyArray<Review>,
  query: string,
  limit = 100,
): { hits: TextHit[]; truncated: boolean } {
  const hits: TextHit[] = [];
  if (!query || !docs.length) return { hits, truncated: false };
  const max = Number.isNaN(limit) ? 100 : Math.max(0, Math.floor(limit));

  // KMP needs only query-sized storage, even for large single-line fields.
  const pattern = Array.from(query, fold);
  const prefix = new Uint32Array(pattern.length);
  for (let i = 1, n = 0; i < pattern.length; i++) {
    while (n && pattern[n] !== pattern[i]) n = prefix[n - 1]!;
    if (pattern[n] === pattern[i]) n++;
    prefix[i] = n;
  }

  for (const doc of docs) {
    for (const side of sides) {
      const text = doc[side];
      if (text.length < query.length) continue;
      let line = 1,
        column = 1,
        cursor = 0;
      let offset = 0,
        matched = 0;
      for (const char of text) {
        offset += char.length;
        const key = fold(char);
        while (matched && pattern[matched] !== key) matched = prefix[matched - 1]!;
        if (pattern[matched] === key) matched++;
        if (matched !== pattern.length) continue;
        if (hits.length >= max) return { hits, truncated: true };
        matched = 0;
        const start = offset - query.length;
        // Advance only to the start, including when a query spans lines.
        while (cursor < start) {
          const width = breakWidth(text, cursor);
          if (width) {
            line++;
            column = 1;
            cursor += width;
          } else {
            column++;
            cursor += text.codePointAt(cursor)! > 0xffff ? 2 : 1;
          }
        }
        hits.push({ id: doc.id, side, line, column, excerpt: excerptAt(text, start) });
      }
    }
  }
  return { hits, truncated: false };
}

/** Line terminators belong to the preceding page; a final break adds an empty line. */
export function pageText(
  text: string,
  page: number,
  pageSize = 300,
): {
  content: string;
  startLine: number;
  totalLines: number;
  pages: number;
  page: number;
} {
  const size = Number.isFinite(pageSize) && pageSize >= 1 ? Math.floor(pageSize) : 300;
  const requested = Number.isNaN(page) ? 1 : Math.max(1, Math.floor(page));
  let totalLines = 1,
    pages = 1,
    start = 0,
    end = text.length;
  for (let i = 0; i < text.length; ) {
    const width = breakWidth(text, i);
    i += width || 1;
    if (!width) continue;
    if (totalLines % size === 0) {
      if (pages < requested) start = i;
      else if (pages === requested) end = i;
      pages++;
    }
    totalLines++;
  }
  const current = Math.min(requested, pages);
  return {
    content: text.slice(start, end),
    startLine: (current - 1) * size + 1,
    totalLines,
    pages,
    page: current,
  };
}
