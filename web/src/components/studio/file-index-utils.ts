/**
 * Pure local metadata indexing, relative-path search, stable same-name disambiguation,
 * extension counting, bounded slicing, and safe plain-text preview helpers for FileIndex.
 *
 * Security & scope invariants:
 * - Local metadata only; never uploads or makes network requests.
 * - Never reads file contents during indexing.
 * - Only explicitly requested small text/markdown files may be read, strictly as plain text.
 */

export const MAX_PREVIEW_BYTES = 256 * 1024; // 256 KiB
export const DEFAULT_RENDER_LIMIT = 100;
export const MAX_RENDER_LIMIT = 500;
export const MAX_VISIBLE_TYPE_CHIPS = 12;
export const MAX_EXPANDED_TYPE_CHIPS = 40;
export const NO_EXT_KEY = "__none__";
export const NO_EXT_LABEL = "无后缀";
export const ROOT_DIR_LABEL = "根目录";

const TEXT_MARKDOWN_EXTENSIONS = new Set(["md", "markdown", "mdown", "mkd", "txt", "text"]);

const BLOCKED_PREVIEW_MIMES = new Set([
  "text/html",
  "application/xhtml+xml",
  "image/svg+xml",
  "text/javascript",
  "application/javascript",
  "application/x-javascript",
  "text/ecmascript",
  "application/ecmascript",
  "application/xml",
  "text/xml",
]);

const SENSITIVE_NAME_PATTERNS = [/^\.env(\.|$)/i, /^(id_rsa|id_ed25519|id_ecdsa|id_dsa)(\.|$)/i];

/** Raw metadata input accepted from a browser FileList or synthetic test fixtures. */
export interface FileMetadataInput {
  /** Browser webkitRelativePath (standard for directory pickers). */
  webkitRelativePath?: string;
  /** Explicit relative path fallback for synthetic or non-FileList inputs. */
  relativePath?: string;
  /** Basename fallback when no relative path is present. */
  name: string;
  /** Size in bytes (metadata only). */
  size: number;
  /** Last modified timestamp in epoch ms (metadata only). */
  lastModified?: number;
  /** Browser-reported MIME type (metadata only). */
  type?: string;
}

/** Lazy local file handle read ONLY on explicit user click. */
export interface LazyFileSource {
  readonly name: string;
  readonly size: number;
  readonly type?: string;
  slice?: (start?: number, end?: number) => Blob;
  arrayBuffer?: () => Promise<ArrayBuffer>;
  text?: () => Promise<string>;
}

export type PreviewBlockReason = "unsupported-type" | "too-large" | "no-source" | "sensitive-name";

export interface IndexedFileEntry {
  /** Deterministic stable ID derived from canonical relative path. */
  id: string;
  /** Canonical normalized relative path using "/" separators. */
  relativePath: string;
  /** Pre-lowercased relativePath for fast O(N) substring search. */
  searchPath: string;
  /** Basename (last path segment). */
  name: string;
  /** Parent directory path without trailing slash, or "" when at root. */
  dirPath: string;
  /** Lowercase extension without leading dot, or "" when extensionless. */
  ext: string;
  /** Grouping key for extension counts (ext or NO_EXT_KEY). */
  typeKey: string;
  /** Human-readable extension label (e.g. ".md" or "无后缀"). */
  typeLabel: string;
  /** File size in bytes. */
  size: number;
  /** Last modified timestamp in epoch ms, or 0 if absent. */
  lastModified: number;
  /** Browser-reported MIME type string. */
  mimeType: string;
  /** Count of indexed files sharing this case-insensitive basename across the full directory. */
  sameNameCount: number;
  /**
   * Stable shortest unique path disambiguator among same-name files across the entire index.
   * Empty string when the basename is unique across the index.
   */
  disambiguator: string;
  /** Whether explicit click plain-text preview is permitted. */
  canPreview: boolean;
  /** Reason preview is disabled when canPreview is false. */
  previewBlockReason: PreviewBlockReason | null;
}

export interface FileTypeCount {
  /** Grouping key (lowercase ext without dot, or NO_EXT_KEY). */
  key: string;
  /** Display label (e.g. ".md" or "无后缀"). */
  label: string;
  /** Count of files with this type across the entire index. */
  count: number;
}

export interface FileIndexData {
  /** Deterministically sorted indexed entries. */
  entries: IndexedFileEntry[];
  /** Total indexed files. */
  totalCount: number;
  /** Sum of file sizes in bytes. */
  totalBytes: number;
  /** Shared top-level folder label when all entries sit under one folder, otherwise "". */
  rootLabel: string;
  /** Extension counts sorted by count descending, then key ascending. */
  typeCounts: FileTypeCount[];
  /** Count of distinct basenames with 2+ colliding files. */
  sameNameGroupCount: number;
  /** Count of files eligible for explicit plain-text preview. */
  previewableCount: number;
}

export interface FileIndexBuildResult {
  index: FileIndexData;
  sources: Map<string, LazyFileSource>;
}

export interface FileQueryOptions {
  /** Whitespace-separated relative path query tokens (case-insensitive). */
  query?: string;
  /** Active typeKey filter (e.g. "md" or NO_EXT_KEY), or null/"" for all. */
  typeKey?: string | null;
  /** Zero-based offset into matching entries. */
  offset?: number;
  /** Maximum number of entries to return (strictly bounded). */
  limit?: number;
}

export interface FileQueryResult {
  /** Bounded slice of matching entries (length <= limit). */
  items: IndexedFileEntry[];
  /** Total number of matching entries across the entire index. */
  totalMatches: number;
  /** Effective zero-based offset applied. */
  offset: number;
  /** Effective render limit applied. */
  limit: number;
  /** Whether additional matches exist after offset + items.length. */
  hasMore: boolean;
  /** Total page count for current limit. */
  totalPages: number;
  /** Current zero-based page index. */
  page: number;
}

export type PlainTextPreviewResult =
  | {
      ok: true;
      entryId: string;
      relativePath: string;
      name: string;
      content: string;
      byteLength: number;
      lineCount: number;
    }
  | {
      ok: false;
      entryId: string;
      relativePath: string;
      reason: PreviewBlockReason | "binary-content" | "read-error";
      message: string;
    };

export const EMPTY_FILE_INDEX: FileIndexData = Object.freeze({
  entries: Object.freeze([]) as unknown as IndexedFileEntry[],
  totalCount: 0,
  totalBytes: 0,
  rootLabel: "",
  typeCounts: Object.freeze([]) as unknown as FileTypeCount[],
  sameNameGroupCount: 0,
  previewableCount: 0,
});

/** Normalize a raw relative path to canonical "/" form without leading slashes or dot segments. */
export function normalizeRelativePath(rawPath: string | undefined, fallbackName: string): string {
  const candidate = rawPath && rawPath.length > 0 ? rawPath : fallbackName;
  const cleaned = cleanPathSegments(candidate);
  if (cleaned.length > 0) return cleaned;

  const fallbackCleaned = cleanPathSegments(fallbackName);
  if (fallbackCleaned.length > 0) {
    const lastSlash = fallbackCleaned.lastIndexOf("/");
    return lastSlash === -1 ? fallbackCleaned : fallbackCleaned.slice(lastSlash + 1);
  }
  return "unnamed";
}

function cleanPathSegments(input: string): string {
  const normalized = input.includes("\\") ? input.replace(/\\/g, "/") : input;
  // Fast path for already-clean browser webkitRelativePath values.
  if (
    normalized.length > 0 &&
    normalized.charCodeAt(0) !== 47 && // "/"
    normalized.charCodeAt(normalized.length - 1) !== 47 &&
    normalized.charCodeAt(0) !== 46 && // "."
    !normalized.includes("//") &&
    !normalized.includes("/.")
  ) {
    return normalized;
  }

  const rawParts = normalized.split("/");
  const kept: string[] = [];
  for (let i = 0; i < rawParts.length; i++) {
    const part = rawParts[i];
    if (!part || part === "." || part === "..") continue;
    kept.push(part);
  }
  return kept.join("/");
}

/** Extract normalized lowercase extension without leading dot, or "" when extensionless. */
export function extractExtension(fileName: string): string {
  const lastDot = fileName.lastIndexOf(".");
  if (lastDot <= 0 || lastDot === fileName.length - 1) return "";
  return fileName.slice(lastDot + 1).toLowerCase();
}

export function isSensitiveFileName(fileName: string): boolean {
  for (let i = 0; i < SENSITIVE_NAME_PATTERNS.length; i++) {
    if (SENSITIVE_NAME_PATTERNS[i].test(fileName)) return true;
  }
  return false;
}

export function evaluatePreviewEligibility(
  name: string,
  ext: string,
  size: number,
  mimeType: string,
  hasSource: boolean,
): { canPreview: boolean; reason: PreviewBlockReason | null } {
  if (isSensitiveFileName(name)) {
    return { canPreview: false, reason: "sensitive-name" };
  }

  const normalizedMime = mimeType ? mimeType.toLowerCase().split(";")[0].trim() : "";
  if (!TEXT_MARKDOWN_EXTENSIONS.has(ext) || (normalizedMime !== "" && BLOCKED_PREVIEW_MIMES.has(normalizedMime))) {
    return { canPreview: false, reason: "unsupported-type" };
  }

  if (!Number.isFinite(size) || size < 0 || size > MAX_PREVIEW_BYTES) {
    return { canPreview: false, reason: "too-large" };
  }

  if (!hasSource) {
    return { canPreview: false, reason: "no-source" };
  }

  return { canPreview: true, reason: null };
}

export function previewBlockMessage(reason: PreviewBlockReason | "binary-content" | "read-error"): string {
  switch (reason) {
    case "too-large":
      return `文件超过 ${formatByteSize(MAX_PREVIEW_BYTES)} 预览上限，仅保留元数据索引，不读取正文。`;
    case "unsupported-type":
      return "仅支持主动点击预览小体积纯文本（.txt/.text）或 Markdown（.md/.markdown）文件。";
    case "sensitive-name":
      return "出于安全保护，已跳过潜在凭据类文件的正文预览。";
    case "no-source":
      return "当前条目仅含元数据，无法读取本地文件内容。";
    case "binary-content":
      return "检测到二进制内容，已拒绝按纯文本预览。";
    case "read-error":
      return "读取本地文件失败，请确认文件权限后重试。";
  }
}

interface PendingEntry {
  entry: IndexedFileEntry;
  inputOrder: number;
  source?: LazyFileSource;
}

/**
 * Build a deterministic, searchable local metadata index from browser File objects
 * while keeping lazy references for explicit-click plain-text preview.
 * Never reads file contents.
 */
export function buildFileIndexFromFiles(
  files: ArrayLike<File | (FileMetadataInput & LazyFileSource)>,
): FileIndexBuildResult {
  return buildFileIndexInternal(files, true);
}

/**
 * Build a deterministic local metadata index from plain metadata objects (e.g. 100k synthetic files).
 */
export function buildFileIndex(inputs: ArrayLike<FileMetadataInput>, hasSource = false): FileIndexData {
  return buildFileIndexInternal(inputs, hasSource).index;
}

function buildFileIndexInternal(
  inputs: ArrayLike<FileMetadataInput & Partial<LazyFileSource>>,
  captureSources: boolean,
): FileIndexBuildResult {
  const count = inputs.length;
  if (count === 0) {
    return { index: EMPTY_FILE_INDEX, sources: new Map() };
  }

  const pending = new Array<PendingEntry>(count);
  const typeCountsMap = new Map<string, number>();
  let totalBytes = 0;
  let previewableCount = 0;
  let commonRoot: string | null = null;

  for (let i = 0; i < count; i++) {
    const raw = inputs[i];
    const rawRelativePath =
      typeof raw.webkitRelativePath === "string" && raw.webkitRelativePath.length > 0
        ? raw.webkitRelativePath
        : raw.relativePath;
    const relativePath = normalizeRelativePath(rawRelativePath, raw.name);
    const lastSlash = relativePath.lastIndexOf("/");
    const name = lastSlash === -1 ? relativePath : relativePath.slice(lastSlash + 1);
    const dirPath = lastSlash === -1 ? "" : relativePath.slice(0, lastSlash);
    const ext = extractExtension(name);
    const typeKey = ext || NO_EXT_KEY;
    const typeLabel = ext ? `.${ext}` : NO_EXT_LABEL;
    const size = Number.isFinite(raw.size) && raw.size > 0 ? Math.floor(raw.size) : 0;
    const lastModified =
      typeof raw.lastModified === "number" && Number.isFinite(raw.lastModified) ? raw.lastModified : 0;
    const mimeType = typeof raw.type === "string" ? raw.type : "";

    const hasReadableSource =
      captureSources && (typeof raw.arrayBuffer === "function" || typeof raw.text === "function");
    const eligibility = evaluatePreviewEligibility(name, ext, size, mimeType, hasReadableSource);
    if (eligibility.canPreview) previewableCount++;

    totalBytes += size;
    typeCountsMap.set(typeKey, (typeCountsMap.get(typeKey) ?? 0) + 1);

    if (commonRoot === null) {
      const firstSlash = relativePath.indexOf("/");
      commonRoot = firstSlash > 0 ? relativePath.slice(0, firstSlash) : "";
    } else if (commonRoot !== "") {
      if (
        relativePath.length <= commonRoot.length ||
        relativePath.charCodeAt(commonRoot.length) !== 47 || // "/"
        !relativePath.startsWith(commonRoot)
      ) {
        commonRoot = "";
      }
    }

    pending[i] = {
      entry: {
        id: relativePath,
        relativePath,
        searchPath: relativePath.toLowerCase(),
        name,
        dirPath,
        ext,
        typeKey,
        typeLabel,
        size,
        lastModified,
        mimeType,
        sameNameCount: 1,
        disambiguator: "",
        canPreview: eligibility.canPreview,
        previewBlockReason: eligibility.reason,
      },
      inputOrder: i,
      source: hasReadableSource ? (raw as LazyFileSource) : undefined,
    };
  }

  // Deterministic code-unit sort on canonical relativePath, tie-broken by input order.
  pending.sort((a, b) => {
    const pathA = a.entry.relativePath;
    const pathB = b.entry.relativePath;
    if (pathA < pathB) return -1;
    if (pathA > pathB) return 1;
    return a.inputOrder - b.inputOrder;
  });

  const entries = new Array<IndexedFileEntry>(count);
  const sources = new Map<string, LazyFileSource>();
  const firstByLowerName = new Map<string, number>();
  const collisionGroups = new Map<string, number[]>();

  let prevPath = "";
  let duplicatePathOrdinal = 0;

  for (let i = 0; i < count; i++) {
    const item = pending[i];
    const entry = item.entry;

    if (entry.relativePath === prevPath) {
      duplicatePathOrdinal++;
      entry.id = `${entry.relativePath}#${duplicatePathOrdinal}`;
    } else {
      prevPath = entry.relativePath;
      duplicatePathOrdinal = 1;
      entry.id = entry.relativePath;
    }

    entries[i] = entry;
    if (captureSources && item.source) {
      sources.set(entry.id, item.source);
    }

    const lowerName = entry.name.toLowerCase();
    const existingFirst = firstByLowerName.get(lowerName);
    if (existingFirst === undefined) {
      firstByLowerName.set(lowerName, i);
    } else {
      let group = collisionGroups.get(lowerName);
      if (!group) {
        group = [existingFirst];
        collisionGroups.set(lowerName, group);
      }
      group.push(i);
    }
  }

  // Compute stable shortest unique parent-directory disambiguators across the full index.
  for (const group of collisionGroups.values()) {
    assignStableDisambiguators(entries, group);
  }

  const typeCounts: FileTypeCount[] = [];
  for (const [key, typeCount] of typeCountsMap.entries()) {
    typeCounts.push({
      key,
      label: key === NO_EXT_KEY ? NO_EXT_LABEL : `.${key}`,
      count: typeCount,
    });
  }
  typeCounts.sort((a, b) => {
    if (b.count !== a.count) return b.count - a.count;
    if (a.key < b.key) return -1;
    if (a.key > b.key) return 1;
    return 0;
  });

  return {
    index: {
      entries,
      totalCount: count,
      totalBytes,
      rootLabel: commonRoot ?? "",
      typeCounts,
      sameNameGroupCount: collisionGroups.size,
      previewableCount,
    },
    sources,
  };
}

function assignStableDisambiguators(entries: IndexedFileEntry[], groupIndices: number[]): void {
  const groupSize = groupIndices.length;
  // cursors[localIdx] is the exclusive end offset in dirPaths[localIdx] for the next right-to-left segment.
  // -1 indicates all segments of dirPath have been consumed.
  const cursors = new Int32Array(groupSize);
  const dirPaths = new Array<string>(groupSize);
  const initialBucket = new Array<number>(groupSize);
  let hasRootEntry = false;
  let hasLiteralRootLabelDir = false;
  let hasEllipsisPrefixDir = false;

  for (let i = 0; i < groupSize; i++) {
    const entry = entries[groupIndices[i]];
    entry.sameNameCount = groupSize;
    const dirPath = entry.dirPath;
    dirPaths[i] = dirPath;
    cursors[i] = dirPath.length > 0 ? dirPath.length : -1;
    initialBucket[i] = i;
    if (dirPath.length === 0) {
      hasRootEntry = true;
    } else {
      if (dirPath === ROOT_DIR_LABEL) hasLiteralRootLabelDir = true;
      if (dirPath.charCodeAt(0) === 8230 && dirPath.charCodeAt(1) === 47) {
        hasEllipsisPrefixDir = true;
      }
    }
  }

  const needsCollisionGuard = (hasRootEntry && hasLiteralRootLabelDir) || hasEllipsisPrefixDir;
  const usedLabels = needsCollisionGuard ? new Set<string>() : null;
  const resolvedLocalIndices: number[] | null = needsCollisionGuard ? [] : null;
  const unresolved: number[] = [];

  let buckets: number[][] = [initialBucket];

  while (buckets.length > 0) {
    const nextBuckets: number[][] = [];

    for (let b = 0; b < buckets.length; b++) {
      const bucket = buckets[b];
      const bucketLen = bucket.length;

      // Advance the first item in this bucket to read its right-most remaining segment.
      const firstIdx = bucket[0];
      const firstEnd = cursors[firstIdx];
      let firstSeg: string;
      let firstSegLen: number;
      if (firstEnd <= 0) {
        cursors[firstIdx] = -1;
        firstSeg = "";
        firstSegLen = 0;
      } else {
        const firstSlash = dirPaths[firstIdx].lastIndexOf("/", firstEnd - 1);
        firstSeg = dirPaths[firstIdx].slice(firstSlash + 1, firstEnd);
        firstSegLen = firstEnd - (firstSlash + 1);
        cursors[firstIdx] = firstSlash;
      }

      // Fast path: avoid allocating a Map or per-item segment strings when all items share the same segment.
      let groups: Map<string, number[]> | null = null;
      for (let i = 1; i < bucketLen; i++) {
        const localIdx = bucket[i];
        const end = cursors[localIdx];
        const dirPath = dirPaths[localIdx];

        if (groups === null) {
          if (end <= 0) {
            cursors[localIdx] = -1;
            if (firstSegLen === 0) continue;
            groups = new Map<string, number[]>();
            groups.set(firstSeg, bucket.slice(0, i));
            groups.set("", [localIdx]);
          } else {
            const slash = dirPath.lastIndexOf("/", end - 1);
            const segStart = slash + 1;
            const segLen = end - segStart;
            cursors[localIdx] = slash;
            if (segLen === firstSegLen && dirPath.startsWith(firstSeg, segStart)) continue;
            groups = new Map<string, number[]>();
            groups.set(firstSeg, bucket.slice(0, i));
            groups.set(dirPath.slice(segStart, end), [localIdx]);
          }
        } else {
          let seg: string;
          if (end <= 0) {
            cursors[localIdx] = -1;
            seg = "";
          } else {
            const slash = dirPath.lastIndexOf("/", end - 1);
            seg = dirPath.slice(slash + 1, end);
            cursors[localIdx] = slash;
          }
          let list = groups.get(seg);
          if (!list) {
            list = [localIdx];
            groups.set(seg, list);
          } else {
            list.push(localIdx);
          }
        }
      }

      if (groups === null) {
        if (firstSegLen === 0) {
          for (let i = 0; i < bucketLen; i++) unresolved.push(bucket[i]);
        } else {
          nextBuckets.push(bucket);
        }
        continue;
      }

      for (const [seg, subBucket] of groups.entries()) {
        if (subBucket.length === 1) {
          const localIdx = subBucket[0];
          const dirPath = dirPaths[localIdx];
          const cursor = cursors[localIdx];
          let label: string;
          if (dirPath.length === 0) {
            label = ROOT_DIR_LABEL;
          } else if (cursor >= 0) {
            label = `…/${dirPath.slice(cursor + 1)}`;
          } else if (hasRootEntry && dirPath === ROOT_DIR_LABEL) {
            label = `./${dirPath}`;
          } else {
            label = dirPath;
          }
          entries[groupIndices[localIdx]].disambiguator = label;
          if (resolvedLocalIndices) resolvedLocalIndices.push(localIdx);
        } else if (seg.length === 0) {
          // Every entry in this sub-bucket has already exhausted its full dirPath (identical dirPath).
          for (let i = 0; i < subBucket.length; i++) unresolved.push(subBucket[i]);
        } else {
          nextBuckets.push(subBucket);
        }
      }
    }

    buckets = nextBuckets;
  }

  // Deterministic collision guard when adversarial folder names (e.g. literal "…/...") collide with truncated labels.
  if (usedLabels && resolvedLocalIndices) {
    resolvedLocalIndices.sort((a, b) => a - b);
    for (let i = 0; i < resolvedLocalIndices.length; i++) {
      const localIdx = resolvedLocalIndices[i];
      const entry = entries[groupIndices[localIdx]];
      let label = entry.disambiguator;
      if (usedLabels.has(label)) {
        label = entry.dirPath.length === 0 ? ROOT_DIR_LABEL : `./${entry.dirPath}`;
        if (usedLabels.has(label)) {
          unresolved.push(localIdx);
          continue;
        }
        entry.disambiguator = label;
      }
      usedLabels.add(label);
    }
  }

  // Fallback for identical directories (e.g. case-only basename difference or duplicate flat paths).
  if (unresolved.length > 0) {
    unresolved.sort((a, b) => a - b);
    const exactPathCounts = new Map<string, number>();
    const namesPerDir = new Map<string, Set<string>>();

    for (let i = 0; i < unresolved.length; i++) {
      const entry = entries[groupIndices[unresolved[i]]];
      exactPathCounts.set(entry.relativePath, (exactPathCounts.get(entry.relativePath) ?? 0) + 1);
      let dirNames = namesPerDir.get(entry.dirPath);
      if (!dirNames) {
        dirNames = new Set<string>();
        namesPerDir.set(entry.dirPath, dirNames);
      }
      dirNames.add(entry.name);
    }

    const seenExact = new Map<string, number>();
    for (let i = 0; i < unresolved.length; i++) {
      const entry = entries[groupIndices[unresolved[i]]];
      let base = entry.dirPath;
      if (base.length === 0) {
        base = ROOT_DIR_LABEL;
      } else if (hasRootEntry && base === ROOT_DIR_LABEL) {
        base = `./${base}`;
      }
      const exactCount = exactPathCounts.get(entry.relativePath) ?? 1;
      const hasMixedCasing = (namesPerDir.get(entry.dirPath)?.size ?? 1) > 1;

      if (exactCount === 1) {
        // Distinct exact casing (e.g. README.md vs readme.md in the same directory).
        entry.disambiguator = `${base} · ${entry.name}`;
      } else {
        const ordinal = (seenExact.get(entry.relativePath) ?? 0) + 1;
        seenExact.set(entry.relativePath, ordinal);
        entry.disambiguator = hasMixedCasing ? `${base} · ${entry.name} (#${ordinal})` : `${base} (#${ordinal})`;
      }
    }
  }
}

/** Parse whitespace-separated relative-path search tokens, normalizing "\" to "/". */
export function parseSearchTokens(query: string | undefined): string[] {
  if (!query) return [];
  const normalized = (query.includes("\\") ? query.replace(/\\/g, "/") : query).trim().toLowerCase();
  if (!normalized) return [];
  const rawTokens = normalized.split(/\s+/);
  if (rawTokens.length <= 1) return rawTokens[0] ? rawTokens : [];
  const seen = new Set<string>();
  const deduped: string[] = [];
  for (let i = 0; i < rawTokens.length; i++) {
    const token = rawTokens[i];
    if (!token || seen.has(token)) continue;
    seen.add(token);
    deduped.push(token);
  }
  return deduped;
}

/**
 * Search and filter the file index with strictly bounded output for limited rendering.
 * Runs in O(1) for unfiltered pagination and single-pass O(N) with O(limit) memory when filtered.
 */
export function queryFileIndex(index: FileIndexData, options?: FileQueryOptions): FileQueryResult {
  const rawLimit = options?.limit ?? DEFAULT_RENDER_LIMIT;
  const limit = Math.max(1, Math.min(MAX_RENDER_LIMIT, Math.floor(rawLimit)));
  const requestedOffset = Math.max(0, Math.floor(options?.offset ?? 0));
  const activeTypeKey = options?.typeKey ? options.typeKey : null;
  const tokens = parseSearchTokens(options?.query);

  if (tokens.length === 0 && !activeTypeKey) {
    const totalMatches = index.totalCount;
    const totalPages = totalMatches === 0 ? 0 : Math.ceil(totalMatches / limit);
    const maxOffset = totalPages === 0 ? 0 : (totalPages - 1) * limit;
    const safeOffset = Math.min(requestedOffset, maxOffset);
    const items = index.entries.slice(safeOffset, safeOffset + limit);
    return {
      items,
      totalMatches,
      offset: safeOffset,
      limit,
      hasMore: safeOffset + items.length < totalMatches,
      totalPages,
      page: totalPages === 0 ? 0 : Math.floor(safeOffset / limit),
    };
  }

  const entries = index.entries;
  const len = entries.length;
  const tokenCount = tokens.length;
  const items: IndexedFileEntry[] = [];
  let totalMatches = 0;

  for (let i = 0; i < len; i++) {
    const entry = entries[i];
    if (activeTypeKey && entry.typeKey !== activeTypeKey) continue;

    if (tokenCount === 1) {
      if (!entry.searchPath.includes(tokens[0])) continue;
    } else if (tokenCount > 1) {
      let allMatched = true;
      for (let t = 0; t < tokenCount; t++) {
        if (!entry.searchPath.includes(tokens[t])) {
          allMatched = false;
          break;
        }
      }
      if (!allMatched) continue;
    }

    if (totalMatches >= requestedOffset && items.length < limit) {
      items.push(entry);
    }
    totalMatches++;
  }

  const totalPages = totalMatches === 0 ? 0 : Math.ceil(totalMatches / limit);
  let safeOffset = requestedOffset;

  // If caller requested an offset past the end of matches, fall back cleanly to the last page.
  if (totalMatches > 0 && requestedOffset >= totalMatches) {
    safeOffset = (totalPages - 1) * limit;
    items.length = 0;
    let seen = 0;
    for (let i = 0; i < len && items.length < limit; i++) {
      const entry = entries[i];
      if (activeTypeKey && entry.typeKey !== activeTypeKey) continue;
      let allMatched = true;
      for (let t = 0; t < tokenCount; t++) {
        if (!entry.searchPath.includes(tokens[t])) {
          allMatched = false;
          break;
        }
      }
      if (!allMatched) continue;
      if (seen >= safeOffset) items.push(entry);
      seen++;
    }
  } else if (totalMatches === 0) {
    safeOffset = 0;
  }

  return {
    items,
    totalMatches,
    offset: safeOffset,
    limit,
    hasMore: safeOffset + items.length < totalMatches,
    totalPages,
    page: totalPages === 0 ? 0 : Math.floor(safeOffset / limit),
  };
}

/**
 * Explicitly read a small text/markdown file strictly as plain text.
 * Never evaluates, executes, or converts content to HTML.
 */
export async function readPlainTextPreview(
  entry: IndexedFileEntry,
  source: LazyFileSource | undefined,
): Promise<PlainTextPreviewResult> {
  const effectiveSize = source ? source.size : entry.size;
  const effectiveMime = source?.type ?? entry.mimeType;
  const eligibility = evaluatePreviewEligibility(entry.name, entry.ext, effectiveSize, effectiveMime, Boolean(source));

  if (!eligibility.canPreview || !source) {
    const reason = eligibility.reason ?? "no-source";
    return {
      ok: false,
      entryId: entry.id,
      relativePath: entry.relativePath,
      reason,
      message: previewBlockMessage(reason),
    };
  }

  try {
    let rawText: string;
    let byteLength: number;

    if (typeof source.slice === "function") {
      const boundedBlob = source.slice(0, MAX_PREVIEW_BYTES + 1);
      if (typeof boundedBlob.arrayBuffer === "function") {
        const buffer = await boundedBlob.arrayBuffer();
        if (buffer.byteLength > MAX_PREVIEW_BYTES) {
          return {
            ok: false,
            entryId: entry.id,
            relativePath: entry.relativePath,
            reason: "too-large",
            message: previewBlockMessage("too-large"),
          };
        }
        const bytes = new Uint8Array(buffer);
        if (containsNulByte(bytes)) {
          return {
            ok: false,
            entryId: entry.id,
            relativePath: entry.relativePath,
            reason: "binary-content",
            message: previewBlockMessage("binary-content"),
          };
        }
        byteLength = bytes.byteLength;
        rawText = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
      } else {
        rawText = await boundedBlob.text();
        const encoded = new TextEncoder().encode(rawText);
        if (encoded.byteLength > MAX_PREVIEW_BYTES) {
          return {
            ok: false,
            entryId: entry.id,
            relativePath: entry.relativePath,
            reason: "too-large",
            message: previewBlockMessage("too-large"),
          };
        }
        if (rawText.includes("\u0000")) {
          return {
            ok: false,
            entryId: entry.id,
            relativePath: entry.relativePath,
            reason: "binary-content",
            message: previewBlockMessage("binary-content"),
          };
        }
        byteLength = encoded.byteLength;
      }
    } else if (typeof source.arrayBuffer === "function") {
      const buffer = await source.arrayBuffer();
      if (buffer.byteLength > MAX_PREVIEW_BYTES) {
        return {
          ok: false,
          entryId: entry.id,
          relativePath: entry.relativePath,
          reason: "too-large",
          message: previewBlockMessage("too-large"),
        };
      }
      const bytes = new Uint8Array(buffer);
      if (containsNulByte(bytes)) {
        return {
          ok: false,
          entryId: entry.id,
          relativePath: entry.relativePath,
          reason: "binary-content",
          message: previewBlockMessage("binary-content"),
        };
      }
      byteLength = bytes.byteLength;
      rawText = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
    } else if (typeof source.text === "function") {
      rawText = await source.text();
      const encoded = new TextEncoder().encode(rawText);
      if (encoded.byteLength > MAX_PREVIEW_BYTES) {
        return {
          ok: false,
          entryId: entry.id,
          relativePath: entry.relativePath,
          reason: "too-large",
          message: previewBlockMessage("too-large"),
        };
      }
      if (rawText.includes("\u0000")) {
        return {
          ok: false,
          entryId: entry.id,
          relativePath: entry.relativePath,
          reason: "binary-content",
          message: previewBlockMessage("binary-content"),
        };
      }
      byteLength = encoded.byteLength;
    } else {
      return {
        ok: false,
        entryId: entry.id,
        relativePath: entry.relativePath,
        reason: "no-source",
        message: previewBlockMessage("no-source"),
      };
    }

    const content = rawText.replace(/\r\n?/g, "\n");
    const lineCount = content.length === 0 ? 0 : content.split("\n").length;

    return {
      ok: true,
      entryId: entry.id,
      relativePath: entry.relativePath,
      name: entry.name,
      content,
      byteLength,
      lineCount,
    };
  } catch {
    return {
      ok: false,
      entryId: entry.id,
      relativePath: entry.relativePath,
      reason: "read-error",
      message: previewBlockMessage("read-error"),
    };
  }
}

function containsNulByte(bytes: Uint8Array): boolean {
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] === 0) return true;
  }
  return false;
}

export function formatByteSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
  if (bytes < 1024) return `${Math.floor(bytes)} B`;
  const kb = bytes / 1024;
  if (kb < 1024) return `${kb >= 100 ? Math.round(kb) : kb.toFixed(1)} KB`;
  const mb = kb / 1024;
  if (mb < 1024) return `${mb >= 100 ? Math.round(mb) : mb.toFixed(1)} MB`;
  const gb = mb / 1024;
  return `${gb >= 100 ? Math.round(gb) : gb.toFixed(2)} GB`;
}

/**
 * Middle-truncate a single long string while preserving both start and end characters.
 * Pure display helper; never alters canonical paths used for citation or indexing.
 */
function middleTruncateText(value: string, maxLength: number, headRatio = 0.45): string {
  if (value.length <= maxLength) return value;
  const safeMax = Math.max(8, Math.floor(maxLength));
  const budget = safeMax - 1; // Reserve 1 char for "…"
  const headLen = Math.max(3, Math.floor(budget * headRatio));
  const tailLen = Math.max(3, budget - headLen);
  return `${value.slice(0, headLen)}…${value.slice(value.length - tailLen)}`;
}

/**
 * Format a relative path for single-line row display without hiding its leaf directory and filename.
 * Short paths are returned unchanged; long paths keep leading context and trailing segments.
 */
export function formatDisplayPath(relativePath: string, maxLength = 96): string {
  if (relativePath.length <= maxLength) return relativePath;
  const safeMax = Math.max(16, Math.floor(maxLength));
  const lastSlash = relativePath.lastIndexOf("/");
  if (lastSlash === -1) {
    return middleTruncateText(relativePath, safeMax, 0.4);
  }

  const firstSlash = relativePath.indexOf("/");
  const head = firstSlash === lastSlash ? "" : relativePath.slice(0, firstSlash);
  const fileName = relativePath.slice(lastSlash + 1);

  // If the filename itself dominates the budget, middle-truncate while preserving extension and suffix.
  if (fileName.length >= safeMax - 6) {
    const prefix = head ? `${head.slice(0, Math.min(head.length, 12))}/…/` : "…/";
    const remaining = Math.max(8, safeMax - prefix.length);
    return `${prefix}${middleTruncateText(fileName, remaining, 0.35)}`;
  }

  const prefix = head && head.length <= Math.floor(safeMax * 0.3) ? `${head}/…/` : "…/";
  const tailBudget = safeMax - prefix.length;

  // Greedily keep as many trailing path segments as fit within tailBudget.
  let tailStart = lastSlash + 1;
  let scan = lastSlash - 1;
  while (scan >= 0) {
    const prevSlash = relativePath.lastIndexOf("/", scan);
    const candidateStart = prevSlash + 1;
    if (relativePath.length - candidateStart <= tailBudget) {
      tailStart = candidateStart;
      scan = prevSlash - 1;
    } else {
      break;
    }
  }

  // Avoid trivial ellipsis when only root was skipped and whole string would still overflow.
  if (tailStart === 0) return middleTruncateText(relativePath, safeMax, 0.4);
  return `${prefix}${relativePath.slice(tailStart)}`;
}

/**
 * Format a same-name disambiguator for bounded badge rendering while preserving both
 * the distinguishing prefix and the trailing leaf folder.
 */
export function formatCompactDisambiguator(disambiguator: string, maxLength = 48): string {
  if (disambiguator.length <= maxLength) return disambiguator;
  const safeMax = Math.max(12, Math.floor(maxLength));
  const hasLeadingEllipsis = disambiguator.startsWith("…/");
  const body = hasLeadingEllipsis ? disambiguator.slice(2) : disambiguator;
  const prefix = hasLeadingEllipsis ? "…/" : "";
  const budget = Math.max(8, safeMax - prefix.length);

  const firstSlash = body.indexOf("/");
  const lastSlash = body.lastIndexOf("/");
  if (firstSlash !== -1 && firstSlash !== lastSlash) {
    const firstSeg = body.slice(0, firstSlash);
    const lastSeg = body.slice(lastSlash + 1);
    const combined = `${firstSeg}/…/${lastSeg}`;
    if (combined.length <= budget) {
      return `${prefix}${combined}`;
    }
  }

  return `${prefix}${middleTruncateText(body, budget, 0.5)}`;
}

export interface FileListKeyAction {
  nextIndex: number;
  preventDefault: boolean;
}

/**
 * Resolve keyboard focus movement within the currently rendered bounded file list page.
 * Strictly handles navigation only; never triggers file reads or citations automatically.
 */
export function resolveFileListKeyAction(
  key: string,
  currentIndex: number,
  itemCount: number,
  pageStep = 10,
): FileListKeyAction | null {
  if (itemCount <= 0) return null;
  const lastIndex = itemCount - 1;
  const clampedCurrent = currentIndex < 0 ? 0 : Math.min(currentIndex, lastIndex);
  const step = Math.max(1, Math.floor(pageStep));

  switch (key) {
    case "ArrowDown":
      return { nextIndex: Math.min(lastIndex, clampedCurrent + 1), preventDefault: true };
    case "ArrowUp":
      return { nextIndex: Math.max(0, clampedCurrent - 1), preventDefault: true };
    case "Home":
      return { nextIndex: 0, preventDefault: true };
    case "End":
      return { nextIndex: lastIndex, preventDefault: true };
    case "PageDown":
      return { nextIndex: Math.min(lastIndex, clampedCurrent + step), preventDefault: true };
    case "PageUp":
      return { nextIndex: Math.max(0, clampedCurrent - step), preventDefault: true };
    default:
      return null;
  }
}

export type SameNameSyntheticScenario = "varied" | "deep-shared-suffix" | "long-paths" | "duplicate-dirs";

/**
 * Deterministic generator for synthetic metadata where ALL entries share the exact same basename.
 * Designed for 100k same-name collision & long-path performance verification without real samples.
 */
export function generateSameNameSyntheticFileEntries(
  count: number,
  options?: {
    rootDir?: string;
    fileName?: string;
    scenario?: SameNameSyntheticScenario;
    sharedDepth?: number;
  },
): FileMetadataInput[] {
  const safeCount = Math.max(0, Math.floor(count));
  const rootDir = options?.rootDir ?? "same-name-corpus";
  const fileName = options?.fileName ?? "summary.md";
  const scenario = options?.scenario ?? "varied";
  const sharedDepth = Math.max(1, Math.floor(options?.sharedDepth ?? 16));
  const ext = extractExtension(fileName);
  let syntheticType = "";
  if (ext === "md" || ext === "markdown") {
    syntheticType = "text/markdown";
  } else if (ext === "txt" || ext === "text") {
    syntheticType = "text/plain";
  }

  const result = new Array<FileMetadataInput>(safeCount);

  if (scenario === "deep-shared-suffix") {
    const sharedParts: string[] = [];
    for (let k = 0; k < sharedDepth; k++) {
      sharedParts.push(`layer-${String(k).padStart(2, "0")}`);
    }
    const sharedSuffix = sharedParts.join("/");
    for (let i = 0; i < safeCount; i++) {
      const shard = `shard-${String(i).padStart(6, "0")}`;
      result[i] = {
        webkitRelativePath: `${rootDir}/${shard}/${sharedSuffix}/${fileName}`,
        name: fileName,
        size: 512 + ((i * 53) % 16384),
        lastModified: 1735689600000 + i * 1000,
        type: syntheticType,
      };
    }
    return result;
  }

  if (scenario === "long-paths") {
    const longParts: string[] = [];
    for (let k = 0; k < Math.min(sharedDepth, 12); k++) {
      longParts.push(`segment-very-long-directory-name-${String(k).padStart(2, "0")}`);
    }
    const longMiddle = longParts.join("/");
    for (let i = 0; i < safeCount; i++) {
      const branch = `workspace-group-${String(i % 100).padStart(3, "0")}`;
      const leaf = `experiment-run-${String(i).padStart(6, "0")}`;
      result[i] = {
        webkitRelativePath: `${rootDir}/${branch}/${longMiddle}/${leaf}/${fileName}`,
        name: fileName,
        size: 1024 + ((i * 71) % 32768),
        lastModified: 1735689600000 + i * 1000,
        type: syntheticType,
      };
    }
    return result;
  }

  if (scenario === "duplicate-dirs") {
    const deepParts: string[] = [];
    for (let k = 0; k < sharedDepth; k++) {
      deepParts.push(`d${k}`);
    }
    const outlierPath = `${rootDir}/${deepParts.join("/")}/${fileName}`;
    const dupPath = `${rootDir}/docs/${fileName}`;
    for (let i = 0; i < safeCount; i++) {
      result[i] = {
        webkitRelativePath: i === 0 ? outlierPath : dupPath,
        name: fileName,
        size: 512 + (i % 4096),
        lastModified: 1735689600000 + i * 1000,
        type: syntheticType,
      };
    }
    return result;
  }

  // Default "varied": spread 100k same-name files across multi-level nested buckets.
  for (let i = 0; i < safeCount; i++) {
    const g = i % 100;
    const s = Math.floor(i / 100) % 100;
    const d = Math.floor(i / 10_000);
    result[i] = {
      webkitRelativePath: `${rootDir}/g${g}/s${s}/d${d}/${fileName}`,
      name: fileName,
      size: 512 + ((i * 97) % 32768),
      lastModified: 1735689600000 + i * 1000,
      type: syntheticType,
    };
  }
  return result;
}

/**
 * Deterministic generator for synthetic research-notebook file metadata at 100k+ scale.
 * Produces realistic nested directories, diverse file types, and intentional same-name files.
 */
export function generateSyntheticFileEntries(count: number, rootDir = "research-corpus"): FileMetadataInput[] {
  const safeCount = Math.max(0, Math.floor(count));
  const result = new Array<FileMetadataInput>(safeCount);
  const areas = ["notes", "papers", "datasets", "drafts", "references", "archive", "minutes", "logs"];
  const subAreas = ["alpha", "beta", "gamma", "delta", "v1", "v2", "v3", "shared"];
  const extensions = ["md", "txt", "json", "csv", "pdf", "png", "ts", "yaml", ""];
  const commonNames = ["README.md", "summary.md", "notes.txt", "index.md", "changelog.txt"];

  for (let i = 0; i < safeCount; i++) {
    const area = areas[i % areas.length];
    const sub = subAreas[(i >> 3) % subAreas.length];
    const shard = `b${(i >> 6) % 256}`;

    let name: string;
    if (i % 17 === 0) {
      // Intentional same-name collisions across varied directory depths.
      name = commonNames[i % commonNames.length];
    } else {
      const ext = extensions[i % extensions.length];
      name = ext ? `doc-${i}.${ext}` : `README-${i}`;
    }

    const relativePath =
      i % 29 === 0 ? `${rootDir}/${area}/${sub}/${shard}/deep/${name}` : `${rootDir}/${area}/${sub}/${shard}/${name}`;
    const size = i % 23 === 0 ? MAX_PREVIEW_BYTES + 4096 + (i % 50000) : 512 + ((i * 97) % 32768);

    let syntheticType = "";
    if (name.endsWith(".md")) {
      syntheticType = "text/markdown";
    } else if (name.endsWith(".txt")) {
      syntheticType = "text/plain";
    }

    result[i] = {
      webkitRelativePath: relativePath,
      name,
      size,
      lastModified: 1735689600000 + i * 1000,
      type: syntheticType,
    };
  }

  return result;
}
