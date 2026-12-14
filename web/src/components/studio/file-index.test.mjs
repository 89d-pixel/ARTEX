import { createElement } from "react";

import { renderToStaticMarkup } from "react-dom/server";

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const { FileIndex } = await import("@/components/studio/file-index");
const {
  DEFAULT_RENDER_LIMIT,
  EMPTY_FILE_INDEX,
  MAX_PREVIEW_BYTES,
  MAX_RENDER_LIMIT,
  NO_EXT_KEY,
  NO_EXT_LABEL,
  ROOT_DIR_LABEL,
  buildFileIndex,
  buildFileIndexFromFiles,
  extractExtension,
  formatByteSize,
  formatCompactDisambiguator,
  formatDisplayPath,
  generateSameNameSyntheticFileEntries,
  generateSyntheticFileEntries,
  normalizeRelativePath,
  parseSearchTokens,
  queryFileIndex,
  readPlainTextPreview,
  resolveFileListKeyAction,
} = await import("@/components/studio/file-index-utils");

function makeMockFile({ webkitRelativePath, name, content, size, type = "" }) {
  const bytes = typeof content === "string" ? new TextEncoder().encode(content) : content;
  const reportedSize = size ?? bytes.byteLength;
  let readCalls = 0;

  return {
    webkitRelativePath,
    name,
    size: reportedSize,
    lastModified: 1735689600000,
    type,
    get readCalls() {
      return readCalls;
    },
    slice(start = 0, end = bytes.byteLength) {
      readCalls += 1;
      const chunk = bytes.slice(start, end);
      return {
        async arrayBuffer() {
          return chunk.buffer.slice(chunk.byteOffset, chunk.byteOffset + chunk.byteLength);
        },
        async text() {
          return new TextDecoder("utf-8").decode(chunk);
        },
      };
    },
    async arrayBuffer() {
      readCalls += 1;
      return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
    },
    async text() {
      readCalls += 1;
      return new TextDecoder("utf-8").decode(bytes);
    },
  };
}

test("assigned studio file-index files have no model dependency and no network/execution APIs", () => {
  const componentSrc = readFileSync(new URL("./file-index.tsx", import.meta.url), "utf8");
  const utilsSrc = readFileSync(new URL("./file-index-utils.ts", import.meta.url), "utf8");
  const combined = `${componentSrc}\n${utilsSrc}`;

  assert.doesNotMatch(combined, /from\s+["']\.\/model["']/);
  assert.doesNotMatch(combined, /useNotebook/);
  assert.doesNotMatch(combined, /\bfetch\s*\(/);
  assert.doesNotMatch(combined, /XMLHttpRequest|FormData|sendBeacon/);
  assert.doesNotMatch(combined, /dangerouslySetInnerHTML|innerHTML|\beval\s*\(|new Function/);
});

test("normalizeRelativePath and extractExtension handle edge cases deterministically", () => {
  assert.equal(normalizeRelativePath("repo\\docs\\notes\\readme.md", "readme.md"), "repo/docs/notes/readme.md");
  assert.equal(normalizeRelativePath("./docs//sub/./../a.txt", "a.txt"), "docs/sub/a.txt");
  assert.equal(normalizeRelativePath("/leading/slash.md", "slash.md"), "leading/slash.md");
  assert.equal(normalizeRelativePath("", "fallback.md"), "fallback.md");

  assert.equal(extractExtension("README.MD"), "md");
  assert.equal(extractExtension("report.v2.txt"), "txt");
  assert.equal(extractExtension("Makefile"), "");
  assert.equal(extractExtension(".gitignore"), "");
  assert.equal(extractExtension("trailing."), "");
});

test("buildFileIndexFromFiles reads metadata only and never touches file contents", () => {
  const mdFile = makeMockFile({
    webkitRelativePath: "notes/guide.md",
    name: "guide.md",
    content: "# 本地研究笔记",
    type: "text/markdown",
  });
  const binFile = makeMockFile({
    webkitRelativePath: "notes/diagram.png",
    name: "diagram.png",
    content: new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x00]),
    type: "image/png",
  });

  const { index, sources } = buildFileIndexFromFiles([mdFile, binFile]);
  assert.equal(index.totalCount, 2);
  assert.equal(index.rootLabel, "notes");
  assert.equal(index.previewableCount, 1);
  assert.equal(sources.size, 2);
  assert.equal(mdFile.readCalls, 0);
  assert.equal(binFile.readCalls, 0);
});

test("stable same-name distinction is unique, input-order independent, and query invariant", () => {
  const baseInputs = [
    { webkitRelativePath: "corpus/v1/notes/summary.md", name: "summary.md", size: 120 },
    { webkitRelativePath: "corpus/v2/notes/summary.md", name: "summary.md", size: 140 },
    { webkitRelativePath: "corpus/archive/v2/notes/summary.md", name: "summary.md", size: 160 },
    { webkitRelativePath: "summary.md", name: "summary.md", size: 90 },
    { webkitRelativePath: "corpus/unique/intro.txt", name: "intro.txt", size: 80 },
  ];

  const forward = buildFileIndex(baseInputs);
  const reversed = buildFileIndex([...baseInputs].reverse());

  assert.equal(forward.sameNameGroupCount, 1);
  assert.deepEqual(
    forward.entries.map((e) => [e.id, e.relativePath, e.sameNameCount, e.disambiguator]),
    reversed.entries.map((e) => [e.id, e.relativePath, e.sameNameCount, e.disambiguator]),
  );

  const byPath = new Map(forward.entries.map((e) => [e.relativePath, e]));
  assert.equal(byPath.get("corpus/unique/intro.txt")?.sameNameCount, 1);
  assert.equal(byPath.get("corpus/unique/intro.txt")?.disambiguator, "");

  const summaryDisambiguators = [
    byPath.get("corpus/v1/notes/summary.md")?.disambiguator,
    byPath.get("corpus/v2/notes/summary.md")?.disambiguator,
    byPath.get("corpus/archive/v2/notes/summary.md")?.disambiguator,
    byPath.get("summary.md")?.disambiguator,
  ];
  assert.equal(new Set(summaryDisambiguators).size, 4);
  assert.equal(byPath.get("summary.md")?.disambiguator, ROOT_DIR_LABEL);
  assert.equal(byPath.get("corpus/v1/notes/summary.md")?.disambiguator, "…/v1/notes");
  assert.equal(byPath.get("corpus/v2/notes/summary.md")?.disambiguator, "corpus/v2/notes");
  assert.equal(byPath.get("corpus/archive/v2/notes/summary.md")?.disambiguator, "…/archive/v2/notes");

  // Querying a subset must preserve the exact same disambiguator computed across the full index.
  const narrowed = queryFileIndex(forward, { query: "archive summary" });
  assert.equal(narrowed.totalMatches, 1);
  assert.equal(narrowed.items[0].disambiguator, "…/archive/v2/notes");
  assert.equal(narrowed.items[0].sameNameCount, 4);
});

test("same-directory case-only and duplicate flat paths still produce unique stable IDs and disambiguators", () => {
  const index = buildFileIndex([
    { webkitRelativePath: "docs/README.md", name: "README.md", size: 10 },
    { webkitRelativePath: "docs/readme.md", name: "readme.md", size: 20 },
    { webkitRelativePath: "", name: "flat.txt", size: 30 },
    { webkitRelativePath: "", name: "flat.txt", size: 40 },
  ]);

  assert.equal(new Set(index.entries.map((e) => e.id)).size, 4);
  const docsEntries = index.entries.filter((e) => e.dirPath === "docs");
  assert.equal(new Set(docsEntries.map((e) => e.disambiguator)).size, 2);
  const flatEntries = index.entries.filter((e) => e.name === "flat.txt");
  assert.equal(new Set(flatEntries.map((e) => e.disambiguator)).size, 2);
});

test("file type counts and relative path search with type filter work accurately", () => {
  const index = buildFileIndex([
    { webkitRelativePath: "p/docs/a.md", name: "a.md", size: 100 },
    { webkitRelativePath: "p/docs/b.MD", name: "b.MD", size: 200 },
    { webkitRelativePath: "p/notes/c.txt", name: "c.txt", size: 300 },
    { webkitRelativePath: "p/LICENSE", name: "LICENSE", size: 400 },
  ]);

  assert.deepEqual(index.typeCounts, [
    { key: "md", label: ".md", count: 2 },
    { key: NO_EXT_KEY, label: NO_EXT_LABEL, count: 1 },
    { key: "txt", label: ".txt", count: 1 },
  ]);

  const noExtResult = queryFileIndex(index, { typeKey: NO_EXT_KEY });
  assert.equal(noExtResult.totalMatches, 1);
  assert.equal(noExtResult.items[0].relativePath, "p/LICENSE");

  const backslashQuery = queryFileIndex(index, { query: "p\\DOCS b" });
  assert.equal(backslashQuery.totalMatches, 1);
  assert.equal(backslashQuery.items[0].relativePath, "p/docs/b.MD");
});

test("100k synthetic file scale: indexing, type counts, stable disambiguation, search, and bounded rendering", () => {
  const synthetic = generateSyntheticFileEntries(100_000, "corpus-100k");
  assert.equal(synthetic.length, 100_000);

  const indexStart = performance.now();
  const index = buildFileIndex(synthetic);
  const indexElapsedMs = performance.now() - indexStart;

  assert.equal(index.totalCount, 100_000);
  assert.equal(index.rootLabel, "corpus-100k");
  assert.ok(index.sameNameGroupCount >= 5);

  const typeCountSum = index.typeCounts.reduce((sum, item) => sum + item.count, 0);
  assert.equal(typeCountSum, 100_000);

  // Every colliding same-name group must assign unique disambiguators across all 100k files.
  const byLowerName = new Map();
  for (let i = 0; i < index.entries.length; i++) {
    const entry = index.entries[i];
    if (entry.sameNameCount <= 1) continue;
    const key = entry.name.toLowerCase();
    let set = byLowerName.get(key);
    if (!set) {
      set = new Set();
      byLowerName.set(key, set);
    }
    assert.ok(entry.disambiguator.length > 0, `missing disambiguator for ${entry.relativePath}`);
    assert.ok(!set.has(entry.disambiguator), `duplicate disambiguator ${entry.disambiguator} for ${key}`);
    set.add(entry.disambiguator);
  }
  assert.equal(byLowerName.size, index.sameNameGroupCount);

  // Unfiltered limited rendering stays strictly bounded.
  const page0 = queryFileIndex(index, { offset: 0, limit: DEFAULT_RENDER_LIMIT });
  assert.equal(page0.totalMatches, 100_000);
  assert.equal(page0.items.length, DEFAULT_RENDER_LIMIT);
  assert.equal(page0.totalPages, 1_000);
  assert.equal(page0.hasMore, true);

  // Excessive requested limit is still clamped safely.
  const clamped = queryFileIndex(index, { offset: 0, limit: 99_999 });
  assert.equal(clamped.items.length, MAX_RENDER_LIMIT);

  // Relative path multi-token search across 100k items remains fast and bounded.
  const searchStart = performance.now();
  const filtered = queryFileIndex(index, { query: "notes v2 summary.md", typeKey: "md", limit: DEFAULT_RENDER_LIMIT });
  const searchElapsedMs = performance.now() - searchStart;

  assert.ok(filtered.totalMatches > 0);
  assert.ok(filtered.items.length <= DEFAULT_RENDER_LIMIT);
  for (const item of filtered.items) {
    assert.equal(item.typeKey, "md");
    assert.match(item.searchPath, /notes/);
    assert.match(item.searchPath, /v2/);
    assert.match(item.searchPath, /summary\.md/);
    assert.ok(item.disambiguator.length > 0);
  }

  assert.ok(indexElapsedMs < 5000, `100k indexing took too long: ${indexElapsedMs.toFixed(1)}ms`);
  assert.ok(searchElapsedMs < 500, `100k search took too long: ${searchElapsedMs.toFixed(1)}ms`);
});

test("readPlainTextPreview only reads small text/markdown files as plain text and blocks unsafe or oversized files", async () => {
  const safeMd = makeMockFile({
    webkitRelativePath: "notes/finding.md",
    name: "finding.md",
    content: "# 标题\r\n<script>alert(1)</script>\r\n[link](javascript:alert(2))",
    type: "text/markdown",
  });
  const htmlFile = makeMockFile({
    webkitRelativePath: "notes/page.html",
    name: "page.html",
    content: "<script>alert(1)</script>",
    type: "text/html",
  });
  const scriptFile = makeMockFile({
    webkitRelativePath: "notes/run.js",
    name: "run.js",
    content: "console.log('nope')",
    type: "text/javascript",
  });
  const envFile = makeMockFile({
    webkitRelativePath: "notes/.env.txt",
    name: ".env.txt",
    content: "SECRET=1",
    type: "text/plain",
  });
  const bigTxt = makeMockFile({
    webkitRelativePath: "notes/huge.txt",
    name: "huge.txt",
    content: "a".repeat(MAX_PREVIEW_BYTES + 10),
    type: "text/plain",
  });
  const lyingSizeTxt = makeMockFile({
    webkitRelativePath: "notes/lying.txt",
    name: "lying.txt",
    content: "b".repeat(MAX_PREVIEW_BYTES + 16),
    size: 128,
    type: "text/plain",
  });
  const binaryDisguisedTxt = makeMockFile({
    webkitRelativePath: "notes/binary.txt",
    name: "binary.txt",
    content: new Uint8Array([0x41, 0x42, 0x00, 0x43]),
    type: "text/plain",
  });

  const { index, sources } = buildFileIndexFromFiles([
    safeMd,
    htmlFile,
    scriptFile,
    envFile,
    bigTxt,
    lyingSizeTxt,
    binaryDisguisedTxt,
  ]);
  const byPath = new Map(index.entries.map((e) => [e.relativePath, e]));

  // Small markdown succeeds as normalized plain text without executing anything.
  const okRes = await readPlainTextPreview(byPath.get("notes/finding.md"), sources.get("notes/finding.md"));
  assert.equal(okRes.ok, true);
  assert.equal(okRes.content, "# 标题\n<script>alert(1)</script>\n[link](javascript:alert(2))");
  assert.equal(okRes.lineCount, 3);
  assert.equal(safeMd.readCalls, 1);

  // Blocked types, sensitive names, and oversized metadata are rejected before any read occurs.
  const htmlRes = await readPlainTextPreview(byPath.get("notes/page.html"), sources.get("notes/page.html"));
  assert.equal(htmlRes.ok, false);
  assert.equal(htmlRes.reason, "unsupported-type");
  assert.equal(htmlFile.readCalls, 0);

  const jsRes = await readPlainTextPreview(byPath.get("notes/run.js"), sources.get("notes/run.js"));
  assert.equal(jsRes.ok, false);
  assert.equal(jsRes.reason, "unsupported-type");
  assert.equal(scriptFile.readCalls, 0);

  const envRes = await readPlainTextPreview(byPath.get("notes/.env.txt"), sources.get("notes/.env.txt"));
  assert.equal(envRes.ok, false);
  assert.equal(envRes.reason, "sensitive-name");
  assert.equal(envFile.readCalls, 0);

  const bigRes = await readPlainTextPreview(byPath.get("notes/huge.txt"), sources.get("notes/huge.txt"));
  assert.equal(bigRes.ok, false);
  assert.equal(bigRes.reason, "too-large");
  assert.equal(bigTxt.readCalls, 0);

  // Bounded slice catches a file whose actual payload exceeds MAX_PREVIEW_BYTES despite small reported size.
  const lyingRes = await readPlainTextPreview(byPath.get("notes/lying.txt"), sources.get("notes/lying.txt"));
  assert.equal(lyingRes.ok, false);
  assert.equal(lyingRes.reason, "too-large");

  // Binary NUL bytes disguised as .txt are rejected.
  const binRes = await readPlainTextPreview(byPath.get("notes/binary.txt"), sources.get("notes/binary.txt"));
  assert.equal(binRes.ok, false);
  assert.equal(binRes.reason, "binary-content");
});

test("FileIndex renders Chinese local directory picker UI and keys panel by projectId for full reset", () => {
  const onCite = () => undefined;

  const elementA = FileIndex({ projectId: "proj-a", onCite });
  const elementB = FileIndex({ projectId: "proj-b", onCite });
  assert.equal(elementA.key, "proj-a");
  assert.equal(elementB.key, "proj-b");
  assert.notEqual(elementA.key, elementB.key);

  const html = renderToStaticMarkup(createElement(FileIndex, { projectId: "proj-a", onCite }));
  assert.match(html, /data-slot="file-index"/);
  assert.match(html, /data-project-id="proj-a"/);
  assert.match(html, /<input[^>]*type="file"[^>]*webkitdirectory/);
  assert.match(html, /本地文件索引/);
  assert.match(html, /仅本地元数据/);
  assert.match(html, /选择本地目录/);

  assert.equal(formatByteSize(0), "0 B");
  assert.equal(formatByteSize(1536), "1.5 KB");
  assert.match(
    html,
    /<input[^>]*type="file"[^>]*tabIndex="-1"|tabindex="-1"[^>]*type="file"|<input[^>]*tabindex="-1"/i,
  );
  assert.match(html, /aria-live="polite"/);
});

test("project-switch cleanup: immutable empty state, full unmount cleanup, and stale async preview protection", async () => {
  assert.equal(Object.isFrozen(EMPTY_FILE_INDEX), true);
  assert.equal(Object.isFrozen(EMPTY_FILE_INDEX.entries), true);
  assert.equal(Object.isFrozen(EMPTY_FILE_INDEX.typeCounts), true);

  const componentSrc = readFileSync(new URL("./file-index.tsx", import.meta.url), "utf8");
  // Project switching must remount panel by projectId key and release lazy file handles, timers, and pending previews.
  assert.match(componentSrc, /<FileIndexPanel\s+key=\{projectId\}\s+projectId=\{projectId\}\s+onCite=\{onCite\}\s*\/>/);
  assert.match(componentSrc, /sourcesRef\.current\.clear\(\)/);
  assert.match(componentSrc, /clearCiteTimer\(\)/);
  assert.match(componentSrc, /aliveRef\.current\s*=\s*false/);
  assert.match(componentSrc, /if\s*\(!aliveRef\.current\s*\|\|\s*previewReqIdRef\.current\s*!==\s*reqId\)\s*return/);

  // Simulate an in-flight preview read where project switch clears sources before the next read.
  let resolveBuffer;
  const slowFile = {
    webkitRelativePath: "proj-a/notes/slow.md",
    name: "slow.md",
    size: 16,
    type: "text/markdown",
    slice() {
      return {
        arrayBuffer() {
          return new Promise((resolve) => {
            resolveBuffer = resolve;
          });
        },
      };
    },
    arrayBuffer() {
      return new Promise((resolve) => {
        resolveBuffer = resolve;
      });
    },
  };

  const { index, sources } = buildFileIndexFromFiles([slowFile]);
  const entry = index.entries[0];
  const pendingPreview = readPlainTextPreview(entry, sources.get(entry.id));

  // Project switch clears sources map eagerly; subsequent reads against cleared map fail safely with no-source.
  sources.clear();
  const afterSwitchResult = await readPlainTextPreview(entry, sources.get(entry.id));
  assert.equal(afterSwitchResult.ok, false);
  assert.equal(afterSwitchResult.reason, "no-source");

  resolveBuffer(new TextEncoder().encode("late content").buffer);
  const settled = await pendingPreview;
  assert.equal(settled.ok, true);
});

test("citation consistency: full canonical relative paths preserved and preview panel shares citation handler", () => {
  const longDir = Array.from({ length: 12 }, (_, k) => `deep-segment-folder-${String(k).padStart(2, "0")}`).join("/");
  const inputs = [
    { webkitRelativePath: `corpus\\v1\\${longDir}\\summary.md`, name: "summary.md", size: 64 },
    { webkitRelativePath: `corpus\\v2\\${longDir}\\summary.md`, name: "summary.md", size: 64 },
  ];

  const index = buildFileIndex(inputs);
  assert.equal(index.totalCount, 2);
  assert.equal(index.sameNameGroupCount, 1);

  for (const entry of index.entries) {
    // Citation always uses canonical "/" relativePath (longer than display truncation budget), never shortened display text.
    assert.ok(entry.relativePath.length > 200);
    assert.equal(entry.relativePath.includes("\\"), false);
    const displayPath = formatDisplayPath(entry.relativePath);
    assert.ok(displayPath.length < entry.relativePath.length);
    assert.notEqual(entry.relativePath, displayPath);
    assert.notEqual(entry.relativePath, entry.disambiguator);
  }
  assert.notEqual(index.entries[0].relativePath, index.entries[1].relativePath);

  // Preview panel citation must route through unified handleCiteTarget (giving feedback and alive guard), not bare onCite.
  const componentSrc = readFileSync(new URL("./file-index.tsx", import.meta.url), "utf8");
  assert.doesNotMatch(componentSrc, /onClick=\{\(\)\s*=>\s*onCite\(preview\.relativePath\)\}/);
  assert.match(componentSrc, /handleCiteTarget\(preview\.entryId,\s*preview\.relativePath\)/);
  assert.match(componentSrc, /handleCiteTarget\(entry\.id,\s*entry\.relativePath\)/);
});

test("keyboard navigation: roving list movement, boundary clamping, Escape preview close, and accessible preview", () => {
  assert.equal(resolveFileListKeyAction("ArrowDown", 0, 0), null);
  assert.deepEqual(resolveFileListKeyAction("ArrowDown", 0, 5), { nextIndex: 1, preventDefault: true });
  assert.deepEqual(resolveFileListKeyAction("ArrowDown", 4, 5), { nextIndex: 4, preventDefault: true });
  assert.deepEqual(resolveFileListKeyAction("ArrowUp", 0, 5), { nextIndex: 0, preventDefault: true });
  assert.deepEqual(resolveFileListKeyAction("ArrowUp", 3, 5), { nextIndex: 2, preventDefault: true });
  assert.deepEqual(resolveFileListKeyAction("Home", 3, 5), { nextIndex: 0, preventDefault: true });
  assert.deepEqual(resolveFileListKeyAction("End", 1, 5), { nextIndex: 4, preventDefault: true });
  assert.deepEqual(resolveFileListKeyAction("PageDown", 2, 25, 10), { nextIndex: 12, preventDefault: true });
  assert.deepEqual(resolveFileListKeyAction("PageDown", 20, 25, 10), { nextIndex: 24, preventDefault: true });
  assert.deepEqual(resolveFileListKeyAction("PageUp", 12, 25, 10), { nextIndex: 2, preventDefault: true });
  assert.deepEqual(resolveFileListKeyAction("PageUp", 3, 25, 10), { nextIndex: 0, preventDefault: true });
  assert.equal(resolveFileListKeyAction("Enter", 0, 5), null);
  assert.equal(resolveFileListKeyAction("Tab", 0, 5), null);

  const componentSrc = readFileSync(new URL("./file-index.tsx", import.meta.url), "utf8");
  // Hidden file input must not trap Tab; chips expose aria-pressed; preview textarea is readOnly and keyboard-scrollable; Escape closes preview.
  assert.match(componentSrc, /tabIndex=\{-1\}[\s\S]*?aria-hidden="true"/);
  assert.match(componentSrc, /aria-pressed=\{active\}/);
  assert.match(componentSrc, /event\.key\s*===\s*"Escape"\s*&&\s*preview\.status\s*!==\s*"idle"/);
  assert.match(componentSrc, /<textarea[\s\S]*?readOnly[\s\S]*?aria-label="纯文本预览内容"/);
  assert.match(componentSrc, /onKeyDown=\{handleSearchKeyDown\}/);
  assert.match(componentSrc, /resolveFileListKeyAction\(event\.key,\s*rowIndex,\s*itemCount\)/);
});

test("long paths and adversarial directory names: unique disambiguation, display formatting, and search accuracy", () => {
  const deepSegments = Array.from({ length: 24 }, (_, k) => `nested-research-segment-${String(k).padStart(2, "0")}`);
  const longPathA = `corpus/branch-alpha/${deepSegments.join("/")}/summary.md`;
  const longPathB = `corpus/branch-beta/${deepSegments.join("/")}/summary.md`;
  const longSingleName = `${"very-long-single-filename-segment-".repeat(6)}report-final.md`;
  const longExtFile = `corpus/odd/sample.${"ext".repeat(40)}`;

  assert.ok(longPathA.length > 600);
  const compactA = formatDisplayPath(longPathA, 96);
  const compactB = formatDisplayPath(longPathB, 96);
  assert.ok(compactA.length <= 96);
  assert.ok(compactA.startsWith("corpus/…/"));
  assert.ok(compactA.endsWith("summary.md"));
  assert.equal(formatDisplayPath("short/path.md", 96), "short/path.md");

  const compactSingle = formatDisplayPath(longSingleName, 64);
  assert.ok(compactSingle.length <= 64);
  assert.ok(compactSingle.endsWith("report-final.md"));

  const index = buildFileIndex([
    { webkitRelativePath: longPathA, name: "summary.md", size: 100 },
    { webkitRelativePath: longPathB, name: "summary.md", size: 200 },
    { webkitRelativePath: longSingleName, name: longSingleName, size: 300 },
    { webkitRelativePath: longExtFile, name: `sample.${"ext".repeat(40)}`, size: 400 },
    // Adversarial directory names & mixed-case duplicate collisions
    { webkitRelativePath: "summary.md", name: "summary.md", size: 10 },
    { webkitRelativePath: `${ROOT_DIR_LABEL}/summary.md`, name: "summary.md", size: 20 },
    { webkitRelativePath: "…/nested-research-segment-23/summary.md", name: "summary.md", size: 30 },
    { webkitRelativePath: "mixed/README.md", name: "README.md", size: 40 },
    { webkitRelativePath: "mixed/README.md", name: "README.md", size: 41 },
    { webkitRelativePath: "mixed/readme.md", name: "readme.md", size: 42 },
    { webkitRelativePath: "mixed/readme.md", name: "readme.md", size: 43 },
  ]);

  const byPath = new Map(index.entries.map((e) => [e.relativePath, e]));
  const entryA = byPath.get(longPathA);
  const entryB = byPath.get(longPathB);
  assert.ok(entryA && entryB);
  assert.notEqual(entryA.disambiguator, entryB.disambiguator);

  // Compact disambiguator keeps distinguishing prefix and leaf folder bounded for badges.
  const badgeA = formatCompactDisambiguator(entryA.disambiguator, 48);
  const badgeB = formatCompactDisambiguator(entryB.disambiguator, 48);
  assert.ok(badgeA.length <= 48);
  assert.ok(badgeB.length <= 48);
  assert.notEqual(badgeA, badgeB);
  assert.match(badgeA, /branch-alpha/);
  assert.match(badgeB, /branch-beta/);

  // All summary.md entries (including root vs literal "根目录" folder and literal "…/" folder) must have unique disambiguators.
  const summaryEntries = index.entries.filter((e) => e.name.toLowerCase() === "summary.md");
  assert.equal(new Set(summaryEntries.map((e) => e.disambiguator)).size, summaryEntries.length);

  // Mixed-case duplicates in the exact same directory must all produce unique disambiguators and IDs.
  const mixedEntries = index.entries.filter((e) => e.dirPath === "mixed");
  assert.equal(mixedEntries.length, 4);
  assert.equal(new Set(mixedEntries.map((e) => e.id)).size, 4);
  assert.equal(new Set(mixedEntries.map((e) => e.disambiguator)).size, 4);

  // Search with repeated tokens deduplicates cleanly and matches deep long paths.
  assert.deepEqual(parseSearchTokens("branch-beta  branch-beta  SUMMARY.MD"), ["branch-beta", "summary.md"]);
  const found = queryFileIndex(index, { query: "branch-beta nested-research-segment-23 summary.md" });
  assert.equal(found.totalMatches, 1);
  assert.equal(found.items[0].relativePath, longPathB);
  assert.ok(compactB.endsWith("summary.md"));
});

test("100k ALL same-name files scale: linear disambiguation, unique labels, fast search, and bounded rendering", () => {
  // Scenario 1: 100k files ALL named summary.md across varied directories
  const varied = generateSameNameSyntheticFileEntries(100_000, {
    rootDir: "same-varied",
    fileName: "summary.md",
    scenario: "varied",
  });
  const t0 = performance.now();
  const variedIndex = buildFileIndex(varied);
  const variedBuildMs = performance.now() - t0;

  assert.equal(variedIndex.totalCount, 100_000);
  assert.equal(variedIndex.sameNameGroupCount, 1);
  assert.equal(variedIndex.entries[0].sameNameCount, 100_000);
  const variedDisambiguators = new Set();
  for (let i = 0; i < variedIndex.entries.length; i++) {
    const d = variedIndex.entries[i].disambiguator;
    assert.ok(d.length > 0);
    variedDisambiguators.add(d);
  }
  assert.equal(variedDisambiguators.size, 100_000);

  // Scenario 2: 100k files ALL named summary.md with deep shared suffix (20 shared layers)
  const deepShared = generateSameNameSyntheticFileEntries(100_000, {
    rootDir: "same-deep",
    fileName: "summary.md",
    scenario: "deep-shared-suffix",
    sharedDepth: 20,
  });
  const t1 = performance.now();
  const deepIndex = buildFileIndex(deepShared);
  const deepBuildMs = performance.now() - t1;

  assert.equal(deepIndex.totalCount, 100_000);
  assert.equal(deepIndex.sameNameGroupCount, 1);
  const deepDisambiguators = new Set();
  for (let i = 0; i < deepIndex.entries.length; i++) {
    deepDisambiguators.add(deepIndex.entries[i].disambiguator);
  }
  assert.equal(deepDisambiguators.size, 100_000);

  // Search and deep pagination stay bounded and fast.
  const s0 = performance.now();
  const matchOne = queryFileIndex(deepIndex, { query: "shard-099999 layer-19 summary.md", typeKey: "md" });
  const searchOneMs = performance.now() - s0;
  assert.equal(matchOne.totalMatches, 1);
  assert.equal(matchOne.items.length, 1);
  assert.match(matchOne.items[0].relativePath, /shard-099999/);

  const s1 = performance.now();
  const lastPage = queryFileIndex(deepIndex, { query: "summary.md", offset: 99_900, limit: DEFAULT_RENDER_LIMIT });
  const searchLastPageMs = performance.now() - s1;
  assert.equal(lastPage.totalMatches, 100_000);
  assert.equal(lastPage.items.length, DEFAULT_RENDER_LIMIT);
  assert.equal(lastPage.page, 999);
  assert.equal(lastPage.hasMore, false);

  assert.ok(variedBuildMs < 3000, `100k same-name varied build took too long: ${variedBuildMs.toFixed(1)}ms`);
  assert.ok(deepBuildMs < 3000, `100k same-name deep-shared build took too long: ${deepBuildMs.toFixed(1)}ms`);
  assert.ok(searchOneMs < 300, `100k same-name narrow search took too long: ${searchOneMs.toFixed(1)}ms`);
  assert.ok(searchLastPageMs < 300, `100k same-name last-page search took too long: ${searchLastPageMs.toFixed(1)}ms`);
});
