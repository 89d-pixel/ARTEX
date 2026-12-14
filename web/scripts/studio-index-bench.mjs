#!/usr/bin/env node
/**
 * Synthetic metadata benchmark for local FileIndex (read-only metadata indexing & search).
 * Validates 100k mixed corpus and 100k ALL-same-name file collision scenarios without real samples.
 *
 * Usage (from web/):
 *   node --import ./scripts/register-alias.mjs scripts/studio-index-bench.mjs
 */

import assert from "node:assert/strict";
import { performance } from "node:perf_hooks";

const {
  DEFAULT_RENDER_LIMIT,
  MAX_RENDER_LIMIT,
  buildFileIndex,
  formatCompactDisambiguator,
  formatDisplayPath,
  generateSameNameSyntheticFileEntries,
  generateSyntheticFileEntries,
  queryFileIndex,
} = await import("@/components/studio/file-index-utils");

const COUNT = Number(process.env.STUDIO_BENCH_COUNT ?? 100_000);
const BUILD_BUDGET_MS = Number(process.env.STUDIO_BENCH_BUILD_BUDGET_MS ?? 3000);
const SEARCH_BUDGET_MS = Number(process.env.STUDIO_BENCH_SEARCH_BUDGET_MS ?? 300);

function mb(bytes) {
  return Number((bytes / 1024 / 1024).toFixed(1));
}

function runScenario({ name, generate, narrowQuery, broadQuery, expectedSameNameGroups }) {
  const genStart = performance.now();
  const inputs = generate();
  const genMs = performance.now() - genStart;

  const heapBefore = process.memoryUsage().heapUsed;
  const buildStart = performance.now();
  const index = buildFileIndex(inputs);
  const buildMs = performance.now() - buildStart;
  const mem = process.memoryUsage();

  // Verify count & disambiguator uniqueness across every colliding same-name group.
  assert.equal(index.totalCount, COUNT, `${name}: totalCount mismatch`);
  if (expectedSameNameGroups !== undefined) {
    assert.equal(index.sameNameGroupCount, expectedSameNameGroups, `${name}: sameNameGroupCount mismatch`);
  }

  const perNameDisambiguators = new Map();
  let collidingEntries = 0;
  let maxPathLen = 0;
  let maxDisambigLen = 0;

  for (let i = 0; i < index.entries.length; i++) {
    const entry = index.entries[i];
    if (entry.relativePath.length > maxPathLen) maxPathLen = entry.relativePath.length;
    if (entry.disambiguator.length > maxDisambigLen) maxDisambigLen = entry.disambiguator.length;
    if (entry.sameNameCount <= 1) continue;
    collidingEntries += 1;
    const key = entry.name.toLowerCase();
    let seen = perNameDisambiguators.get(key);
    if (!seen) {
      seen = new Set();
      perNameDisambiguators.set(key, seen);
    }
    assert.ok(entry.disambiguator.length > 0, `${name}: missing disambiguator at ${entry.relativePath}`);
    assert.ok(!seen.has(entry.disambiguator), `${name}: duplicate disambiguator ${entry.disambiguator}`);
    seen.add(entry.disambiguator);
  }

  // Unfiltered first/last page bounded rendering.
  const page0Start = performance.now();
  const page0 = queryFileIndex(index, { offset: 0, limit: DEFAULT_RENDER_LIMIT });
  const page0Ms = performance.now() - page0Start;
  assert.equal(page0.items.length, Math.min(COUNT, DEFAULT_RENDER_LIMIT));

  const clamped = queryFileIndex(index, { offset: 0, limit: 99_999 });
  assert.equal(clamped.items.length, Math.min(COUNT, MAX_RENDER_LIMIT));

  // Narrow multi-token relative-path search.
  const narrowStart = performance.now();
  const narrowRes = queryFileIndex(index, { query: narrowQuery, typeKey: "md", limit: DEFAULT_RENDER_LIMIT });
  const narrowMs = performance.now() - narrowStart;
  assert.ok(narrowRes.totalMatches >= 1, `${name}: expected narrowQuery "${narrowQuery}" to match`);
  assert.ok(narrowRes.items.length <= DEFAULT_RENDER_LIMIT);

  // Broad search + last-page pagination.
  const broadOffset = Math.max(0, COUNT - DEFAULT_RENDER_LIMIT);
  const broadStart = performance.now();
  const broadRes = queryFileIndex(index, { query: broadQuery, offset: broadOffset, limit: DEFAULT_RENDER_LIMIT });
  const broadMs = performance.now() - broadStart;
  assert.ok(broadRes.totalMatches >= 1, `${name}: expected broadQuery "${broadQuery}" to match`);
  assert.ok(broadRes.items.length <= DEFAULT_RENDER_LIMIT);

  // Display helpers stay bounded on sample entries without altering canonical relativePath.
  const sample = index.entries[0];
  const compactPath = formatDisplayPath(sample.relativePath);
  const compactDisambig = formatCompactDisambiguator(sample.disambiguator);
  assert.ok(compactPath.length <= 96);
  assert.ok(compactDisambig.length <= 48);

  assert.ok(buildMs < BUILD_BUDGET_MS, `${name}: buildMs ${buildMs.toFixed(1)} exceeded budget ${BUILD_BUDGET_MS}ms`);
  assert.ok(
    narrowMs < SEARCH_BUDGET_MS,
    `${name}: narrowMs ${narrowMs.toFixed(1)} exceeded budget ${SEARCH_BUDGET_MS}ms`,
  );
  assert.ok(broadMs < SEARCH_BUDGET_MS, `${name}: broadMs ${broadMs.toFixed(1)} exceeded budget ${SEARCH_BUDGET_MS}ms`);

  return {
    scenario: name,
    count: COUNT,
    collidingEntries,
    sameNameGroups: index.sameNameGroupCount,
    maxPathLen,
    maxDisambigLen,
    genMs: Number(genMs.toFixed(1)),
    buildMs: Number(buildMs.toFixed(1)),
    page0Ms: Number(page0Ms.toFixed(2)),
    narrowMs: Number(narrowMs.toFixed(1)),
    broadLastPageMs: Number(broadMs.toFixed(1)),
    heapDeltaMB: mb(mem.heapUsed - heapBefore),
    rssMB: mb(mem.rss),
  };
}

const scenarios = [
  {
    name: "mixed-100k",
    generate: () => generateSyntheticFileEntries(COUNT, "corpus-100k"),
    narrowQuery: "notes v2 summary.md",
    broadQuery: "corpus-100k",
  },
  {
    name: "same-name-varied-100k",
    generate: () =>
      generateSameNameSyntheticFileEntries(COUNT, {
        rootDir: "same-varied",
        fileName: "summary.md",
        scenario: "varied",
      }),
    narrowQuery: "g99 s99 summary.md",
    broadQuery: "summary.md",
    expectedSameNameGroups: 1,
  },
  {
    name: "same-name-deep-shared-suffix-24-100k",
    generate: () =>
      generateSameNameSyntheticFileEntries(COUNT, {
        rootDir: "same-deep",
        fileName: "summary.md",
        scenario: "deep-shared-suffix",
        sharedDepth: 24,
      }),
    narrowQuery: `shard-${String(COUNT - 1).padStart(6, "0")} layer-23 summary.md`,
    broadQuery: "summary.md",
    expectedSameNameGroups: 1,
  },
  {
    name: "same-name-long-paths-100k",
    generate: () =>
      generateSameNameSyntheticFileEntries(COUNT, {
        rootDir: "same-long",
        fileName: "summary.md",
        scenario: "long-paths",
        sharedDepth: 12,
      }),
    narrowQuery: `experiment-run-${String(COUNT - 1).padStart(6, "0")} summary.md`,
    broadQuery: "summary.md",
    expectedSameNameGroups: 1,
  },
  {
    name: "same-name-duplicate-dirs-100k",
    generate: () =>
      generateSameNameSyntheticFileEntries(COUNT, {
        rootDir: "same-dup",
        fileName: "summary.md",
        scenario: "duplicate-dirs",
        sharedDepth: 20,
      }),
    narrowQuery: "d19 summary.md",
    broadQuery: "docs summary.md",
    expectedSameNameGroups: 1,
  },
];

const results = [];
for (const scenario of scenarios) {
  results.push(runScenario(scenario));
}

console.log(
  JSON.stringify({ count: COUNT, budgetsMs: { build: BUILD_BUDGET_MS, search: SEARCH_BUDGET_MS }, results }, null, 2),
);
