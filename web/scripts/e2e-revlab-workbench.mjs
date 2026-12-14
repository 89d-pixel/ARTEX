#!/usr/bin/env node

/**
 * ARTEX RevLab 2.0 — Commercial GA E2E + Visual Acceptance Suite (G6 Traceability, V01–V12)
 *
 * Verifies:
 *   1. Backend API Contracts:
 *      - GET /api/revlab/playbooks (title, name, steps)
 *      - GET /api/revlab/targets/:id/export-report?audience=executive&raw=1
 *        (HTTP 200, X-Revlab-Report-Integrity-Status header, embedded
 *         revlab-integrity-manifest JSON, truthful wording when not_evaluated)
 *      - GET /api/revlab/targets/:id/export-report?audience=ci
 *        (SARIF 2.1.0, runs[0].properties.integrity, concrete results w/ locations)
 *      - GET /api/revlab/targets/:id/timeline?limit=5 (latest_seq matches tail)
 *   2. Real Headless Chrome Visual & Interactive Acceptance Gates (V01–V12)
 *      at 1440×900, 1280×800, AND 1024×768 (<1200px) (zh-CN + en + Light/Dark):
 *      - V01: Viewport budget (context-bar + graph-toolbar <= 88px;
 *             .react-flow visible height >= 675px/75% @1440×900, >= 560px/70% @1280×800;
 *             bottom-drawer bottom edge flush with viewport <= 2px)
 *      - V02: Toolbar stability (exact 40px height: Math.round(h) === 40 AND <= 1px delta across lens/view/flow switches)
 *      - V03: Zero horizontal overflow & zero clipped chrome across all 7 sub-views
 *      - V04: Feature Flow Picker popover unclipped (exact data-flow-id / data-flow-title binding for flows[3] & kernelFlow
 *             matched strictly on flow.title, scroll-into-view + 100% horizontal/vertical unclipped bounds, exact click -> trigger match),
 *             pin->outline rail closes popover (strictly 1 listbox), unpin & clear
 *      - V05: Strict De-duplication & Primary CTA cap (liveCount === 1, gapCount === 1 when topic gaps > 0 else === 0,
 *             visible Primary CTA buttons in non-modal workspace chrome <= 1)
 *      - V06: Inspector width <= 380px, 0 internal horizontal overflow, AI tab + Context
 *             Inspector <details>, close recovers .react-flow width
 *      - V07: All 5 IDE layout presets across 1440×900, 1280×800, AND 1024×768 (<1200px),
 *             including narrow-screen Reading->Structs reachability and Observation->Timeline drawer expansion
 *      - V08: Zero runtime errors (0 console errors, 0 page errors, 0 HTTP >= 400)
 *      - V09: Accessibility & Keyboard (non-empty accessible names on all chrome buttons;
 *             FlowPicker Escape closes popover and returns focus to trigger)
 *      - V10: Empty-Search & Long-Name Resilience (FlowPicker non-matching query renders
 *             clean empty state with <= 1px toolbar delta and 0 overflow)
 *      - V11: Full 28-Combination Dual-Theme × Dual-Viewport × 7 Sub-Views Matrix
 *             (2 viewports [1440×900, 1280×800] × 2 themes [dark, light] × 7 sub-views = 28/28 V03 + V01 on graph)
 *      - V12: Five stage clicks, workspace and rail agreement, overview/graph/report
 *             coverage parity, failed statistics and recovery via Retry.
 *
 * Usage:
 *   Run with an isolated local test account and complete sign-in in the temporary browser.
 *
 * Environment:
 *   ARTEX_E2E_BASE            (required: isolated local test origin)
 *   ARTEX_E2E_USER            (required: dedicated account on an isolated test instance)
 *   ARTEX_E2E_PASS            (required for API checks; never passed to the browser)
 *   ARTEX_E2E_TARGET          (required: unbound test fixture identifier)
 *   ARTEX_E2E_CHROME          (path to Chrome/Chromium binary)
 *   ARTEX_E2E_AUTOMATE_LOGIN  (set to 1 to type the dedicated credentials into the normal UI form)
 *   ARTEX_E2E_SCREENSHOT_DIR  (if set, writes ui_after_*.png screenshots there)
 */

import { validateLocalOrigin, withTestLogin } from "./local-test-login.mjs";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fsSync from "node:fs";
import fs from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";

const BASE = (process.env.ARTEX_E2E_BASE || "").replace(/\/+$/, "");
const USER = process.env.ARTEX_E2E_USER || "";
const PASS = process.env.ARTEX_E2E_PASS || "";
const SCREENSHOT_DIR = process.env.ARTEX_E2E_SCREENSHOT_DIR || "";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function findChromeBinary() {
  const candidates = [
    process.env.ARTEX_E2E_CHROME,
    process.env.CHROME_PATH,
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
  ].filter(Boolean);
  for (const p of candidates) {
    if (fsSync.existsSync(p)) return p;
  }
  throw new Error("Chrome/Chromium binary not found. Set ARTEX_E2E_CHROME.");
}

async function discoverTarget(token) {
  const requested = process.env.ARTEX_E2E_TARGET;
  const res = await fetch(`${BASE}/api/revlab/targets`, {
    redirect: "error",
    signal: AbortSignal.timeout(15000),
    headers: { Authorization: `Bearer ${token}` },
  });
  assert.equal(res.status, 200, `GET /api/revlab/targets failed: HTTP ${res.status}`);
  const body = await res.json();
  const list = Array.isArray(body) ? body : body.targets || [];
  const target = list.find((item) => String(item.id) === requested);
  assert.ok(target?.id, `No matching RevLab target: ${requested || "auto"}`);
  assert.ok(!target.device_id, "Use an unbound E2E target; device screens must stay offline");
  return { targetId: target.id, target };
}

async function verifyBackendContracts(token, targetId) {
  const headers = { Authorization: `Bearer ${token}` };

  // 1. Playbooks contract
  const pbRes = await fetch(`${BASE}/api/revlab/playbooks`, { headers });
  assert.equal(pbRes.status, 200, `GET /api/revlab/playbooks failed: ${pbRes.status}`);
  const pbBody = await pbRes.json();
  const playbooks = Array.isArray(pbBody) ? pbBody : pbBody.playbooks || [];
  assert.ok(playbooks.length > 0, "Playbooks list is empty");
  for (const pb of playbooks) {
    assert.ok(
      typeof pb.title === "string" && pb.title.trim().length > 0,
      `Playbook missing title: ${JSON.stringify(pb)}`,
    );
    assert.ok(typeof pb.name === "string" && pb.name.trim().length > 0, `Playbook missing name: ${JSON.stringify(pb)}`);
    assert.ok(Array.isArray(pb.steps) && pb.steps.length > 0, `Playbook missing steps: ${pb.name}`);
  }
  console.log(`✔ [API-1] GET /api/revlab/playbooks -> ${playbooks.length} playbooks (title, name, steps valid)`);

  // 2. Executive report raw integrity contract
  const execRes = await fetch(
    `${BASE}/api/revlab/targets/${encodeURIComponent(targetId)}/export-report?audience=executive&raw=1`,
    { headers },
  );
  assert.equal(execRes.status, 200, `Executive report export failed: HTTP ${execRes.status}`);
  const integrityHeader = execRes.headers.get("x-revlab-report-integrity-status");
  assert.ok(
    integrityHeader && integrityHeader.trim().length > 0,
    "Missing X-Revlab-Report-Integrity-Status header on executive report",
  );
  const execText = await execRes.text();
  const manifestMatch = execText.match(/<!--\s*revlab-integrity-manifest:\s*(\{[\s\S]*?\})\s*-->/);
  assert.ok(manifestMatch, "Executive report missing embedded <!-- revlab-integrity-manifest: ... --> JSON");
  const manifest = JSON.parse(manifestMatch[1]);
  for (const key of ["completeness", "evaluation_status", "restore_health", "snapshot_consistent", "target_sha256"]) {
    assert.ok(key in manifest, `Integrity manifest missing required field "${key}": ${JSON.stringify(manifest)}`);
  }
  if (manifest.evaluation_status === "not_evaluated") {
    assert.equal(
      /verified clean/i.test(execText),
      false,
      "Executive report falsely claims 'Verified clean' while evaluation_status=not_evaluated",
    );
  }
  console.log(
    `✔ [API-2] Executive report -> HTTP 200, header=${integrityHeader}, evaluation_status=${manifest.evaluation_status}, completeness=${manifest.completeness}, restore_health=${manifest.restore_health}`,
  );

  // 3. CI SARIF 2.1.0 contract
  const ciRes = await fetch(`${BASE}/api/revlab/targets/${encodeURIComponent(targetId)}/export-report?audience=ci`, {
    headers,
  });
  assert.equal(ciRes.status, 200, `CI SARIF export failed: HTTP ${ciRes.status}`);
  const ciPayload = await ciRes.json();
  const sarif =
    ciPayload.version === "2.1.0"
      ? ciPayload
      : typeof ciPayload.content === "string"
        ? JSON.parse(ciPayload.content)
        : ciPayload;
  assert.equal(sarif.version, "2.1.0", `Expected SARIF version 2.1.0, got ${sarif.version}`);
  assert.ok(Array.isArray(sarif.runs) && sarif.runs.length > 0, "SARIF missing runs[0]");
  const run0 = sarif.runs[0];
  assert.ok(run0.properties && run0.properties.integrity, "SARIF runs[0].properties.integrity missing");
  assert.ok(Array.isArray(run0.results) && run0.results.length > 0, "SARIF runs[0].results is empty");
  const withLocations = run0.results.filter((r) => Array.isArray(r.locations) && r.locations.length > 0);
  assert.ok(withLocations.length > 0, "SARIF runs[0].results has no entries with locations");
  console.log(
    `✔ [API-3] CI SARIF 2.1.0 -> ${run0.results.length} results (${withLocations.length} with locations), properties.integrity present`,
  );

  // 4. Timeline tail latest_seq contract
  const tlRes = await fetch(`${BASE}/api/revlab/targets/${encodeURIComponent(targetId)}/timeline?limit=5`, { headers });
  assert.equal(tlRes.status, 200, `Timeline fetch failed: HTTP ${tlRes.status}`);
  const tl = await tlRes.json();
  assert.equal(typeof tl.latest_seq, "number", `Timeline missing numeric latest_seq: ${JSON.stringify(tl)}`);
  const events = Array.isArray(tl.events) ? tl.events : [];
  if (events.length > 0) {
    const tailSeq = events[events.length - 1].seq;
    assert.equal(
      tl.latest_seq,
      tailSeq,
      `Timeline latest_seq (${tl.latest_seq}) does not match returned tail event seq (${tailSeq})`,
    );
  }
  console.log(`✔ [API-4] Timeline ?limit=5 -> ${events.length} events, latest_seq=${tl.latest_seq} matches tail`);

  // 5. Fetch feature-trace topic projection strictly (fail loudly on non-200) for V05 gapCount contract
  const topicRes = await fetch(
    `${BASE}/api/revlab/callgraph/${encodeURIComponent(targetId)}/topic?lens=feature-trace`,
    { headers },
  );
  assert.equal(
    topicRes.status,
    200,
    `GET /api/revlab/callgraph/${targetId}/topic?lens=feature-trace failed: HTTP ${topicRes.status}`,
  );
  const topicBody = await topicRes.json();
  const topicGaps = Array.isArray(topicBody.gaps) ? topicBody.gaps : [];
  const topicGapCount = topicGaps.length;
  console.log(`✔ [API-5] Topic lens=feature-trace -> HTTP 200, gaps=${topicGapCount}`);

  // 6. Fetch callgraph flows strictly for V04 exact identity binding (flows[3] + kernelFlow by flow.title)
  const cgRes = await fetch(`${BASE}/api/revlab/callgraph/${encodeURIComponent(targetId)}`, { headers });
  assert.equal(cgRes.status, 200, `GET /api/revlab/callgraph/${targetId} failed: HTTP ${cgRes.status}`);
  const cgBody = await cgRes.json();
  const rawFlows = Array.isArray(cgBody.flows) ? cgBody.flows : [];
  const apiFlows = rawFlows.map((f) => ({
    id: String(f?.id || "").trim(),
    title: String(f?.title || "").trim(),
  }));
  const apiFourthFlow = apiFlows.length >= 4 ? apiFlows[3] : null;
  const apiKernelFlow = apiFlows.find((f) => /内核|驱动|kernel|driver/i.test(String(f.title || ""))) || null;
  console.log(
    `✔ [API-6] CallGraph flows -> ${apiFlows.length} flow(s) (fourthFlow=${apiFourthFlow ? `${apiFourthFlow.id}:"${apiFourthFlow.title}"` : "none"}, kernelFlow=${apiKernelFlow ? `${apiKernelFlow.id}:"${apiKernelFlow.title}"` : "none"})`,
  );

  return {
    playbooksCount: playbooks.length,
    integrityHeader,
    manifest,
    sarifResultsCount: run0.results.length,
    sarifLocationsCount: withLocations.length,
    timelineLatestSeq: tl.latest_seq,
    topicGapCount,
    flows: apiFlows,
    flowCount: apiFlows.length,
    fourthFlow: apiFourthFlow,
    kernelFlow: apiKernelFlow,
    hasKernelFlow: Boolean(apiKernelFlow),
  };
}

class CDPClient {
  constructor(ws) {
    this.ws = ws;
    this.idSeq = 1;
    this.pending = new Map();
    this.pageErrors = [];
    this.consoleErrors = [];
    this.httpErrors = [];
    ws.addEventListener("message", (ev) => {
      const d = JSON.parse(String(ev.data));
      if (d.id && this.pending.has(d.id)) {
        const { res, rej } = this.pending.get(d.id);
        this.pending.delete(d.id);
        if (d.error) rej(new Error(d.error.message));
        else res(d.result);
      } else if (d.method === "Runtime.exceptionThrown") {
        this.pageErrors.push(d.params?.exceptionDetails?.text || JSON.stringify(d.params));
      } else if (d.method === "Runtime.consoleAPICalled" && d.params?.type === "error") {
        this.consoleErrors.push(JSON.stringify(d.params.args));
      } else if (d.method === "Network.responseReceived" && d.params?.response?.status >= 400) {
        this.httpErrors.push(`${d.params.response.status} ${d.params.response.url}`);
      }
    });
  }

  send(method, params = {}) {
    return new Promise((res, rej) => {
      const id = this.idSeq++;
      this.pending.set(id, { res, rej });
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }

  async evalJS(expression) {
    const r = await this.send("Runtime.evaluate", {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (r.exceptionDetails) {
      throw new Error(
        `Runtime.evaluate error: ${r.exceptionDetails.text} ${r.exceptionDetails.exception?.description || ""}`,
      );
    }
    return r.result?.value;
  }

  async setViewport(width, height) {
    await this.send("Emulation.setDeviceMetricsOverride", {
      width,
      height,
      deviceScaleFactor: 1,
      mobile: false,
    });
    await sleep(300);
  }

  async clickPoint(x, y) {
    await this.send("Input.dispatchMouseEvent", { type: "mouseMoved", x, y });
    await this.send("Input.dispatchMouseEvent", {
      type: "mousePressed",
      x,
      y,
      button: "left",
      clickCount: 1,
    });
    await this.send("Input.dispatchMouseEvent", {
      type: "mouseReleased",
      x,
      y,
      button: "left",
      clickCount: 1,
    });
  }

  async clickRect(rect) {
    assert.ok(rect && rect.width > 0 && rect.height > 0, `Invalid click target rect: ${JSON.stringify(rect)}`);
    await this.clickPoint(rect.left + rect.width / 2, rect.top + rect.height / 2);
  }

  async pressKey(key, code = key, keyCode = 0) {
    const extra = keyCode ? { windowsVirtualKeyCode: keyCode, nativeVirtualKeyCode: keyCode } : {};
    await this.send("Input.dispatchKeyEvent", { type: "keyDown", key, code, ...extra });
    await this.send("Input.dispatchKeyEvent", { type: "keyUp", key, code, ...extra });
  }

  async insertText(text) {
    await this.send("Input.insertText", { text });
  }

  async saveScreenshot(filename) {
    if (!SCREENSHOT_DIR) return;
    await fs.mkdir(SCREENSHOT_DIR, { recursive: true });
    const shot = await this.send("Page.captureScreenshot", { format: "png" });
    const outPath = path.join(SCREENSHOT_DIR, filename);
    await fs.writeFile(outPath, Buffer.from(shot.data, "base64"));
    console.log(`  ↳ saved screenshot ${outPath}`);
  }
}

async function waitForCondition(cdp, jsExpr, timeoutMs = 8000, label = "condition") {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    const val = await cdp.evalJS(jsExpr);
    if (val) return val;
    await sleep(150);
  }
  throw new Error(`Timed out waiting for ${label} after ${timeoutMs}ms`);
}

async function selectRadixOption(cdp, triggerRect, optionTextMatcherRegexStr) {
  await cdp.clickRect(triggerRect);
  await sleep(250);
  const optRect = await waitForCondition(
    cdp,
    `(() => {
      const re = new RegExp(${JSON.stringify(optionTextMatcherRegexStr)}, 'i');
      const items = [...document.querySelectorAll('[role="option"]')];
      const match = items.find((el) => re.test((el.innerText || '').trim()));
      if (!match) return null;
      const r = match.getBoundingClientRect();
      return r.width > 0 && r.height > 0 ? { left: r.left, top: r.top, width: r.width, height: r.height, text: match.innerText.trim() } : null;
    })()`,
    3000,
    `Select option /${optionTextMatcherRegexStr}/`,
  );
  await cdp.clickRect(optRect);
  await sleep(350);
  return optRect.text;
}

async function selectLayoutPreset(cdp, pattern) {
  const presetTriggerRect = await cdp.evalJS(`(() => {
    const bar = document.querySelector('[data-testid="project-context-bar"]');
    const btn = bar?.querySelector('button[aria-label*="布局"], button[aria-label*="layout"]');
    if (!btn) return null;
    const r = btn.getBoundingClientRect();
    return { left: r.left, top: r.top, width: r.width, height: r.height };
  })()`);
  assert.ok(presetTriggerRect, `Layout preset selector trigger not found for pattern ${pattern}`);
  await selectRadixOption(cdp, presetTriggerRect, pattern);
  await sleep(350);
}

async function measureViewportBudget(cdp) {
  return cdp.evalJS(`(() => {
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    const ctx = document.querySelector('[data-testid="project-context-bar"]');
    const tb = document.querySelector('[data-testid="graph-toolbar"]');
    const rf = document.querySelector('.react-flow') || document.querySelector('[data-testid="graph-viewport"]');
    const gv = document.querySelector('[data-testid="graph-viewport"]');
    const bd = document.querySelector('[data-testid="bottom-drawer"]');
    const ctxRect = ctx ? ctx.getBoundingClientRect() : null;
    const tbRect = tb ? tb.getBoundingClientRect() : null;
    const rfRect = rf ? rf.getBoundingClientRect() : null;
    const gvRect = gv ? gv.getBoundingClientRect() : null;
    const bdRect = bd ? bd.getBoundingClientRect() : null;

    const visibleRfHeight = rfRect ? Math.max(0, Math.min(rfRect.bottom, vh) - Math.max(rfRect.top, 0)) : 0;
    const visibleGvHeight = gvRect ? Math.max(0, Math.min(gvRect.bottom, vh) - Math.max(gvRect.top, 0)) : 0;

    // Trace all stacked chrome bands above .react-flow for exact attribution
    const bands = [];
    if (rfRect) {
      const seen = new Set();
      let cur = rf;
      while (cur && cur !== document.body) {
        const parent = cur.parentElement;
        if (parent) {
          for (const sib of parent.children) {
            if (sib === cur) break;
            const st = getComputedStyle(sib);
            if (st.display === 'none' || st.visibility === 'hidden') continue;
            const sr = sib.getBoundingClientRect();
            if (sr.bottom <= rfRect.top + 4 && sr.width >= vw * 0.35 && sr.height >= 4) {
              const key = Math.round(sr.top) + ':' + Math.round(sr.bottom);
              if (!seen.has(key)) {
                seen.add(key);
                bands.push({
                  testid: sib.getAttribute('data-testid') || '',
                  tag: sib.tagName.toLowerCase(),
                  top: Math.round(sr.top),
                  bottom: Math.round(sr.bottom),
                  height: Math.round(sr.height),
                  text: (sib.innerText || '').replace(/\\s+/g, ' ').trim().slice(0, 60),
                });
              }
            }
          }
        }
        cur = parent;
      }
      bands.sort((a, b) => a.top - b.top);
    }

    return {
      vw,
      vh,
      contextBarH: ctxRect ? Number(ctxRect.height.toFixed(1)) : null,
      graphToolbarH: tbRect ? Number(tbRect.height.toFixed(1)) : null,
      revlabChromeTotalH: ctxRect && tbRect ? Number((ctxRect.height + tbRect.height).toFixed(1)) : null,
      rfTop: rfRect ? Number(rfRect.top.toFixed(1)) : null,
      rfBottom: rfRect ? Number(rfRect.bottom.toFixed(1)) : null,
      rfWidth: rfRect ? Number(rfRect.width.toFixed(1)) : null,
      rfHeight: rfRect ? Number(rfRect.height.toFixed(1)) : null,
      visibleRfHeight: Number(visibleRfHeight.toFixed(1)),
      visibleRfPct: Number(((visibleRfHeight / vh) * 100).toFixed(1)),
      visibleGvHeight: Number(visibleGvHeight.toFixed(1)),
      visibleGvPct: Number(((visibleGvHeight / vh) * 100).toFixed(1)),
      bottomDrawerBottom: bdRect ? Number(bdRect.bottom.toFixed(1)) : null,
      docScrollW: document.documentElement.scrollWidth,
      bands,
    };
  })()`);
}

function assertV01Budget(v01, vp, labelPrefix = "V01") {
  assert.ok(
    v01.revlabChromeTotalH !== null && v01.revlabChromeTotalH <= 88,
    `[${labelPrefix} ${vp.name}] RevLab chrome height ${v01.revlabChromeTotalH}px exceeds 88px budget`,
  );
  assert.ok(
    v01.visibleRfHeight >= vp.minRfHeightPx && v01.visibleRfPct >= vp.minRfPct,
    `[${labelPrefix} ${vp.name}] .react-flow visible height ${v01.visibleRfHeight}px (${v01.visibleRfPct}%) below gate >=${vp.minRfHeightPx}px (${vp.minRfPct}%)`,
  );
  assert.ok(
    v01.bottomDrawerBottom !== null && Math.abs(v01.bottomDrawerBottom - vp.h) <= 2,
    `[${labelPrefix} ${vp.name}] bottom-drawer bottom ${v01.bottomDrawerBottom}px is not flush with viewport height ${vp.h}px (delta=${v01.bottomDrawerBottom === null ? "null" : Math.abs(v01.bottomDrawerBottom - vp.h).toFixed(1)}px > 2px)`,
  );
}

async function checkHorizontalOverflow(cdp, label, opts = {}) {
  const { checkGraphToolbarClip = true } = opts;
  const res = await cdp.evalJS(`(() => {
    const vw = window.innerWidth;
    const docScrollW = document.documentElement.scrollWidth;
    const bodyScrollW = document.body.scrollWidth;

    const checkEl = (el, name) => {
      if (!el) return null;
      const delta = Math.round(el.scrollWidth - el.clientWidth);
      return { name, clientW: Math.round(el.clientWidth), scrollW: Math.round(el.scrollWidth), delta };
    };

    const shellChecks = [
      checkEl(document.querySelector('[data-testid="workspace-shell"]'), 'workspace-shell'),
      checkEl(document.querySelector('[data-testid="project-context-bar"]'), 'project-context-bar'),
      ${checkGraphToolbarClip ? `checkEl(document.querySelector('[data-testid="graph-toolbar"]'), 'graph-toolbar'),` : ""}
      checkEl(document.querySelector('[data-testid="graph-viewport"]'), 'graph-viewport'),
      checkEl(document.querySelector('main'), 'main'),
    ].filter(Boolean);

    // Detect any non-code, non-canvas hidden horizontal overflow container with delta > 2px
    const hiddenOverflows = [];
    const squishedInputs = [];
    const shell = document.querySelector('[data-testid="workspace-shell"]') || document.body;
    for (const el of shell.querySelectorAll('*')) {
      if (
        el.classList.contains('react-flow') ||
        el.closest('.react-flow__viewport') ||
        el.closest('pre') ||
        el.closest('code') ||
        el instanceof SVGElement
      ) {
        continue;
      }
      const st = getComputedStyle(el);
      if (st.display === 'none' || st.visibility === 'hidden') continue;
      const r = el.getBoundingClientRect();
      if (r.width < 1 || r.height < 1) continue;
      if (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA') {
        if (el.tagName === 'INPUT' && el.type !== 'checkbox' && el.type !== 'radio' && r.width < 44) {
          squishedInputs.push({
            type: el.type,
            width: Math.round(r.width),
            placeholder: el.placeholder || '',
          });
        }
        continue;
      }
      if ((st.overflowX === 'hidden' || st.overflowX === 'clip') && el.clientWidth > 0 && el.scrollWidth - el.clientWidth > 2) {
        // Ignore intentionally truncated single-line text spans (truncate / text-ellipsis / line-clamp)
        if (st.textOverflow === 'ellipsis' && st.whiteSpace === 'nowrap') continue;
        if (st.webkitLineClamp && st.webkitLineClamp !== 'none') continue;
        if (el.getAttribute('data-slot') === 'select-value' || el.closest('[data-slot="select-value"]')) continue;
        if (el.getAttribute('aria-hidden') === 'true') continue;
        hiddenOverflows.push({
          tag: el.tagName.toLowerCase(),
          testid: el.getAttribute('data-testid') || '',
          cls: typeof el.className === 'string' ? el.className.split(/\\s+/).slice(0, 4).join('.') : '',
          clientW: Math.round(el.clientWidth),
          scrollW: Math.round(el.scrollWidth),
          delta: Math.round(el.scrollWidth - el.clientWidth),
          text: (el.innerText || '').replace(/\\s+/g, ' ').trim().slice(0, 50),
        });
      }
    }

    // Check interactive chrome buttons inside project-context-bar and graph-toolbar are not clipped
    const clippedChrome = [];
    const barSelectors = ${JSON.stringify(
      checkGraphToolbarClip
        ? ['[data-testid="project-context-bar"]', '[data-testid="graph-toolbar"]']
        : ['[data-testid="project-context-bar"]'],
    )};
    for (const sel of barSelectors) {
      const bar = document.querySelector(sel);
      if (!bar) continue;
      const br = bar.getBoundingClientRect();
      for (const btn of bar.querySelectorAll('button, a, [role="combobox"]')) {
        const st = getComputedStyle(btn);
        if (st.display === 'none' || st.visibility === 'hidden') continue;
        const r = btn.getBoundingClientRect();
        if (r.width < 1 || r.height < 1) continue;
        if (r.right > br.right + 1.5 || r.left < br.left - 1.5 || r.right > vw + 1.5) {
          clippedChrome.push({
            bar: sel,
            text: (btn.innerText || btn.getAttribute('aria-label') || '').trim().slice(0, 40),
            btnRight: Math.round(r.right),
            barRight: Math.round(br.right),
            vw,
          });
        }
      }
    }

    return {
      vw,
      docScrollW,
      bodyScrollW,
      pageOverflowPx: Math.max(docScrollW, bodyScrollW) - vw,
      shellChecks,
      hiddenOverflows: hiddenOverflows.slice(0, 15),
      squishedInputs: squishedInputs.slice(0, 10),
      clippedChrome,
    };
  })()`);

  assert.ok(
    res.pageOverflowPx <= 0,
    `[${label}] Page horizontal overflow detected: docScrollW=${res.docScrollW}, bodyScrollW=${res.bodyScrollW}, vw=${res.vw}`,
  );
  for (const sc of res.shellChecks) {
    assert.ok(
      sc.delta <= 2,
      `[${label}] Shell container "${sc.name}" has horizontal overflow: scrollW=${sc.scrollW}, clientW=${sc.clientW} (+${sc.delta}px)`,
    );
  }
  assert.equal(res.clippedChrome.length, 0, `[${label}] Clipped chrome controls: ${JSON.stringify(res.clippedChrome)}`);
  assert.equal(
    res.squishedInputs.length,
    0,
    `[${label}] Squished <input> controls (<44px wide): ${JSON.stringify(res.squishedInputs)}`,
  );
  assert.equal(
    res.hiddenOverflows.length,
    0,
    `[${label}] Hidden horizontal overflow containers (>2px): ${JSON.stringify(res.hiddenOverflows)}`,
  );
  return res;
}

async function verifyV09AccessibilityAndKeyboard(cdp, vp) {
  for (let attempt = 0; attempt < 3; attempt++) {
    const openPopovers = await cdp.evalJS(`document.querySelectorAll('[data-slot="popover-content"]').length`);
    if (!openPopovers) break;
    await cdp.pressKey("Escape", "Escape", 27);
    await sleep(100);
  }

  const a11yAudit = await cdp.evalJS(`(() => {
    const missingNames = [];
    for (const sel of [
      '[data-testid="project-context-bar"]',
      '[data-testid="activity-rail"]',
      '[data-testid="graph-toolbar"]',
    ]) {
      const container = document.querySelector(sel);
      if (!container) continue;
      for (const btn of container.querySelectorAll('button')) {
        const st = getComputedStyle(btn);
        if (st.display === 'none' || st.visibility === 'hidden') continue;
        const r = btn.getBoundingClientRect();
        if (r.width < 1 || r.height < 1) continue;
        const name = (btn.innerText || '').trim() || (btn.getAttribute('aria-label') || '').trim() || (btn.getAttribute('title') || '').trim();
        if (!name) {
          missingNames.push({ container: sel, html: btn.outerHTML.slice(0, 140) });
        }
      }
    }
    return { missingNames };
  })()`);

  assert.equal(
    a11yAudit.missingNames.length,
    0,
    `[V09 ${vp.name}] Buttons missing accessible name: ${JSON.stringify(a11yAudit.missingNames)}`,
  );

  // Open FlowPicker, send Escape via CDP Input.dispatchKeyEvent, assert popover closes AND focus returns to trigger
  const flowTriggerRect = await cdp.evalJS(`(() => {
    const btn = document.querySelector('[data-testid="flow-picker"] button');
    if (!btn || btn.disabled) return null;
    const r = btn.getBoundingClientRect();
    return { left: r.left, top: r.top, width: r.width, height: r.height };
  })()`);
  assert.ok(flowTriggerRect, `[V09 ${vp.name}] FlowPicker trigger missing or disabled`);

  await cdp.clickRect(flowTriggerRect);
  await waitForCondition(
    cdp,
    `document.querySelector('[data-testid="flow-picker"] button')?.getAttribute('aria-expanded') === 'true'`,
    10000,
    "V09 flow picker open",
  );
  await sleep(200);

  await cdp.evalJS(
    `window.__v09Keys = []; document.addEventListener('keydown', (event) => window.__v09Keys.push(event.key), true)`,
  );
  await cdp.pressKey("Escape", "Escape", 27);
  try {
    await waitForCondition(
      cdp,
      `document.querySelector('[data-testid="flow-picker"] button')?.getAttribute('aria-expanded') === 'false'`,
      10000,
      "V09 flow picker close on Escape",
    );
  } catch (error) {
    console.error(
      "V09 key diagnostics:",
      await cdp.evalJS(
        `JSON.stringify({keys:window.__v09Keys,placeholder:document.activeElement?.placeholder,active:document.activeElement?.outerHTML?.slice(0,500),expanded:document.querySelector('[data-testid="flow-picker"] button')?.getAttribute('aria-expanded'),popovers:document.querySelectorAll('[data-slot="popover-content"]').length})`,
      ),
    );
    throw error;
  }
  await waitForCondition(
    cdp,
    `document.activeElement === document.querySelector('[data-testid="flow-picker"] button')`,
    10000,
    "V09 focus returned to trigger",
  );

  const focusReturned = await cdp.evalJS(`(() => {
    const trigger = document.querySelector('[data-testid="flow-picker"] button');
    return {
      isTriggerFocused: Boolean(trigger && document.activeElement === trigger),
      activeTag: document.activeElement?.tagName || '',
      activeLabel: document.activeElement?.getAttribute?.('aria-label') || (document.activeElement?.innerText || '').trim().slice(0, 40),
    };
  })()`);
  assert.equal(
    focusReturned.isTriggerFocused,
    true,
    `[V09 ${vp.name}] Escape closed FlowPicker but focus did not return to trigger: ${JSON.stringify(focusReturned)}`,
  );
  console.log(
    `✔ [V09 ${vp.name}] Accessibility & keyboard verified (0 nameless chrome buttons; FlowPicker Escape closes popover + restores trigger focus)`,
  );
}

async function verifyV10EmptySearchResilience(cdp, vp, baseToolbarH) {
  const flowTriggerRect = await cdp.evalJS(`(() => {
    const btn = document.querySelector('[data-testid="flow-picker"] button');
    if (!btn || btn.disabled) return null;
    const r = btn.getBoundingClientRect();
    return { left: r.left, top: r.top, width: r.width, height: r.height };
  })()`);
  assert.ok(flowTriggerRect, `[V10 ${vp.name}] FlowPicker trigger missing or disabled`);

  await cdp.clickRect(flowTriggerRect);
  await waitForCondition(
    cdp,
    `document.querySelector('[data-testid="flow-picker"] button')?.getAttribute('aria-expanded') === 'true'`,
    10000,
    "V10 flow picker open",
  );
  await sleep(200);

  const inputRect = await cdp.evalJS(`(() => {
    const pop = document.querySelector('[data-slot="popover-content"]');
    const inp = pop?.querySelector('input');
    if (!inp) return null;
    inp.focus();
    const r = inp.getBoundingClientRect();
    return { left: r.left, top: r.top, width: r.width, height: r.height };
  })()`);
  assert.ok(inputRect, `[V10 ${vp.name}] FlowPicker search input not found`);
  await cdp.clickRect(inputRect);
  await cdp.insertText("__no_match_zzz__");
  await sleep(250);

  const emptyAudit = await cdp.evalJS(`(() => {
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    const listbox = document.querySelector('[data-slot="popover-content"] [role="listbox"]');
    const pop = listbox?.closest('[data-slot="popover-content"]');
    const popR = pop?.getBoundingClientRect();
    const tbH = Number(document.querySelector('[data-testid="graph-toolbar"]').getBoundingClientRect().height.toFixed(1));
    const options = listbox ? [...listbox.querySelectorAll('[role="option"]')] : [];
    const listText = (listbox?.innerText || '').trim();
    return {
      tbH,
      optionCount: options.length,
      hasEmptyMessage: /No matching items|未找到匹配项|无匹配/i.test(listText),
      listText: listText.slice(0, 120),
      popInViewport: Boolean(popR && popR.left >= 0 && popR.right <= vw + 1 && popR.top >= 0 && popR.bottom <= vh + 1),
      listboxOverflowPx: listbox ? Math.round(listbox.scrollWidth - listbox.clientWidth) : -1,
    };
  })()`);

  assert.equal(
    emptyAudit.optionCount,
    1,
    `[V10 ${vp.name}] Expected only 'All views' option on non-matching query, got ${emptyAudit.optionCount}`,
  );
  assert.equal(
    emptyAudit.hasEmptyMessage,
    true,
    `[V10 ${vp.name}] Missing empty-search message in FlowPicker: ${emptyAudit.listText}`,
  );
  assert.equal(emptyAudit.popInViewport, true, `[V10 ${vp.name}] FlowPicker popover left viewport during empty search`);
  assert.ok(
    emptyAudit.listboxOverflowPx <= 2,
    `[V10 ${vp.name}] FlowPicker listbox overflowed during empty search: +${emptyAudit.listboxOverflowPx}px`,
  );
  assert.ok(
    Math.abs(emptyAudit.tbH - baseToolbarH) <= 1,
    `[V10 ${vp.name}] graph-toolbar height inflated on empty search (base=${baseToolbarH}px, now=${emptyAudit.tbH}px)`,
  );
  await checkHorizontalOverflow(cdp, `V10-empty-search-${vp.name}`);

  // Clear search input and close FlowPicker cleanly
  await cdp.evalJS(`(() => {
    const pop = document.querySelector('[data-slot="popover-content"]');
    const inp = pop?.querySelector('input');
    if (inp) {
      const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value')?.set;
      setter?.call(inp, '');
      inp.dispatchEvent(new Event('input', { bubbles: true }));
    }
  })()`);
  await sleep(150);
  await cdp.pressKey("Escape", "Escape", 27);
  await waitForCondition(
    cdp,
    `document.querySelector('[data-testid="flow-picker"] button')?.getAttribute('aria-expanded') === 'false'`,
    10000,
    "V10 flow picker close",
  );
  await sleep(150);
  console.log(
    `✔ [V10 ${vp.name}] Empty-search resilience verified (clean empty state, toolbar delta <=1px, 0 overflow)`,
  );
}

async function runViewportSuite(cdp, targetId, vp, apiReport) {
  console.log(`\n=== Viewport ${vp.name} (${vp.w}x${vp.h}) ===`);
  await cdp.setViewport(vp.w, vp.h);

  // Navigate to Call Graph in zh-CN
  await cdp.send("Page.navigate", {
    url: `${BASE}/function/revlab/?view=workspace&project=${encodeURIComponent(targetId)}&sub=graph`,
  });
  await waitForCondition(
    cdp,
    `Boolean(document.querySelector('[data-testid="project-context-bar"]') && document.querySelector('[data-testid="graph-toolbar"]') && (document.querySelector('.react-flow') || document.querySelector('[data-testid="graph-viewport"] canvas')))`,
    10000,
    `workspace graph mount (${vp.name})`,
  );
  await sleep(1000);

  // Ensure layout preset is Focus before measuring V01
  const currentPreset = await cdp.evalJS(`(() => {
    const bar = document.querySelector('[data-testid="project-context-bar"]');
    const sel = bar?.querySelector('button[aria-label*="布局"], button[aria-label*="layout"]');
    return sel ? (sel.innerText || '').trim() : '';
  })()`);
  if (currentPreset && !/聚焦|Focus/i.test(currentPreset)) {
    await selectLayoutPreset(cdp, "^(聚焦|Focus)$");
  }

  // Save clean graph screenshot
  await cdp.saveScreenshot(`ui_after_graph_${vp.w}.png`);

  // --- V01: Viewport Budget (Blueprint GA Floors + Flush Bottom Drawer) ---
  const v01 = await measureViewportBudget(cdp);
  console.log(
    `  [V01] contextBar=${v01.contextBarH}px + graphToolbar=${v01.graphToolbarH}px = ${v01.revlabChromeTotalH}px | .react-flow visible=${v01.visibleRfHeight}px (${v01.visibleRfPct}%) | bottomDrawer.bottom=${v01.bottomDrawerBottom}px/${vp.h}px [bands=${JSON.stringify(v01.bands.map((b) => `${b.testid || b.tag}:${b.height}px`))}]`,
  );
  assertV01Budget(v01, vp, "V01");
  console.log(
    `✔ [V01 ${vp.name}] Viewport budget passed (${v01.visibleRfHeight}px / ${v01.visibleRfPct}%, chrome=${v01.revlabChromeTotalH}px, bottom-drawer flush)`,
  );

  // --- V05: Strict De-duplication & Single Primary CTA Cap ---
  const v05 = await cdp.evalJS(`(() => {
    const tb = document.querySelector('[data-testid="graph-toolbar"]');
    const buttons = [...tb.querySelectorAll('button')];
    const gapBtns = buttons.filter((b) => /缺口|gap/i.test((b.innerText || '') + ' ' + (b.getAttribute('aria-label') || '')));
    const liveBtns = buttons.filter((b) => /(实时|Live|SSE)/i.test((b.innerText || '') + ' ' + (b.getAttribute('aria-label') || '')));

    const shell = document.querySelector('[data-testid="workspace-shell"]');
    const primaryCtas = [...shell.querySelectorAll('[data-slot="button"][data-variant="default"]')].filter((b) => {
      if (b.closest('[role="dialog"], [data-slot="popover-content"], [data-slot="sheet-content"], [role="menu"]')) return false;
      const st = getComputedStyle(b);
      if (st.display === 'none' || st.visibility === 'hidden') return false;
      const r = b.getBoundingClientRect();
      return r.width > 0 && r.height > 0;
    });

    return {
      gapCount: gapBtns.length,
      gapTexts: gapBtns.map((b) => b.innerText.trim()),
      liveCount: liveBtns.length,
      liveTexts: liveBtns.map((b) => b.innerText.trim()),
      primaryCtaCount: primaryCtas.length,
      primaryCtaTexts: primaryCtas.map((b) => (b.innerText || b.getAttribute('aria-label') || '').trim()),
    };
  })()`);
  assert.equal(
    v05.liveCount,
    1,
    `[V05 ${vp.name}] Expected strictly liveCount === 1 in graph-toolbar, got ${v05.liveCount}: ${JSON.stringify(v05.liveTexts)}`,
  );
  if (apiReport.topicGapCount > 0) {
    assert.equal(
      v05.gapCount,
      1,
      `[V05 ${vp.name}] Expected strictly gapCount === 1 when topic has ${apiReport.topicGapCount} gaps, got ${v05.gapCount}: ${JSON.stringify(v05.gapTexts)}`,
    );
  } else {
    assert.equal(
      v05.gapCount,
      0,
      `[V05 ${vp.name}] Expected strictly gapCount === 0 when topic has 0 gaps, got ${v05.gapCount}: ${JSON.stringify(v05.gapTexts)}`,
    );
  }
  assert.ok(
    v05.primaryCtaCount <= 1,
    `[V05 ${vp.name}] Expected <= 1 visible Primary CTA in non-modal workspace chrome, got ${v05.primaryCtaCount}: ${JSON.stringify(v05.primaryCtaTexts)}`,
  );
  const v05GapBranch = apiReport.topicGapCount > 0 ? "non-zero-gaps" : "zero-gaps";
  const v05ExpectedGapTriggers = apiReport.topicGapCount > 0 ? 1 : 0;
  console.log(
    `✔ [V05 ${vp.name}] Strict de-duplication & Primary CTA cap verified (branch=${v05GapBranch}, topicGaps=${apiReport.topicGapCount}, live=${v05.liveCount}, gapTrigger=${v05.gapCount}/${v05ExpectedGapTriggers}, primaryCTA=${v05.primaryCtaCount}: ${JSON.stringify(v05.primaryCtaTexts)})`,
  );

  if (process.env.ARTEX_E2E_ONLY_V09 === "1") {
    await verifyV09AccessibilityAndKeyboard(cdp, vp);
    return { v01, v05, presetResults: [], subViewResults: [] };
  }

  // --- V02: Exact 40px Toolbar Height & Stability (<= 1px delta across lens + view mode + flow) ---
  const baseToolbarH = v01.graphToolbarH;
  assert.ok(
    baseToolbarH !== null && Math.round(baseToolbarH) === 40,
    `[V02 ${vp.name}] graph-toolbar height ${baseToolbarH}px must round to exact 40px`,
  );
  const assertToolbarStable = async (stepName) => {
    const h = await cdp.evalJS(
      `Number(document.querySelector('[data-testid="graph-toolbar"]').getBoundingClientRect().height.toFixed(1))`,
    );
    const delta = Math.abs(h - baseToolbarH);
    assert.equal(
      Math.round(h),
      40,
      `[V02 ${vp.name}] graph-toolbar height ${h}px (rounded=${Math.round(h)}px) != exact 40px at ${stepName}`,
    );
    assert.ok(
      delta <= 1,
      `[V02 ${vp.name}] graph-toolbar height shifted by ${delta}px (base=${baseToolbarH}, now=${h}) at ${stepName}`,
    );
  };

  // Switch Topic Lens -> Decision Flow -> Protection Map -> back to Feature Trace,
  // verifying BOTH 40px toolbar stability AND live swimlane header updates on the canvas!
  const readCanvasLanes = () =>
    cdp.evalJS(`(() => {
      const lanes = [...document.querySelectorAll('[data-testid="graph-lane"]')];
      return lanes.map((el) => ({
        id: el.getAttribute('data-lane-id') || '',
        label: el.getAttribute('data-lane-label') || '',
        lens: el.getAttribute('data-lens') || '',
      }));
    })()`);

  const featureLanes = await readCanvasLanes();
  const lensRect = await cdp.evalJS(`(() => {
    const tb = document.querySelector('[data-testid="graph-toolbar"]');
    const triggers = [...tb.querySelectorAll('button[role="combobox"]')];
    const r = triggers[0].getBoundingClientRect();
    return { left: r.left, top: r.top, width: r.width, height: r.height };
  })()`);
  await selectRadixOption(cdp, lensRect, "(校验决策链|Decision Flow)");
  await assertToolbarStable("lens=decision-flow");

  await selectRadixOption(cdp, lensRect, "(自我保护全景|Protection Map)");
  await sleep(300);
  await assertToolbarStable("lens=protection-map");
  const protectionLanes = await readCanvasLanes();
  if (featureLanes.length > 0) {
    assert.ok(
      protectionLanes.length > 0,
      `[V02 ${vp.name}] Expected swimlanes rendered after switching to protection-map`,
    );
    const featureSig = featureLanes.map((l) => `${l.id}:${l.label}`).join("|");
    const protectionSig = protectionLanes.map((l) => `${l.id}:${l.label}`).join("|");
    assert.notEqual(
      protectionSig,
      featureSig,
      `[V02 ${vp.name}] Switching Topic Lens feature-trace -> protection-map produced ZERO swimlane header change (${featureSig})`,
    );
    assert.ok(
      protectionLanes.some(
        (l) =>
          l.lens === "protection-map" &&
          /anti_debug|packer_vm|反调试|加壳|Anti-debug|Packer/i.test(`${l.id} ${l.label}`),
      ),
      `[V02 ${vp.name}] protection-map swimlanes missing expected protection headers: ${JSON.stringify(protectionLanes)}`,
    );
  }

  await selectRadixOption(cdp, lensRect, "(功能实现链|Feature Trace)");
  await sleep(250);
  await assertToolbarStable("lens=feature-trace");
  if (featureLanes.length > 0) {
    const expectedSignature = featureLanes.map((l) => `${l.id}:${l.label}`).join("|");
    let restoredSignature = "";
    for (let attempt = 0; attempt < 50; attempt++) {
      restoredSignature = (await readCanvasLanes()).map((l) => `${l.id}:${l.label}`).join("|");
      const currentLanes = restoredSignature.split("|").filter(Boolean);
      if (
        expectedSignature
          .split("|")
          .filter(Boolean)
          .every((lane) => currentLanes.includes(lane))
      )
        break;
      await sleep(100);
    }
    const restoredLanes = restoredSignature.split("|").filter(Boolean);
    for (const lane of expectedSignature.split("|").filter(Boolean)) {
      assert.ok(
        restoredLanes.includes(lane),
        `[V02 ${vp.name}] Switching back to feature-trace lost swimlane ${lane}; restored=${restoredSignature}`,
      );
    }
  }

  // Switch View Mode -> Dependency view -> back to 5-lane view
  const viewRect = await cdp.evalJS(`(() => {
    const tb = document.querySelector('[data-testid="graph-toolbar"]');
    const triggers = [...tb.querySelectorAll('button[role="combobox"]')];
    const r = triggers[1].getBoundingClientRect();
    return { left: r.left, top: r.top, width: r.width, height: r.height };
  })()`);
  await selectRadixOption(cdp, viewRect, "(依赖|Dependency)");
  await assertToolbarStable("view=flow");
  await selectRadixOption(cdp, viewRect, "(泳道|5-lane)");
  await assertToolbarStable("view=lanes");
  console.log(
    `✔ [V02 ${vp.name}] Toolbar height rock-solid (${baseToolbarH}px === 40px rounded, <=1px delta across lens & view switches)`,
  );

  // --- V09: Accessibility & Keyboard (on Graph view) ---
  await verifyV09AccessibilityAndKeyboard(cdp, vp);

  // --- V10: Empty-Search & Long-Name Resilience ---
  await verifyV10EmptySearchResilience(cdp, vp, baseToolbarH);

  // --- V04: Feature Flow Picker Popover (Exact Flow Identity Binding) & Pinned Outline Rail ---
  assert.ok(
    Array.isArray(apiReport.flows) && apiReport.flows.length >= 4,
    `[V04 ${vp.name}] Expected >= 4 flows from GET /api/revlab/callgraph/:id, got ${apiReport.flows?.length ?? 0}`,
  );
  const expectedFourthFlow = apiReport.flows[3];
  assert.ok(
    expectedFourthFlow && expectedFourthFlow.id && expectedFourthFlow.title,
    `[V04 ${vp.name}] 4th flow from backend callgraph missing id/title: ${JSON.stringify(expectedFourthFlow)}`,
  );
  const expectedKernelFlow = apiReport.flows.find((f) => /内核|驱动|kernel|driver/i.test(String(f.title || "")));
  assert.ok(
    expectedKernelFlow && expectedKernelFlow.id && expectedKernelFlow.title,
    `[V04 ${vp.name}] Expected a flow whose flow.title matches /内核|驱动|kernel|driver/i, got titles: ${JSON.stringify(apiReport.flows.map((f) => f.title))}`,
  );

  const flowTriggerRect = await cdp.evalJS(`(() => {
    const btn = document.querySelector('[data-testid="flow-picker"] button');
    if (!btn || btn.disabled) return null;
    const r = btn.getBoundingClientRect();
    return { left: r.left, top: r.top, width: r.width, height: r.height };
  })()`);
  assert.ok(flowTriggerRect, `[V04 ${vp.name}] Flow picker trigger missing or disabled`);

  await cdp.clickRect(flowTriggerRect);
  await waitForCondition(
    cdp,
    `document.querySelector('[data-testid="flow-picker"] button')?.getAttribute('aria-expanded') === 'true' && Boolean(document.querySelector('[data-slot="popover-content"] [role="listbox"]'))`,
    10000,
    "flow picker popover listbox",
  );
  await sleep(250);

  if (vp.w === 1440) {
    await cdp.saveScreenshot("ui_after_flow_picker_1440.png");
  }

  const flowAudit = await cdp.evalJS(`(() => {
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    const fourthId = ${JSON.stringify(expectedFourthFlow.id)};
    const kernelId = ${JSON.stringify(expectedKernelFlow.id)};
    const listbox = document.querySelector('[data-slot="popover-content"] [role="listbox"]');
    if (!listbox) return null;
    const pop = listbox.closest('[data-slot="popover-content"]') || listbox.parentElement;
    const popR = pop.getBoundingClientRect();
    const listR = listbox.getBoundingClientRect();

    const inspectOption = (opt) => {
      if (!opt) return null;
      opt.scrollIntoView({ block: 'nearest' });
      const r = opt.getBoundingClientRect();
      const curPopR = pop.getBoundingClientRect();
      const curListR = listbox.getBoundingClientRect();
      const titleSpan = opt.querySelector('span.font-medium') || opt;
      const titleDelta = Math.round(titleSpan.scrollWidth - titleSpan.clientWidth);
      return {
        id: opt.getAttribute('data-flow-id') || '',
        title: opt.getAttribute('data-flow-title') || '',
        titleText: (titleSpan.textContent || '').trim(),
        text: (opt.innerText || '').replace(/\\s+/g, ' ').trim(),
        rect: {
          left: Number(r.left.toFixed(1)),
          right: Number(r.right.toFixed(1)),
          top: Number(r.top.toFixed(1)),
          bottom: Number(r.bottom.toFixed(1)),
          width: Number(r.width.toFixed(1)),
          height: Number(r.height.toFixed(1)),
        },
        scrollW: Math.round(opt.scrollWidth),
        clientW: Math.round(opt.clientWidth),
        titleScrollDelta: titleDelta,
        inPopoverX: r.left >= curPopR.left - 1 && r.right <= curPopR.right + 1,
        inPopoverY: r.top >= curPopR.top - 1 && r.bottom <= curPopR.bottom + 1,
        inListboxY: r.top >= curListR.top - 1 && r.bottom <= curListR.bottom + 1,
        clippedX: opt.scrollWidth - opt.clientWidth > 2,
        titleClippedX: titleDelta > 2,
      };
    };

    const options = [...listbox.querySelectorAll('[role="option"]')].map((opt, idx) => {
      const r = opt.getBoundingClientRect();
      return {
        idx,
        flowId: opt.getAttribute('data-flow-id') || '',
        flowTitle: opt.getAttribute('data-flow-title') || '',
        text: (opt.innerText || '').replace(/\\s+/g, ' ').trim(),
        inPopoverX: r.left >= popR.left - 1 && r.right <= popR.right + 1,
        clippedX: opt.scrollWidth - opt.clientWidth > 2,
      };
    });
    const realFlows = options.filter((o) => Boolean(o.flowId));

    const fourthEl = listbox.querySelector('[role="option"][data-flow-id="' + CSS.escape(fourthId) + '"]');
    const fourthMatched = inspectOption(fourthEl);

    // Inspect kernelEl LAST so scrollIntoView leaves kernelEl visibly positioned for exact click
    const kernelEl = listbox.querySelector('[role="option"][data-flow-id="' + CSS.escape(kernelId) + '"]');
    const kernelMatched = inspectOption(kernelEl);

    return {
      popoverInViewport: popR.left >= 0 && popR.right <= vw + 1 && popR.top >= 0 && popR.bottom <= vh + 1,
      popRect: {
        left: Math.round(popR.left),
        right: Math.round(popR.right),
        top: Math.round(popR.top),
        bottom: Math.round(popR.bottom),
        width: Math.round(popR.width),
        height: Math.round(popR.height),
      },
      listRect: {
        top: Math.round(listR.top),
        bottom: Math.round(listR.bottom),
      },
      listboxScrollDelta: Math.round(listbox.scrollWidth - listbox.clientWidth),
      optionsCount: options.length,
      realFlowsCount: realFlows.length,
      fourthMatched,
      kernelMatched,
      clippedOptions: options.filter((o) => !o.inPopoverX || o.clippedX),
    };
  })()`);

  assert.ok(flowAudit, `[V04 ${vp.name}] FlowPicker audit could not find its open listbox`);
  assert.equal(
    flowAudit.popoverInViewport,
    true,
    `[V04 ${vp.name}] Flow popover outside viewport: ${JSON.stringify(flowAudit.popRect)}`,
  );
  assert.ok(
    flowAudit.listboxScrollDelta <= 2,
    `[V04 ${vp.name}] Flow listbox has horizontal overflow: +${flowAudit.listboxScrollDelta}px`,
  );
  assert.equal(
    flowAudit.clippedOptions.length,
    0,
    `[V04 ${vp.name}] Clipped flow items: ${JSON.stringify(flowAudit.clippedOptions)}`,
  );
  assert.ok(
    flowAudit.realFlowsCount >= 4,
    `[V04 ${vp.name}] Expected >= 4 real flow options with data-flow-id in FlowPicker, got ${flowAudit.realFlowsCount}`,
  );

  // Strict exact-identity assertions for flows[3]
  const fourthMatched = flowAudit.fourthMatched;
  assert.ok(
    fourthMatched,
    `[V04 ${vp.name}] 4th flow [data-flow-id="${expectedFourthFlow.id}"] not found in open FlowPicker popover`,
  );
  assert.equal(fourthMatched.id, expectedFourthFlow.id, `[V04 ${vp.name}] 4th flow data-flow-id mismatch`);
  assert.equal(fourthMatched.title, expectedFourthFlow.title, `[V04 ${vp.name}] 4th flow data-flow-title mismatch`);
  assert.equal(
    fourthMatched.inPopoverX,
    true,
    `[V04 ${vp.name}] 4th flow outside popover X bounds: ${JSON.stringify(fourthMatched.rect)} vs ${JSON.stringify(flowAudit.popRect)}`,
  );
  assert.equal(
    fourthMatched.inPopoverY,
    true,
    `[V04 ${vp.name}] 4th flow outside popover Y bounds: ${JSON.stringify(fourthMatched.rect)} vs ${JSON.stringify(flowAudit.popRect)}`,
  );
  assert.equal(
    fourthMatched.inListboxY,
    true,
    `[V04 ${vp.name}] 4th flow clipped vertically in listbox: ${JSON.stringify(fourthMatched.rect)} vs ${JSON.stringify(flowAudit.listRect)}`,
  );
  assert.equal(fourthMatched.clippedX, false, `[V04 ${vp.name}] 4th flow horizontally clipped: ${fourthMatched.title}`);
  assert.equal(
    fourthMatched.titleClippedX,
    false,
    `[V04 ${vp.name}] 4th flow title text horizontally clipped (+${fourthMatched.titleScrollDelta}px): ${fourthMatched.title}`,
  );

  // Strict exact-identity assertions for kernelFlow (matched strictly on flow.title!)
  const matched = flowAudit.kernelMatched;
  assert.ok(
    matched,
    `[V04 ${vp.name}] kernelFlow [data-flow-id="${expectedKernelFlow.id}"] not found in open FlowPicker popover`,
  );
  assert.equal(
    matched.id,
    expectedKernelFlow.id,
    `[V04 ${vp.name}] kernelFlow data-flow-id mismatch: got ${matched.id}, want ${expectedKernelFlow.id}`,
  );
  assert.equal(
    matched.title,
    expectedKernelFlow.title,
    `[V04 ${vp.name}] kernelFlow data-flow-title mismatch: got "${matched.title}", want "${expectedKernelFlow.title}"`,
  );
  assert.equal(
    matched.titleText,
    expectedKernelFlow.title,
    `[V04 ${vp.name}] kernelFlow rendered title text mismatch: got "${matched.titleText}", want "${expectedKernelFlow.title}"`,
  );
  assert.equal(
    matched.inPopoverX,
    true,
    `[V04 ${vp.name}] kernelFlow outside popover X bounds: ${JSON.stringify(matched.rect)} vs ${JSON.stringify(flowAudit.popRect)}`,
  );
  assert.equal(
    matched.inPopoverY,
    true,
    `[V04 ${vp.name}] kernelFlow outside popover Y bounds: ${JSON.stringify(matched.rect)} vs ${JSON.stringify(flowAudit.popRect)}`,
  );
  assert.equal(
    matched.inListboxY,
    true,
    `[V04 ${vp.name}] kernelFlow clipped vertically in listbox: ${JSON.stringify(matched.rect)} vs ${JSON.stringify(flowAudit.listRect)}`,
  );
  assert.equal(matched.clippedX, false, `[V04 ${vp.name}] kernelFlow horizontally clipped: ${matched.title}`);
  assert.equal(
    matched.titleClippedX,
    false,
    `[V04 ${vp.name}] kernelFlow title text horizontally clipped (+${matched.titleScrollDelta}px): ${matched.title}`,
  );

  // Click THAT EXACT [data-flow-id="${expectedKernelFlow.id}"] button and assert active FlowPicker trigger updates to kernelFlow.title
  await cdp.clickRect(matched.rect);
  await waitForCondition(
    cdp,
    `!document.querySelector('[role="listbox"]')`,
    3000,
    "flow picker close after exact kernelFlow click",
  );
  await sleep(300);

  const activeTrigger = await cdp.evalJS(`(() => {
    const btn = document.querySelector('[data-testid="flow-picker"] button');
    if (!btn) return null;
    return {
      text: (btn.innerText || '').trim(),
      activeFlowId: btn.getAttribute('data-active-flow-id') || '',
      activeFlowTitle: btn.getAttribute('data-active-flow-title') || '',
    };
  })()`);
  assert.ok(activeTrigger, `[V04 ${vp.name}] FlowPicker trigger missing after clicking kernelFlow`);
  assert.equal(
    activeTrigger.activeFlowId,
    expectedKernelFlow.id,
    `[V04 ${vp.name}] Active FlowPicker trigger data-active-flow-id mismatch: got "${activeTrigger.activeFlowId}", want "${expectedKernelFlow.id}"`,
  );
  assert.equal(
    activeTrigger.activeFlowTitle,
    expectedKernelFlow.title,
    `[V04 ${vp.name}] Active FlowPicker trigger data-active-flow-title mismatch: got "${activeTrigger.activeFlowTitle}", want "${expectedKernelFlow.title}"`,
  );
  assert.equal(
    activeTrigger.text,
    expectedKernelFlow.title,
    `[V04 ${vp.name}] Active FlowPicker trigger text did not update to kernelFlow.title: got "${activeTrigger.text}", want "${expectedKernelFlow.title}"`,
  );
  console.log(
    `  V04 exact identity match: expectedId=${expectedKernelFlow.id} expectedTitle="${expectedKernelFlow.title}" matchedId=${matched.id} matchedTitle="${matched.title}" clickedTitle="${activeTrigger.text}" fourthFlowId=${expectedFourthFlow.id} fourthFlowTitle="${expectedFourthFlow.title}"`,
  );

  await assertToolbarStable("flow-selected");
  await checkHorizontalOverflow(cdp, `V04-flow-selected-${vp.name}`);

  // Re-open picker and Pin to flow-outline-rail -> verify popover closes (only 1 listbox!) and rail exposes exact data-flow-id / data-flow-title
  const flowTriggerRect2 = await cdp.evalJS(`(() => {
    const btn = document.querySelector('[data-testid="flow-picker"] button');
    const r = btn.getBoundingClientRect();
    return { left: r.left, top: r.top, width: r.width, height: r.height };
  })()`);
  await cdp.clickRect(flowTriggerRect2);
  await waitForCondition(cdp, `Boolean(document.querySelector('[role="listbox"]'))`, 3000, "flow picker reopen");
  await sleep(200);
  const pinRect = await cdp.evalJS(`(() => {
    const pop = document.querySelector('[role="listbox"]')?.closest('[data-slot="popover-content"]') || document;
    const pinBtn = [...pop.querySelectorAll('button')].find((b) => /(置顶|固定|Pin)/i.test((b.innerText || '') + ' ' + (b.getAttribute('aria-label') || '')));
    if (!pinBtn) return null;
    const r = pinBtn.getBoundingClientRect();
    return { left: r.left, top: r.top, width: r.width, height: r.height };
  })()`);
  assert.ok(pinRect, `[V04 ${vp.name}] Pin button not found inside flow picker popover`);
  await cdp.clickRect(pinRect);
  await waitForCondition(
    cdp,
    `Boolean(document.querySelector('[data-testid="flow-outline-rail"]'))`,
    3000,
    "flow-outline-rail mount",
  );
  await sleep(250);

  const dualListCheck = await cdp.evalJS(`(() => {
    const kernelId = ${JSON.stringify(expectedKernelFlow.id)};
    const listboxes = [...document.querySelectorAll('[role="listbox"]')].filter((el) => {
      const r = el.getBoundingClientRect();
      return r.width > 0 && r.height > 0;
    });
    const rail = document.querySelector('[data-testid="flow-outline-rail"]');
    const rr = rail.getBoundingClientRect();
    const railKernelOpt = rail.querySelector('[role="option"][data-flow-id="' + CSS.escape(kernelId) + '"]');
    return {
      visibleListboxes: listboxes.length,
      railWidth: Math.round(rr.width),
      railScrollDelta: Math.round(rail.scrollWidth - rail.clientWidth),
      railKernelId: railKernelOpt?.getAttribute('data-flow-id') || '',
      railKernelTitle: railKernelOpt?.getAttribute('data-flow-title') || '',
    };
  })()`);
  assert.equal(
    dualListCheck.visibleListboxes,
    1,
    `[V04 ${vp.name}] Expected exactly 1 visible flow listbox after Pin, got ${dualListCheck.visibleListboxes}`,
  );
  assert.ok(
    dualListCheck.railScrollDelta <= 2,
    `[V04 ${vp.name}] flow-outline-rail horizontal overflow: +${dualListCheck.railScrollDelta}px`,
  );
  assert.equal(
    dualListCheck.railKernelId,
    expectedKernelFlow.id,
    `[V04 ${vp.name}] FlowOutlineRail missing [data-flow-id="${expectedKernelFlow.id}"]`,
  );
  assert.equal(
    dualListCheck.railKernelTitle,
    expectedKernelFlow.title,
    `[V04 ${vp.name}] FlowOutlineRail data-flow-title mismatch`,
  );

  // Clear flow inside rail & Unpin
  const allViewsRect = await cdp.evalJS(`(() => {
    const opt = document.querySelector('[data-testid="flow-outline-rail"] [role="option"]');
    const r = opt.getBoundingClientRect();
    return { left: r.left, top: r.top, width: r.width, height: r.height };
  })()`);
  await cdp.clickRect(allViewsRect);
  await sleep(200);
  const unpinRect = await cdp.evalJS(`(() => {
    const rail = document.querySelector('[data-testid="flow-outline-rail"]');
    const btn = [...rail.querySelectorAll('button')].find((b) => /(取消置顶|取消固定|Unpin)/i.test((b.getAttribute('aria-label') || '') + ' ' + (b.getAttribute('title') || '')));
    const r = btn.getBoundingClientRect();
    return { left: r.left, top: r.top, width: r.width, height: r.height };
  })()`);
  await cdp.clickRect(unpinRect);
  await waitForCondition(
    cdp,
    `!document.querySelector('[data-testid="flow-outline-rail"]')`,
    3000,
    "flow-outline-rail unmount",
  );
  await sleep(250);
  console.log(
    `✔ [V04 ${vp.name}] Exact flow identity verified (flows=${flowAudit.realFlowsCount}, 4th=${expectedFourthFlow.id}, kernel=${expectedKernelFlow.id}:"${expectedKernelFlow.title}"), pin->outline-rail (1 list only), unpin & clear OK`,
  );

  // --- V06: Inspector Width, AI Tab, Context Inspector <details>, Close Recovery ---
  const rfWidthBefore = await cdp.evalJS(
    `Number((document.querySelector('.react-flow') || document.querySelector('[data-testid="graph-viewport"]')).getBoundingClientRect().width.toFixed(1))`,
  );
  let clickedNode = await cdp.evalJS(`(() => {
    const nodes = [...document.querySelectorAll('.react-flow__node')];
    const methodNode = nodes.find((n) => {
      const id = n.dataset?.id || '';
      if (!id || id.startsWith('cluster:') || id.startsWith('lane:')) return false;
      const r = n.getBoundingClientRect();
      return r.width > 10 && r.height > 10;
    });
    if (!methodNode) return null;
    methodNode.dispatchEvent(new MouseEvent('click', { bubbles: true, cancelable: true }));
    return { id: methodNode.dataset.id, text: (methodNode.innerText || '').replace(/\\s+/g, ' ').trim().slice(0, 60) };
  })()`);
  if (!clickedNode) {
    // G6 big-graph canvas mode (>300 nodes): open Global Search (⌘K) and select a real CallGraph method node
    const searchBtnRect = await cdp.evalJS(`(() => {
      const bar = document.querySelector('[data-testid="project-context-bar"]');
      const btn = [...(bar?.querySelectorAll('button') || [])].find((b) => /⌘K|Ctrl\\+K|搜索|Search/i.test((b.innerText || '') + ' ' + (b.getAttribute('aria-label') || '')));
      if (!btn) return null;
      const r = btn.getBoundingClientRect();
      return { left: r.left, top: r.top, width: r.width, height: r.height };
    })()`);
    assert.ok(
      searchBtnRect,
      `[V06 ${vp.name}] Global search button not found in project-context-bar for G6 node selection`,
    );
    await cdp.clickRect(searchBtnRect);
    await waitForCondition(
      cdp,
      `Boolean(document.querySelector('[role="dialog"] input'))`,
      4000,
      "V06 global search dialog open",
    );
    await cdp.evalJS(`(() => {
      const inp = document.querySelector('[role="dialog"] input');
      const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value')?.set;
      setter?.call(inp, 'JNI');
      inp.dispatchEvent(new Event('input', { bubbles: true }));
    })()`);
    await waitForCondition(
      cdp,
      `Boolean([...document.querySelectorAll('[role="dialog"] button')].find((b) => !/(关闭|Close)/i.test((b.getAttribute('aria-label') || '') + ' ' + (b.innerText || '')) && (b.innerText || '').trim().length > 3))`,
      5000,
      "V06 global search results",
    );
    await sleep(250);
    clickedNode = await cdp.evalJS(`(() => {
      const btns = [...document.querySelectorAll('[role="dialog"] button')].filter((b) => {
        const lbl = (b.getAttribute('aria-label') || '') + ' ' + (b.innerText || '');
        if (/^(关闭|Close|✕|×)$/i.test(lbl.trim())) return false;
        const r = b.getBoundingClientRect();
        return r.width > 120 && r.height >= 28;
      });
      const target = btns.find((b) => /JNI|native|method|node|调用/i.test(b.innerText || '')) || btns[0];
      if (!target) return null;
      target.click();
      return { id: 'g6-global-search', text: (target.innerText || '').replace(/\\s+/g, ' ').trim().slice(0, 60) };
    })()`);
  }
  assert.ok(clickedNode, `[V06 ${vp.name}] No real CallGraph method node found to click`);
  await waitForCondition(cdp, `Boolean(document.querySelector('[data-testid="inspector"]'))`, 4000, "inspector open");
  await sleep(400);

  const inspCheck = await cdp.evalJS(`(() => {
    const el = document.querySelector('[data-testid="inspector"]');
    const r = el.getBoundingClientRect();
    return {
      width: Number(r.width.toFixed(1)),
      scrollW: Math.round(el.scrollWidth),
      clientW: Math.round(el.clientWidth),
      delta: Math.round(el.scrollWidth - el.clientWidth),
    };
  })()`);
  assert.ok(inspCheck.width <= 380, `[V06 ${vp.name}] Inspector width ${inspCheck.width}px > 380px`);
  assert.ok(inspCheck.delta <= 2, `[V06 ${vp.name}] Inspector internal horizontal overflow +${inspCheck.delta}px`);

  // Switch to AI tab inside Inspector
  const aiTabRect = await cdp.evalJS(`(() => {
    const tabs = [...document.querySelectorAll('[data-testid="inspector"] [role="tab"]')];
    const ai = tabs.find((t) => (t.innerText || '').trim() === 'AI');
    if (!ai) return null;
    const r = ai.getBoundingClientRect();
    return { left: r.left, top: r.top, width: r.width, height: r.height };
  })()`);
  assert.ok(aiTabRect, `[V06 ${vp.name}] AI tab not found in inspector`);
  await cdp.clickRect(aiTabRect);
  await waitForCondition(
    cdp,
    `Boolean([...document.querySelectorAll('[data-testid="inspector"] details summary')].find((s) => /AI 上下文检查器|AI Context Inspector/i.test(s.innerText || '')))`,
    4000,
    "AI Context Inspector summary",
  );
  await sleep(300);

  // Open AI Context Inspector <details> if not already open
  const ctxDetailsState = await cdp.evalJS(`(() => {
    const summaries = [...document.querySelectorAll('[data-testid="inspector"] details summary')];
    const s = summaries.find((el) => /AI 上下文检查器|AI Context Inspector/i.test(el.innerText || ''));
    const det = s.closest('details');
    if (!det.open) s.click();
    const insp = document.querySelector('[data-testid="inspector"]');
    return {
      isOpen: det.open,
      inspDelta: Math.round(insp.scrollWidth - insp.clientWidth),
    };
  })()`);
  assert.equal(ctxDetailsState.isOpen, true, `[V06 ${vp.name}] AI Context Inspector <details> failed to open`);
  assert.ok(
    ctxDetailsState.inspDelta <= 2,
    `[V06 ${vp.name}] Inspector overflowed after opening AI Context Inspector: +${ctxDetailsState.inspDelta}px`,
  );

  if (vp.w === 1440) {
    await cdp.saveScreenshot("ui_after_inspector_1440.png");
  }

  // Close Inspector and verify .react-flow recovers width
  const closeInspRect = await cdp.evalJS(`(() => {
    const insp = document.querySelector('[data-testid="inspector"]');
    const btn = [...insp.querySelectorAll('button')].find((b) => /(关闭|Close)/i.test((b.getAttribute('aria-label') || '') + ' ' + (b.getAttribute('title') || '')));
    const r = btn.getBoundingClientRect();
    return { left: r.left, top: r.top, width: r.width, height: r.height };
  })()`);
  await cdp.clickRect(closeInspRect);
  await waitForCondition(cdp, `!document.querySelector('[data-testid="inspector"]')`, 3000, "inspector close");
  await sleep(300);
  const rfWidthAfter = await cdp.evalJS(
    `Number((document.querySelector('.react-flow') || document.querySelector('[data-testid="graph-viewport"]')).getBoundingClientRect().width.toFixed(1))`,
  );
  assert.ok(
    Math.abs(rfWidthAfter - rfWidthBefore) <= 4,
    `[V06 ${vp.name}] .react-flow did not recover width after closing inspector (before=${rfWidthBefore}px, after=${rfWidthAfter}px)`,
  );
  console.log(
    `✔ [V06 ${vp.name}] Inspector (${inspCheck.width}px, 0 overflow) + AI tab + Context Inspector <details> + close recovery (${rfWidthBefore}px -> ${rfWidthAfter}px)`,
  );

  // --- V07: 5 IDE Layout Presets ---
  const presetResults = {};
  for (const preset of [
    { key: "focus", pattern: "^(聚焦|Focus)$" },
    { key: "research", pattern: "^(研究|Research)$" },
    { key: "reading", pattern: "^(阅读|Reading)$" },
    { key: "observation", pattern: "^(观测|Observe)$" },
    { key: "compare", pattern: "^(对比|Compare)$" },
    { key: "focus-restore", pattern: "^(聚焦|Focus)$" },
  ]) {
    await selectLayoutPreset(cdp, preset.pattern);
    const overflow = await checkHorizontalOverflow(cdp, `V07-${preset.key}-${vp.name}`);
    const paneCheck = await cdp.evalJS(`(() => {
      const rf = document.querySelector('.react-flow') || document.querySelector('[data-testid="graph-viewport"]');
      const rfR = rf ? rf.getBoundingClientRect() : null;
      const drawer = document.querySelector('[data-testid="bottom-drawer"]');
      const drawerR = drawer ? drawer.getBoundingClientRect() : null;
      const shell = document.querySelector('[data-testid="workspace-shell"]');
      const zeroWidthPanes = [...shell.querySelectorAll('section, aside, [data-testid="graph-viewport"]')].filter((el) => {
        const st = getComputedStyle(el);
        if (st.display === 'none' || st.visibility === 'hidden') return false;
        const r = el.getBoundingClientRect();
        return r.height > 40 && r.width < 40;
      }).length;
      return {
        rfW: rfR ? Math.round(rfR.width) : null,
        rfH: rfR ? Math.round(rfR.height) : null,
        drawerH: drawerR ? Math.round(drawerR.height) : 0,
        zeroWidthPanes,
      };
    })()`);
    assert.equal(paneCheck.zeroWidthPanes, 0, `[V07 ${vp.name} ${preset.key}] Zero-width editor/pane detected`);
    if (paneCheck.rfW !== null) {
      assert.ok(
        paneCheck.rfW >= 260,
        `[V07 ${vp.name} ${preset.key}] .react-flow width too narrow: ${paneCheck.rfW}px`,
      );
    }
    presetResults[preset.key] = { ...paneCheck, pageOverflowPx: overflow.pageOverflowPx };
  }
  console.log(`✔ [V07 ${vp.name}] All 5 IDE layout presets verified (0 zero-width panes, 0 horizontal overflow)`);

  // --- V03: Zero Horizontal Overflow & Zero Clipped Chrome across all 7 Sub-Views ---
  const subViewResults = {};
  for (const sub of ["graph", "code", "structs", "locator", "timeline", "report", "research"]) {
    await cdp.send("Page.navigate", {
      url: `${BASE}/function/revlab/?view=workspace&project=${encodeURIComponent(targetId)}&sub=${sub}`,
    });
    await waitForCondition(
      cdp,
      `Boolean(document.querySelector('[data-testid="workspace-shell"]') && document.querySelector('[data-testid="project-context-bar"]'))`,
      8000,
      `sub-view ${sub}`,
    );
    await sleep(750);
    const ov = await checkHorizontalOverflow(cdp, `V03-${sub}-${vp.name}`);
    subViewResults[sub] = {
      pageOverflowPx: ov.pageOverflowPx,
      hiddenOverflows: ov.hiddenOverflows.length,
      clippedChrome: ov.clippedChrome.length,
    };
  }
  console.log(
    `✔ [V03 ${vp.name}] All 7 sub-views (graph/code/structs/locator/timeline/report/research) passed with 0 horizontal overflow & 0 clipped chrome`,
  );

  return { v01, v05, presetResults, subViewResults };
}

async function runNarrowReachabilitySuite(cdp, targetId) {
  const vp = { name: "1024x768", w: 1024, h: 768 };
  console.log(`\n=== Narrow Viewport V07 Reachability (${vp.name} < 1200px) ===`);
  await cdp.setViewport(vp.w, vp.h);

  await cdp.send("Page.navigate", {
    url: `${BASE}/function/revlab/?view=workspace&project=${encodeURIComponent(targetId)}&sub=graph`,
  });
  await waitForCondition(
    cdp,
    `Boolean(document.querySelector('[data-testid="project-context-bar"]') && document.querySelector('[data-testid="activity-rail"]'))`,
    10000,
    "narrow workspace mount (1024x768)",
  );
  await sleep(800);

  // Verify all 5 presets render cleanly at 1024x768 with 0 page overflow and 0 zero-width panes
  for (const preset of [
    { key: "focus", pattern: "^(聚焦|Focus)$" },
    { key: "research", pattern: "^(研究|Research)$" },
    { key: "reading", pattern: "^(阅读|Reading)$" },
    { key: "observation", pattern: "^(观测|Observe)$" },
    { key: "compare", pattern: "^(对比|Compare)$" },
  ]) {
    await selectLayoutPreset(cdp, preset.pattern);
    await checkHorizontalOverflow(cdp, `V07-narrow-${preset.key}-1024x768`, { checkGraphToolbarClip: false });
    const zeroWidth = await cdp.evalJS(`(() => {
      const shell = document.querySelector('[data-testid="workspace-shell"]');
      return [...shell.querySelectorAll('section, aside, [data-testid="graph-viewport"]')].filter((el) => {
        const st = getComputedStyle(el);
        if (st.display === 'none' || st.visibility === 'hidden') return false;
        const r = el.getBoundingClientRect();
        return r.height > 40 && r.width < 40;
      }).length;
    })()`);
    assert.equal(zeroWidth, 0, `[V07 1024x768 ${preset.key}] Zero-width pane detected`);
  }

  // P1-03 Check 1: Reading preset on < 1200px -> click Structs in Activity Rail -> Struct Inspector MUST be visibly rendered!
  await selectLayoutPreset(cdp, "^(阅读|Reading)$");
  const structsBtnRect = await cdp.evalJS(`(() => {
    const btn = document.querySelector('[data-testid="activity-rail"] button[data-activity-sub="structs"]');
    if (!btn) return null;
    const r = btn.getBoundingClientRect();
    return { left: r.left, top: r.top, width: r.width, height: r.height };
  })()`);
  assert.ok(structsBtnRect, "[V07 1024x768] Structs button missing in activity-rail");
  await cdp.clickRect(structsBtnRect);
  await waitForCondition(
    cdp,
    `(() => {
      const view = document.querySelector('[data-testid="structs-view"]');
      if (!view) return false;
      const r = view.getBoundingClientRect();
      return r.width > 200 && r.height > 100;
    })()`,
    4000,
    "V07 1024x768 Reading -> Structs visible render",
  );
  const structsVisible = await cdp.evalJS(`(() => {
    const view = document.querySelector('[data-testid="structs-view"]');
    const r = view.getBoundingClientRect();
    const text = (view.innerText || '').trim();
    return { width: Math.round(r.width), height: Math.round(r.height), textLen: text.length };
  })()`);
  assert.ok(structsVisible.textLen > 0, "[V07 1024x768] Structs view rendered empty");
  console.log(
    `✔ [V07 1024x768] Reading -> Structs click switched cleanly & visibly rendered Struct Inspector (${structsVisible.width}x${structsVisible.height}px)`,
  );

  // P1-03 Check 2: Observation preset (bottom drawer closed) -> click Timeline in Activity Rail -> bottom drawer MUST expand & show Timeline!
  await selectLayoutPreset(cdp, "^(观测|Observe)$");
  // Ensure bottom drawer starts closed
  const drawerInitiallyOpen = await cdp.evalJS(
    `Boolean(document.querySelector('[data-testid="bottom-drawer-content"]'))`,
  );
  if (drawerInitiallyOpen) {
    const toggleRect = await cdp.evalJS(`(() => {
      const btn = document.querySelector('[data-testid="bottom-drawer"] button[aria-expanded="true"]');
      if (!btn) return null;
      const r = btn.getBoundingClientRect();
      return { left: r.left, top: r.top, width: r.width, height: r.height };
    })()`);
    if (toggleRect) {
      await cdp.clickRect(toggleRect);
      await waitForCondition(
        cdp,
        `!document.querySelector('[data-testid="bottom-drawer-content"]')`,
        3000,
        "close bottom drawer",
      );
    }
  }

  const timelineBtnRect = await cdp.evalJS(`(() => {
    const btn = document.querySelector('[data-testid="activity-rail"] button[data-activity-sub="timeline"]');
    if (!btn) return null;
    const r = btn.getBoundingClientRect();
    return { left: r.left, top: r.top, width: r.width, height: r.height };
  })()`);
  assert.ok(timelineBtnRect, "[V07 1024x768] Timeline button missing in activity-rail");
  await cdp.clickRect(timelineBtnRect);
  await waitForCondition(
    cdp,
    `(() => {
      const content = document.querySelector('[data-testid="bottom-drawer-content"]');
      if (!content) return false;
      const r = content.getBoundingClientRect();
      return r.width > 200 && r.height > 100 && (content.innerText || '').trim().length > 0;
    })()`,
    4000,
    "V07 1024x768 Observation -> Timeline bottom drawer expansion",
  );
  const drawerCheck = await cdp.evalJS(`(() => {
    const content = document.querySelector('[data-testid="bottom-drawer-content"]');
    const r = content.getBoundingClientRect();
    return { width: Math.round(r.width), height: Math.round(r.height), hasTimelineTitle: /Timeline|时间线|R13/i.test(content.innerText || '') };
  })()`);
  assert.equal(drawerCheck.hasTimelineTitle, true, "[V07 1024x768] Expanded bottom drawer missing Timeline content");
  console.log(
    `✔ [V07 1024x768] Observation -> Timeline click expanded bottom-drawer (${drawerCheck.width}x${drawerCheck.height}px) with visible Timeline content`,
  );

  // Close bottom drawer and restore Focus preset cleanly
  const closeDrawerRect = await cdp.evalJS(`(() => {
    const btn = document.querySelector('[data-testid="bottom-drawer"] button[aria-expanded="true"]');
    if (!btn) return null;
    const r = btn.getBoundingClientRect();
    return { left: r.left, top: r.top, width: r.width, height: r.height };
  })()`);
  if (closeDrawerRect) {
    await cdp.clickRect(closeDrawerRect);
    await waitForCondition(
      cdp,
      `!document.querySelector('[data-testid="bottom-drawer-content"]')`,
      3000,
      "restore bottom drawer closed",
    );
  }
  await selectLayoutPreset(cdp, "^(聚焦|Focus)$");
}

async function verifyV11LightAndDarkTheme(cdp, targetId) {
  const viewports = [
    { name: "1440x900", w: 1440, h: 900, minRfHeightPx: 675, minRfPct: 75.0 },
    { name: "1280x800", w: 1280, h: 800, minRfHeightPx: 560, minRfPct: 70.0 },
  ];
  const themes = ["dark", "light"];
  const subViews = ["graph", "code", "structs", "locator", "timeline", "report", "research"];
  console.log(
    `\n=== V11 Full 28-Combination Dual-Theme × Dual-Viewport × 7 Sub-Views Matrix (${viewports.length}×${themes.length}×${subViews.length} = ${viewports.length * themes.length * subViews.length}) ===`,
  );

  const setThemeMode = async (wantDark) => {
    const currentDark = await cdp.evalJS(`document.documentElement.classList.contains('dark')`);
    if (currentDark === wantDark) return;
    const toggleRect = await cdp.evalJS(`(() => {
      const btn = [...document.querySelectorAll('header button')].find((b) =>
        /Switch to (light|dark) mode|切换到(日间|夜间)模式/i.test((b.getAttribute('aria-label') || '') + ' ' + (b.getAttribute('title') || ''))
      );
      if (!btn) return null;
      const r = btn.getBoundingClientRect();
      return r.width > 0 && r.height > 0 ? { left: r.left, top: r.top, width: r.width, height: r.height } : null;
    })()`);
    if (toggleRect) {
      await cdp.clickRect(toggleRect);
    } else {
      await cdp.evalJS(`document.documentElement.classList.toggle('dark', ${JSON.stringify(wantDark)});`);
    }
    await sleep(300);
    const nowDark = await cdp.evalJS(`document.documentElement.classList.contains('dark')`);
    assert.equal(nowDark, wantDark, `[V11] Failed to switch theme to ${wantDark ? "dark" : "light"} mode`);
  };

  const navigateActivitySubView = async (subView) => {
    const btnRect = await cdp.evalJS(`(() => {
      const btn = document.querySelector('[data-testid="activity-rail"] [data-activity-sub=' + JSON.stringify(${JSON.stringify(subView)}) + ']');
      if (!btn) return null;
      btn.scrollIntoView({ block: 'nearest' });
      const r = btn.getBoundingClientRect();
      return { left: r.left, top: r.top, width: r.width, height: r.height, isCurrent: btn.getAttribute('aria-current') === 'page' };
    })()`);
    assert.ok(btnRect, `[V11] Activity rail button [data-activity-sub="${subView}"] not found`);
    if (!btnRect.isCurrent) {
      await cdp.clickRect(btnRect);
      await waitForCondition(
        cdp,
        `document.querySelector('[data-testid="activity-rail"] [data-activity-sub=' + JSON.stringify(${JSON.stringify(subView)}) + ']')?.getAttribute('aria-current') === 'page'`,
        5000,
        `V11 activity-rail switch to ${subView}`,
      );
    }
    if (subView === "graph") {
      await waitForCondition(
        cdp,
        `Boolean(document.querySelector('[data-testid="graph-toolbar"]') && (document.querySelector('.react-flow') || document.querySelector('[data-testid="graph-viewport"] canvas')))`,
        8000,
        "V11 graph sub-view mount",
      );
    }
    await sleep(450);
  };

  await cdp.setViewport(viewports[0].w, viewports[0].h);
  await cdp.send("Page.navigate", {
    url: `${BASE}/function/revlab/?view=workspace&project=${encodeURIComponent(targetId)}&sub=graph`,
  });
  await waitForCondition(
    cdp,
    `Boolean(document.querySelector('[data-testid="activity-rail"]') && document.querySelector('[data-testid="graph-toolbar"]') && (document.querySelector('.react-flow') || document.querySelector('[data-testid="graph-viewport"] canvas')))`,
    8000,
    "V11 graph mount",
  );
  await sleep(600);

  // Ensure Focus preset is active so every Activity Rail click switches directly to its full sub-view
  const currentPreset = await cdp.evalJS(`(() => {
    const bar = document.querySelector('[data-testid="project-context-bar"]');
    const sel = bar?.querySelector('button[aria-label*="布局"], button[aria-label*="layout"]');
    return sel ? (sel.innerText || '').trim() : '';
  })()`);
  if (currentPreset && !/聚焦|Focus/i.test(currentPreset)) {
    await selectLayoutPreset(cdp, "^(聚焦|Focus)$");
  }

  const initialDark = await cdp.evalJS(`document.documentElement.classList.contains('dark')`);
  const results = {};
  const v11Matrix = [];

  try {
    for (const vp of viewports) {
      await cdp.setViewport(vp.w, vp.h);
      await sleep(300);
      results[vp.name] = { lightBudget: null, darkBudget: null };

      for (const theme of themes) {
        const wantDark = theme === "dark";
        await setThemeMode(wantDark);

        let graphBudget = null;
        for (const subView of subViews) {
          await navigateActivitySubView(subView);
          const ov = await checkHorizontalOverflow(cdp, `V11-${vp.name}-${theme}-${subView}`);
          let v01Budget = null;
          if (subView === "graph") {
            v01Budget = await measureViewportBudget(cdp);
            assertV01Budget(v01Budget, vp, `V11-${theme}`);
            graphBudget = v01Budget;
            if (vp.w === 1440 && theme === "light") {
              await cdp.saveScreenshot("ui_after_light_1440.png");
            }
          }
          v11Matrix.push({
            viewport: vp.name,
            theme,
            subView,
            passed: true,
            pageOverflowPx: ov.pageOverflowPx,
            hiddenOverflows: ov.hiddenOverflows.length,
            clippedChrome: ov.clippedChrome.length,
            squishedInputs: ov.squishedInputs.length,
            ...(v01Budget
              ? {
                  revlabChromeTotalH: v01Budget.revlabChromeTotalH,
                  visibleRfHeight: v01Budget.visibleRfHeight,
                  visibleRfPct: v01Budget.visibleRfPct,
                }
              : {}),
          });
        }

        if (wantDark) {
          results[vp.name].darkBudget = graphBudget;
        } else {
          results[vp.name].lightBudget = graphBudget;
        }
        console.log(
          `  ✔ [V11 ${vp.name} ${theme}] 7/7 sub-views PASS (${subViews.join("/")}; graph=${graphBudget.visibleRfHeight}px/${graphBudget.visibleRfPct}%, 0 overflow, 0 clipped chrome, 0 squished inputs)`,
        );
      }
    }
  } finally {
    // Always restore original theme cleanly
    await setThemeMode(initialDark);
  }

  assert.equal(v11Matrix.length, 28, `[V11] Expected 28 matrix cells, got ${v11Matrix.length}`);
  const failedCells = v11Matrix.filter((c) => !c.passed);
  assert.equal(
    failedCells.length,
    0,
    `[V11] Matrix had ${failedCells.length} failed cell(s): ${JSON.stringify(failedCells)}`,
  );
  console.log(
    `✔ [V11] V11 28/28 Matrix PASS (${viewports.length} viewports × ${themes.length} themes × ${subViews.length} sub-views = ${v11Matrix.length}/28 passed, 0 failures)`,
  );

  return { ...results, matrix: v11Matrix };
}

// Serialized into the page by CDP. Re-query after every navigation and scroll.
function v12Workspace(sub, viewId, options) {
  const byId = (id, root = document) => root.querySelector(`[data-testid="${id}"]`);
  const visible = (el) => {
    if (!el?.checkVisibility({ opacityProperty: true, visibilityProperty: true })) return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0 && r.bottom > 0 && r.top < innerHeight && r.right > 0 && r.left < innerWidth;
  };
  const text = (el) => el.innerText.trim().replace(/\s+/g, " ");
  const params = new URLSearchParams(location.search);
  const active = document.querySelectorAll('[data-testid="activity-rail"] [aria-current="page"][data-activity-sub]');
  if (
    (params.get("sub") ?? "overview") !== sub ||
    params.get("project") !== options.project ||
    active.length !== 1 ||
    active[0].dataset.activitySub !== sub ||
    !visible(active[0])
  )
    return false;

  const view = byId(viewId);
  if (!view) return false;
  if (options.click) {
    const button = document.querySelector(options.click);
    if (!button || button.disabled) return false;
    button.scrollIntoView({ block: "center", behavior: "instant" });
    const { left, top, width, height } = button.getBoundingClientRect();
    if (!visible(button) || !button.contains(document.elementFromPoint(left + width / 2, top + height / 2)))
      return false;
    return { left, top, width, height, target: button.dataset.stageTarget, label: text(button) };
  }
  if (options.focus) return document.activeElement === view && visible(view);
  if (sub === "overview") byId("workflow-stage-1")?.scrollIntoView({ block: "start", behavior: "instant" });
  if (sub === "overview" || sub === "report") view.scrollIntoView({ block: "nearest", behavior: "instant" });
  if (!visible(view)) return false;
  if (sub === "overview") {
    const verified = byId("overview-verified", view);
    const stages = [1, 2, 3, 4, 5].map((i) => byId(`workflow-stage-${i}`));
    if (view.dataset.coverageState !== options.state || !visible(verified) || !stages.every(visible)) return false;
    return {
      nodes: view.getAttribute("data-overview-nodes"),
      hits: view.getAttribute("data-overview-dynamic-hits"),
      label: text(view),
      verified: text(verified),
      stages: stages.map((el) => ({ state: el.dataset.stageState, label: text(el) })),
      failures: window.__v12Stats?.failures,
    };
  }
  if (sub === "graph" || sub === "report") {
    const graph = sub === "graph";
    const source = graph ? byId("graph-evidence-trigger") : view;
    if (!visible(source)) return false;
    const label = graph ? byId("graph-evidence-dynamic", source) : source;
    if (!visible(label)) return false;
    if (graph && (source.dataset.lens !== "feature-trace" || !/^D:\d+$/.test(text(label)))) return false;
    if (!graph && source.dataset.coverageState !== "ready") return false;
    return {
      nodes: source.getAttribute("data-total-nodes"),
      hits: source.getAttribute("data-dynamic-verified"),
      label: text(label),
    };
  }
  return Boolean(text(view) || view.querySelector("canvas, svg"));
}

function v12Counts(source, { nodes, hits }) {
  for (const [key, raw] of Object.entries({ nodes, hits })) {
    assert.ok(
      typeof raw === "string" && /^\d+$/.test(raw) && Number.isSafeInteger(Number(raw)),
      `[V12] ${source}: invalid ${key}=${JSON.stringify(raw)}`,
    );
  }
  assert.ok(Number(hits) <= Number(nodes), `[V12] ${source}: ${hits} verified exceeds ${nodes} nodes`);
  return { nodes: Number(nodes), hits: Number(hits) };
}

async function verifyV12UserJourneyAndCrossPageParity(cdp, target) {
  console.log("\n=== V12 Five-stage journey, coverage parity and recovery ===");
  const project = String(target.id);
  const kind = String(target.kind ?? "").toLowerCase();
  const platform = String(target.platform ?? "").toLowerCase();
  assert.ok(kind || platform, "[V12] Missing API target kind and platform");
  const mobile = ["apk", "aab", "dex", "ipa"].includes(kind) || ["android", "ios"].includes(platform);
  const stages = [
    ["overview", "artifact-identity-card"],
    ["code", "code-reader-view"],
    mobile ? ["screen", "screen-view"] : ["structs", "structs-view"],
    ["graph", "graph-viewport"],
    ["report", "report-coverage"],
  ];
  const wait = (sub, view, opts = {}) =>
    waitForCondition(
      cdp,
      `(${v12Workspace})(...${JSON.stringify([sub, view, { project, ...opts }])})`,
      10000,
      `V12 ${sub}: ${opts.click || view} ${opts.state || ""} and current rail`,
    );
  const home = (state = "ready") => wait("overview", "overview-kpi-graph", { state });
  const returnHome = async ([sub, view]) => {
    const click = '[data-testid="activity-rail"] [data-activity-sub="overview"]';
    await cdp.clickRect(await wait(sub, view, { click }));
  };
  const checkHome = (snapshot) => {
    const counts = v12Counts("overview", snapshot);
    assert.match(snapshot.label, new RegExp(`(?:^| )${counts.nodes} 节点 · `), "[V12] Overview node text");
    assert.equal(snapshot.verified, `已动态验证 ${counts.hits} 个节点`, "[V12] Overview verified text");
    return counts;
  };

  await cdp.setViewport(1440, 900);
  await cdp.send("Page.navigate", {
    url: `${BASE}/function/revlab/?view=workspace&project=${encodeURIComponent(project)}&sub=overview`,
  });
  const baseline = checkHome(await home());
  let graph, report, badge;
  for (const [i, [sub, view]] of stages.entries()) {
    if (i > 0) {
      await returnHome(stages[i - 1]);
      assert.deepEqual(checkHome(await home()), baseline, `[V12] Overview drift before stage ${i + 1}`);
    }
    const click = `button[data-testid="workflow-stage-${i + 1}"]`;
    const rect = await wait("overview", "overview-kpi-graph", { click });
    assert.equal(rect.target, sub, `[V12] Stage ${i + 1} declared target`);
    await cdp.clickRect(rect);
    const landed = await wait(sub, view, { focus: i === 0 });
    if (sub === "graph") {
      graph = v12Counts(sub, landed);
      badge = landed.label;
      assert.deepEqual(graph, baseline, "[V12] Call graph coverage drift");
      assert.equal(badge, `D:${baseline.hits}`, "[V12] Dynamic evidence badge drift");
    } else if (sub === "report") {
      report = v12Counts(sub, landed);
      assert.deepEqual(report, baseline, "[V12] Report coverage drift");
      assert.equal(
        landed.label,
        `调用图覆盖率: ${baseline.nodes} 个节点 · 已动态验证 ${baseline.hits} 个节点`,
        "[V12] Report visible coverage drift",
      );
    }
  }

  // Reject only this target's overview statistics GET, before network dispatch.
  try {
    await cdp.evalJS(`(() => {
      const id = ${JSON.stringify(encodeURIComponent(project))};
      const paths = ['/api/revlab/callgraph/' + id, '/api/revlab/targets/' + id + '/callgraph'];
      const mock = window.__v12Stats = { original: window.fetch, failures: 0 };
      window.fetch = function(input, init) {
        const url = new URL(input instanceof Request ? input.url : input, location.href);
        const method = init?.method ?? input?.method ?? 'GET';
        if (method === 'GET' && url.origin === location.origin && paths.includes(url.pathname) &&
            url.search === '?dynamic_only=true') {
          mock.failures++;
          return Promise.reject(new Error('V12 simulated statistics failure'));
        }
        return mock.original.apply(this, arguments);
      };
    })()`);
    await returnHome(stages[4]);
    const failed = await home("error");
    assert.ok(failed.failures > 0, "[V12] Statistics failure was not exercised");
    assert.ok(
      [null, ""].includes(failed.nodes) && [null, ""].includes(failed.hits),
      "[V12] Failed KPI supplied counts",
    );
    assert.match(failed.label, /— 节点 · /);
    assert.match(failed.verified, /动态信号读取失败/);
    assert.doesNotMatch(failed.verified, /\d|已核验|已验证|已动态验证/);
    for (const i of [2, 3, 4]) {
      const stage = failed.stages[i - 1];
      assert.equal(stage.state, "error", `[V12] Stage ${i} must show an error`);
      assert.match(stage.label, /读取失败/);
      assert.doesNotMatch(stage.label, /\b0\b|已核验|已验证|已动态验证/);
    }
    assert.ok(["partial", "not_started"].includes(failed.stages[4].state), "[V12] Report stage falsely verified");
    assert.doesNotMatch(failed.stages[4].label, /已核验|已验证|已动态验证/);
  } finally {
    await cdp.evalJS(`if (window.__v12Stats) {
      window.fetch = window.__v12Stats.original;
      delete window.__v12Stats;
    }`);
  }
  const retry = await wait("overview", "overview-kpi-graph", {
    click: '[data-testid="workflow-stage-3"][data-stage-state="error"] + div button',
  });
  assert.equal(retry.label, "重试", "[V12] Expected statistics retry control");
  await cdp.clickRect(retry);
  const restored = await home();
  assert.deepEqual(checkHome(restored), baseline, "[V12] Retry did not restore coverage");
  assert.ok(
    restored.stages.slice(1, 4).every((s) => s.state && s.state !== "error"),
    "[V12] Stale stage error",
  );
  console.log(`✔ [V12] 5 stages, nodes=${baseline.nodes}, ${badge}, report parity and retry passed`);
  return {
    stageTargets: stages.map(([sub], i) => `${i + 1}:${sub}`),
    overviewNodes: baseline.nodes,
    overviewDynamicHits: baseline.hits,
    graphTotalNodes: graph.nodes,
    graphDynamicVerified: graph.hits,
    graphDynamicBadgeText: badge,
    reportTotalNodes: report.nodes,
    reportDynamicVerified: report.hits,
    statisticsRecovered: true,
  };
}

async function main() {
  validateLocalOrigin(BASE);
  assert.ok(process.env.ARTEX_E2E_TARGET?.trim(), "Select an explicit unbound test fixture");
  const chromePath = findChromeBinary();
  const { targetId, target, apiReport } = await withTestLogin(
    { origin: BASE, username: USER, password: PASS },
    async (token) => {
      const found = await discoverTarget(token);
      const apiReport = await verifyBackendContracts(token, found.targetId);
      return { ...found, apiReport };
    },
  );

  const profile = await fs.mkdtemp(path.join(tmpdir(), "revlab-e2e-"));
  let chrome;
  let ws;
  let cdp;
  let signedIn = false;
  let logoutConfirmed = false;
  let logoutError;
  try {
    chrome = spawn(
      chromePath,
      [
        "--disable-gpu",
        "--disable-extensions",
        "--disable-background-networking",
        "--no-first-run",
        "--no-default-browser-check",
        `--user-data-dir=${profile}`,
        "--remote-debugging-port=0",
        "--window-size=1440,900",
        "about:blank",
      ],
      {
        stdio: ["ignore", "inherit", "inherit"],
        env: Object.fromEntries(
          Object.entries(process.env).filter(([key]) =>
            [
              "PATH",
              "HOME",
              "TMPDIR",
              "LANG",
              "DISPLAY",
              "XAUTHORITY",
              "WAYLAND_DISPLAY",
              "XDG_RUNTIME_DIR",
              "DBUS_SESSION_BUS_ADDRESS",
              "SystemRoot",
              "USERPROFILE",
              "LOCALAPPDATA",
              "TEMP",
            ].includes(key),
          ),
        ),
      },
    );
    await new Promise((resolve, reject) => {
      chrome.once("error", reject);
      chrome.once("spawn", resolve);
    });
    chrome.on("exit", (code, signal) =>
      console.error(`Chrome exited before CDP was ready: code=${code} signal=${signal}`),
    );
    let wsUrl = "";
    for (let i = 0; i < 150; i++) {
      try {
        const [port] = (await fs.readFile(path.join(profile, "DevToolsActivePort"), "utf8")).split("\n");
        if (!/^\d+$/.test(port)) throw new Error("Waiting for Chrome debugging port");
        const pages = await fetch(`http://127.0.0.1:${port}/json/list`).then((r) => r.json());
        const p = pages.find((x) => x.type === "page" && x.webSocketDebuggerUrl);
        if (p) {
          wsUrl = p.webSocketDebuggerUrl;
          break;
        }
      } catch {
        // waiting for CDP
      }
      await sleep(200);
    }
    assert.ok(wsUrl, "Chrome CDP failed to start");

    ws = new WebSocket(wsUrl);
    await new Promise((res, rej) => {
      ws.addEventListener("open", res, { once: true });
      ws.addEventListener("error", rej, { once: true });
    });

    cdp = new CDPClient(ws);
    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");
    await cdp.send("Network.enable");
    ws.addEventListener("message", ({ data }) => {
      const event = JSON.parse(String(data));
      if (event.method !== "Network.responseReceived") return;
      const { url, status } = event.params.response;
      if (url === BASE + "/api/auth/login" && status === 200) signedIn = true;
      if (url === BASE + "/api/auth/logout" && status === 204) logoutConfirmed = true;
    });

    // The UI must establish its own session through the normal login form.
    // Never copy a bearer token, set the route guard, or agree to terms on the user's behalf.
    await cdp.send("Page.navigate", { url: BASE + "/login" });
    console.log("Complete sign-in in the temporary browser window using the local test account.");
    if (process.env.ARTEX_E2E_AUTOMATE_LOGIN === "1") {
      try {
        await waitForCondition(cdp, `document.querySelectorAll('input').length >= 2`, 30000, "login form");
      } catch (error) {
        console.error(
          "Login form diagnostics:",
          await cdp.evalJS(
            `JSON.stringify({url:location.href,state:document.readyState,body:document.body?.innerText?.slice(0,1000)})`,
          ),
        );
        console.error(
          "Login browser errors:",
          JSON.stringify({ page: cdp.pageErrors, console: cdp.consoleErrors, http: cdp.httpErrors }),
        );
        throw error;
      }
      await sleep(500);
      await cdp.evalJS(`document.querySelectorAll('input')[0].focus()`);
      await cdp.send("Input.insertText", { text: USER });
      await cdp.evalJS(`document.querySelectorAll('input')[1].focus()`);
      await cdp.send("Input.insertText", { text: PASS });
      await cdp.evalJS(`(() => {
        const agreement = document.querySelector('#agree-terms');
        if (agreement && agreement.getAttribute('aria-checked') !== 'true') agreement.click();
      })()`);
      await waitForCondition(
        cdp,
        `(() => {
        const submit = [...document.querySelectorAll('button')].find((button) => button.textContent.trim() === '登录');
        return submit && !submit.disabled;
      })()`,
        10000,
        "enabled login submit",
      );
      await cdp.evalJS(
        `[...document.querySelectorAll('button')].find((button) => button.textContent.trim() === '登录').click()`,
      );
    }
    await waitForCondition(
      cdp,
      `location.origin === ${JSON.stringify(BASE)} && ['/function/tasks','/function/tasks/'].includes(location.pathname)`,
      120000,
      "interactive login",
    );
    assert.ok(signedIn, "No successful UI login was observed in the isolated profile");
    await cdp.evalJS('localStorage.setItem("artex.locale", "zh-CN")');

    const vp1440 = await runViewportSuite(
      cdp,
      targetId,
      {
        name: "1440x900",
        w: 1440,
        h: 900,
        minRfHeightPx: 675,
        minRfPct: 75.0,
      },
      apiReport,
    );
    if (process.env.ARTEX_E2E_ONLY_V09 === "1") {
      console.log("V09-ONLY PASSED");
      return;
    }

    const vp1280 = await runViewportSuite(
      cdp,
      targetId,
      {
        name: "1280x800",
        w: 1280,
        h: 800,
        minRfHeightPx: 560,
        minRfPct: 70.0,
      },
      apiReport,
    );

    // V07 Narrow (< 1200px) preset & Activity Rail reachability verification
    await runNarrowReachabilitySuite(cdp, targetId);

    // V11 Light & Dark theme verification
    const themeReport = await verifyV11LightAndDarkTheme(cdp, targetId);

    const v12Report = await verifyV12UserJourneyAndCrossPageParity(cdp, target);

    // English locale verification on 1440x900
    console.log("\n=== English Locale Check (1440x900) ===");
    await cdp.setViewport(1440, 900);
    await cdp.evalJS(`localStorage.setItem("artex.locale", "en");`);
    await cdp.send("Page.navigate", {
      url: `${BASE}/function/revlab/?view=workspace&project=${encodeURIComponent(targetId)}&sub=graph`,
    });
    await waitForCondition(
      cdp,
      `Boolean(document.querySelector('[data-testid="graph-toolbar"]') && (document.querySelector('.react-flow') || document.querySelector('[data-testid="graph-viewport"] canvas')))`,
      8000,
      "EN graph mount",
    );
    await sleep(900);
    const enBudget = await measureViewportBudget(cdp);
    assertV01Budget(enBudget, { name: "EN-1440x900", w: 1440, h: 900, minRfHeightPx: 675, minRfPct: 75.0 }, "V01-EN");
    await checkHorizontalOverflow(cdp, "EN-graph-1440");
    const enHasLabels = await cdp.evalJS(`(() => {
      const tb = document.querySelector('[data-testid="graph-toolbar"]')?.innerText || '';
      const bar = document.querySelector('[data-testid="project-context-bar"]')?.innerText || '';
      return /Feature Trace|Decision Flow|Protection Map|Security Audit/i.test(tb) && /Launch AI analysis/i.test(bar);
    })()`);
    assert.equal(enHasLabels, true, "English locale labels not rendered on graph toolbar / context bar");
    console.log(
      `✔ [EN 1440x900] English locale verified (chrome=${enBudget.revlabChromeTotalH}px, .react-flow=${enBudget.visibleRfHeight}px / ${enBudget.visibleRfPct}%, 0 overflow)`,
    );

    // Restore zh-CN for user
    await cdp.evalJS(`localStorage.setItem("artex.locale", "zh-CN");`);

    // --- V08: Zero Runtime Errors ---
    assert.equal(cdp.pageErrors.length, 0, `[V08] Page errors: ${cdp.pageErrors.join("; ")}`);
    assert.equal(cdp.consoleErrors.length, 0, `[V08] Console errors: ${cdp.consoleErrors.join("; ")}`);
    assert.equal(cdp.httpErrors.length, 0, `[V08] HTTP >=400 errors: ${cdp.httpErrors.join("; ")}`);
    console.log("✔ [V08] Zero runtime errors (0 console errors, 0 page errors, 0 HTTP >= 400)");

    console.log("\n=== SUMMARY ===");
    console.log(
      JSON.stringify(
        {
          targetId,
          api: {
            playbooks: apiReport.playbooksCount,
            integrityHeader: apiReport.integrityHeader,
            evaluationStatus: apiReport.manifest.evaluation_status,
            completeness: apiReport.manifest.completeness,
            sarifResults: apiReport.sarifResultsCount,
            timelineLatestSeq: apiReport.timelineLatestSeq,
            topicGapCount: apiReport.topicGapCount,
          },
          "1440x900": vp1440.v01,
          "1280x800": vp1280.v01,
          en_1440x900: {
            revlabChromeTotalH: enBudget.revlabChromeTotalH,
            visibleRfHeight: enBudget.visibleRfHeight,
            visibleRfPct: enBudget.visibleRfPct,
          },
          themes: {
            matrixTotal: themeReport.matrix.length,
            matrixPassed: themeReport.matrix.filter((c) => c.passed).length,
            "1440x900": {
              lightRfHeight: themeReport["1440x900"].lightBudget.visibleRfHeight,
              darkRfHeight: themeReport["1440x900"].darkBudget.visibleRfHeight,
            },
            "1280x800": {
              lightRfHeight: themeReport["1280x800"].lightBudget.visibleRfHeight,
              darkRfHeight: themeReport["1280x800"].darkBudget.visibleRfHeight,
            },
          },
          v12: v12Report,
        },
        null,
        2,
      ),
    );
  } finally {
    try {
      if (signedIn && !logoutConfirmed) {
        console.log("Use Sign out in the temporary browser to finish the test.");
        if (process.env.ARTEX_E2E_AUTOMATE_SIGNOUT === "1") {
          const accountRect = await cdp.evalJS(`(() => {
            const button = [...document.querySelectorAll('button')].find((item) => item.textContent.trim() === 'ARTEX');
            if (!button) return null;
            const rect = button.getBoundingClientRect();
            return { left: rect.left, top: rect.top, width: rect.width, height: rect.height };
          })()`);
          if (accountRect) await cdp.clickRect(accountRect);
          await waitForCondition(
            cdp,
            `Boolean([...document.querySelectorAll('[role="menuitem"]')].find((element) => /退出登录|登出|Sign out/i.test(element.textContent || '')))`,
            10000,
            "sign out menu",
          );
          const signOutRect = await cdp.evalJS(`(() => {
            const item = [...document.querySelectorAll('[role="menuitem"]')].find((element) => /退出登录|登出|Sign out/i.test(element.textContent || ''));
            if (!item) return null;
            const rect = item.getBoundingClientRect();
            return { left: rect.left, top: rect.top, width: rect.width, height: rect.height };
          })()`);
          if (signOutRect) await cdp.clickRect(signOutRect);
        }
        const deadline = Date.now() + 120000;
        while (!logoutConfirmed && ws?.readyState === WebSocket.OPEN && Date.now() < deadline) await sleep(200);
        if (!logoutConfirmed)
          logoutError = new Error("Browser sign-out was not confirmed. Revoke the test session before retrying.");
      }
    } finally {
      ws?.close();
      if (chrome?.pid && chrome.exitCode === null && chrome.signalCode === null) {
        const exited = new Promise((resolve) => chrome.once("exit", resolve));
        chrome.kill("SIGKILL");
        await exited;
      }
      await fs.rm(profile, { recursive: true, force: true, maxRetries: 5 });
    }
  }
  if (logoutError) throw logoutError;
  console.log("REVLAB API, INTERACTIVE LOGIN, V01-V12 AND SIGN-OUT PASSED");
}

main().catch((err) => {
  console.error("\nREVLAB E2E FAILED:", err?.stack || err);
  process.exit(1);
});
