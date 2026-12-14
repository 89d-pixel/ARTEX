// REVIEW_URL=http://127.0.0.1:5173/ REVIEW_SCREENSHOT_DIR=/tmp/review node web/scripts/test-text-review-browser.mjs
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { existsSync } from "node:fs";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";

const url = process.env.REVIEW_URL ?? "";
assert.match(
  url,
  /^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}(?:\/function\/workspace)?\/?$/,
  "Expected REVIEW_URL=http://127.0.0.1:PORT/",
);
const expectedLocation = new URL(url).href;
const screenshots = process.env.REVIEW_SCREENSHOT_DIR || process.env.ARTEX_E2E_SCREENSHOT_DIR;
const chromePath = [
  process.env.REVIEW_CHROME,
  process.env.ARTEX_E2E_CHROME,
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
  "/Applications/Chromium.app/Contents/MacOS/Chromium",
  "/usr/bin/google-chrome",
  "/usr/bin/google-chrome-stable",
  "/usr/bin/chromium",
  "/usr/bin/chromium-browser",
].find((file) => file && existsSync(file));
assert.ok(chromePath, "Set REVIEW_CHROME to the local Chrome executable");
assert.equal(typeof WebSocket, "function", "Use Node with built-in WebSocket support");

async function waitFor(label, check) {
  const deadline = Date.now() + 10000;
  do {
    const value = await check();
    if (value) return value;
    await sleep(80);
  } while (Date.now() < deadline);
  throw new Error(`Timed out waiting for ${label}`);
}

function client(socket) {
  let sequence = 0;
  const pending = new Map();
  socket.addEventListener("message", ({ data }) => {
    const { id, error, result } = JSON.parse(data);
    pending.get(id)?.(error, result);
  });
  socket.addEventListener("close", () => {
    for (const finish of pending.values()) finish({ message: "Chrome disconnected" });
  });
  return (method, params = {}, sessionId) =>
    new Promise((resolve, reject) => {
      const id = ++sequence;
      const timer = setTimeout(() => finish({ message: "timeout" }), 12000);
      function finish(error, result) {
        clearTimeout(timer);
        pending.delete(id);
        if (error) reject(new Error(`${method}: ${error.message}`));
        else resolve(result);
      }
      pending.set(id, finish);
      socket.send(JSON.stringify({ id, method, params, sessionId }));
    });
}

// Only this fixed helper runs in the page. Fixture text is sent via Input.insertText.
async function interact(action, name, expected) {
  const visible = (el) => el.getClientRects().length && getComputedStyle(el).visibility === "visible";
  const id = name.startsWith("catalog-") ? name : "review-" + name;
  const elements = [...document.querySelectorAll(`[data-testid="${id}"]`)].filter(visible);
  const disabled = (el) => el.matches(':disabled, [aria-disabled="true"]');
  const el = elements[0];
  if (action === "layout") {
    await document.fonts.ready;
    await new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)));
    const nodes = new Set([document.documentElement, document.body]);
    for (const item of document.querySelectorAll('[data-testid^="review-"],[data-testid^="catalog-"]')) {
      if (!visible(item)) continue;
      for (let node = item; node && !nodes.has(node); node = node.parentElement) nodes.add(node);
    }
    const overflow = [];
    for (const node of nodes) {
      const { left, right } = node.getBoundingClientRect();
      if (left < -1 || right > innerWidth + 1 || (node.clientWidth && node.scrollWidth > node.clientWidth + 1)) {
        overflow.push([node.dataset.testid || node.tagName, left, right, node.clientWidth, node.scrollWidth]);
      }
    }
    return { width: innerWidth, overflow };
  }
  if (!el) return false;
  switch (action) {
    case "state":
      return el.dataset.state === expected;
    case "contains":
      return el.innerText.includes(expected);
    case "snapshot": {
      if (disabled(el)) return false;
      const create = URL.createObjectURL,
        click = HTMLAnchorElement.prototype.click;
      let blob;
      try {
        URL.createObjectURL = (value) => {
          blob = value;
          return "blob:review-test";
        };
        HTMLAnchorElement.prototype.click = () => {};
        el.click();
      } finally {
        URL.createObjectURL = create;
        HTMLAnchorElement.prototype.click = click;
      }
      if (!blob) throw Error("report did not download");
      return JSON.parse(await blob.text());
    }
    case "readonly":
      return el.readOnly;
    case "visible":
      return true;
    case "disabled":
      return disabled(el);
    case "version":
      return new RegExp(`v${expected}(?!\\d)`, "i").test(el.textContent);
    case "text":
      return el.value ?? el.innerText;
    case "collection": {
      const active = document.querySelector('[data-testid="review-book-' + expected + '"][aria-pressed="true"]');
      if (!active) return false;
      const articles = [...el.querySelectorAll("article")];
      if (articles.length !== 2) return false;
      const contents = articles.map((row) => row.querySelector("pre")?.innerText);
      if (contents.some((body) => !body) || !contents.every((body) => el.innerText.includes(body))) return false;
      return { contents, label: el.innerText };
    }
    case "focus":
      if (disabled(el) || el.readOnly) return false;
      el.focus();
      el.select();
      return document.activeElement === el;
    case "click": {
      const buttons = elements.filter((item) => !disabled(item));
      // A resolved change may either stay in the list or disappear.
      const button =
        name === "reject" ? buttons.at(-1) : buttons.find((item) => !expected || item.textContent.includes(expected));
      if (!button) return false;
      button.scrollIntoView({ block: "nearest", behavior: "instant" });
      button.click();
      return true;
    }
  }
}

async function review(send, width, height) {
  await send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: false });
  await send("Page.enable");
  async function navigate(method, params) {
    const previous = (await send("Page.getFrameTree")).frameTree.frame.loaderId;
    const { errorText } = await send(method, params);
    assert.ok(!errorText, errorText);
    await waitFor("new local document", async () => {
      const { frame } = (await send("Page.getFrameTree")).frameTree;
      return frame.loaderId !== previous && frame.url === expectedLocation;
    });
  }
  const ui = (action, name, expected) =>
    waitFor(`${width}px ${action} review-${name} ${expected ?? ""}`, async () => {
      const { result, exceptionDetails } = await send("Runtime.evaluate", {
        expression: `(${interact})(...${JSON.stringify([action, name, expected])})`,
        awaitPromise: true,
        returnByValue: true,
      });
      if (exceptionDetails) throw new Error(exceptionDetails.exception?.description || exceptionDetails.text);
      return result.value;
    });
  const click = (name, match) => ui("click", name, match);
  async function fill(name, text) {
    await ui("focus", name);
    await send("Input.insertText", { text });
    assert.equal(await ui("text", name), text);
  }
  async function layout(stage) {
    const metrics = await ui("layout", stage);
    if (screenshots) {
      await mkdir(screenshots, { recursive: true });
      const { data } = await send("Page.captureScreenshot", { format: "png" });
      await writeFile(join(screenshots, `review-${width}-${stage}.png`), Buffer.from(data, "base64"));
    }
    assert.equal(metrics.width, width);
    assert.deepEqual(metrics.overflow, [], `${width}px ${stage} overflow: ${JSON.stringify(metrics.overflow)}`);
  }

  const title = "周末读书会";
  const before = ["周六上午见面。", "请带一本书。", "地点在书店。"];
  const after = ["周日上午见面。", before[1], "地点在公园。"];
  await navigate("Page.navigate", { url });
  await click("open");
  await fill("title", title);
  await fill("before", before.join("\n"));
  await fill("after", after.join("\n"));
  await layout("input");
  await click("compare");
  await ui("visible", "accept");
  await layout("compare");
  await click("annotate");
  await fill("section", "确定的新时间");
  await click("accept");
  await click("reject");
  await click("result");
  const text = await ui("text", "text");
  assert.equal(text.replace(/[\d\s]+/g, ""), after[0] + before[1] + before[2], `Unexpected result: ${text}`);
  await layout("result");
  await click("save");
  await ui("version", "version", 1);
  await click("lock");
  await ui("version", "version", 2);
  await navigate("Page.reload", { ignoreCache: true });
  await click("open");
  if (width < 768) await click("library");
  await click("doc", title);
  await ui("visible", "unlock");
  await ui("version", "version", 2);
  await layout("locked");
  await click("note");
  assert.equal(await ui("text", "section-note"), "确定的新时间");
  await click("note-source");
  assert.ok((await ui("text", "text")).includes(before[0]));
  await click("unlock");
  await ui("visible", "lock");
  await ui("disabled", "save");
  await layout("unlocked");
  await ui("version", "version", 3);
  await click("edit");
  await fill("title", "测试历史");
  await click("save");
  await ui("version", "version", 4);
  await click("history");
  await click("history-1");
  await click("restore-1");
  await ui("version", "version", 5);
  assert.equal(await ui("text", "title"), title);
  await ui("visible", "history-4");
  if (width < 768) await click("library");
  await fill("search", "公园");
  await click("hit");
  assert.ok((await ui("text", "text")).includes(after[2]));
  await layout("search");
  if (width < 768) await click("library");
  await click("new");
  await fill("title", "02 · Agenda");
  await fill("before", "原定议程");
  await fill("after", "候选议程");
  await click("save");
  await ui("version", "version", 1);
  await click("collection");
  const { label: book, contents: revised } = await ui("collection", "book-text", "after");
  assert.deepEqual(revised, ["候选议程", after.join("\n")]);
  assert.ok(book.includes("02 · Agenda · v1") && book.includes(title + " · v5"));
  assert.ok(book.indexOf("02 · Agenda") < book.indexOf(title));
  assert.ok(book.includes("候选议程") && book.includes(after[2]));
  await click("book-result");
  const { label: approved, contents: reviewed } = await ui("collection", "book-text", "result");
  assert.deepEqual(reviewed, ["原定议程", [after[0], before[1], before[2]].join("\n")]);
  assert.ok(approved.includes("原定议程") && approved.includes(before[2]) && approved.includes(after[0]));
  assert.ok(!approved.includes("候选议程") && !approved.includes(after[2]));
  await layout("collection");
  await click("book-notes");
  const notes = await ui("collection", "book-text", "notes");
  assert.ok(notes.contents[1].includes("确定的新时间"));
  await click("book-open");
  assert.equal(await ui("text", "title"), "02 · Agenda");
  await click("outcome");
  await fill("question", "议题是什么？");
  await fill("answer", "原议题");
  await click("save");
  await ui("version", "version", 2);
  await ui("disabled", "confirm-answer");
  await fill("source-line", "1");
  await click("save");
  await ui("version", "version", 3);
  await click("confirm-answer");
  await ui("version", "version", 4);
  await ui("disabled", "confirm-answer");
  const reviewedLabel = await ui("text", "outcome-state");
  await layout("outcome");
  await click("open-source");
  assert.ok((await ui("text", "text")).includes("原定议程"));
  await click("outcome");
  await fill("conflict", "日期未确认");
  await ui("disabled", "export-answer");
  assert.notEqual(await ui("text", "outcome-state"), reviewedLabel);
  await click("save");
  await ui("version", "version", 5);
  await ui("disabled", "confirm-answer");
  await click("history");
  await click("history-4");
  await click("restore-4");
  await ui("version", "version", 6);
  await click("outcome");
  assert.equal(await ui("text", "answer"), "原议题");
  assert.notEqual(await ui("text", "outcome-state"), reviewedLabel);
  await click("confirm-answer");
  await ui("version", "version", 7);
  assert.equal(await ui("text", "outcome-state"), reviewedLabel);
  await click("catalog");
  await click("catalog-example");
  await ui("visible", "catalog-feature");
  await layout("catalog");
  const all = await ui("snapshot", "catalog-report");
  assert.equal(all.scope, "catalog");
  assert.equal(all.features.length, 2);
  await click("catalog-feature", "Next meeting");
  await ui("visible", "outcome-panel");
  await click("catalog-source");
  await click("catalog-cite");
  await fill("answer", "Saturday at 10:00");
  await click("catalog-save");
  await click("confirm-answer");
  await ui("state", "outcome-state", "reviewed");
  const single = await ui("snapshot", "catalog-report");
  assert.equal(single.scope, "feature");
  assert.equal(single.features.length, 1);
  assert.equal(single.features[0].status, "reviewed");
  assert.equal(single.features[0].source.line, 1);
  assert.equal(single.modules.length, 1);
  assert.ok(!JSON.stringify(single).includes("reading-plan"));
  await layout("focused");
  await click("catalog-document");
  await ui("readonly", "before");
  await ui("readonly", "title");
  const original = await ui("text", "before");
  const replacement = "The reading club meets at 10:00 this Saturday.";
  await fill("after", replacement);
  await click("save");
  await ui("version", "version", 3);
  await click("return-feature");
  await ui("disabled", "confirm-answer");
  const pending = await ui("snapshot", "catalog-report");
  assert.equal(pending.features[0].document.pending, 1);
  assert.equal(pending.features[0].document.reviewedText, original);
  assert.notEqual(pending.features[0].status, "reviewed");
  await click("catalog-document");
  await click("compare");
  await click("accept");
  await layout("bound-diff");
  await click("save");
  await ui("version", "version", 4);
  await click("history");
  await ui("visible", "history-2");
  await click("return-feature");
  await click("confirm-answer");
  await ui("state", "outcome-state", "reviewed");
  const acceptedDoc = await ui("snapshot", "catalog-report");
  assert.equal(acceptedDoc.features[0].version, 5);
  assert.deepEqual(acceptedDoc.features[0].document, {
    accepted: 1,
    rejected: 0,
    pending: 0,
    reviewedText: replacement,
  });
  assert.equal(acceptedDoc.features[0].source.text, original);
  assert.equal(acceptedDoc.features[0].answer, "Saturday at 10:00");
  assert.equal(acceptedDoc.features.length, 1);
  await click("catalog-assistant");
  await layout("assistant");
  await click("catalog-all");
  await ui("contains", "catalog-count", "1/2");
  await click("catalog-close");
  await click("catalog");
  await ui("contains", "catalog-count", "1/2");
  await click("catalog-feature", "Reading plan");
  await ui("state", "outcome-state", "unanswered");
  console.log(`PASS text review ${width}x${height}`);
}

async function main() {
  const profile = await mkdtemp(join(tmpdir(), "text-review-"));
  let chrome, socket, cdp, exited;
  try {
    chrome = spawn(
      chromePath,
      [
        "--headless=new",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
        "--disable-sync",
        "--no-proxy-server",
        "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
        `--user-data-dir=${profile}`,
        "--remote-debugging-port=0",
        "about:blank",
      ],
      { stdio: "ignore" },
    );
    await once(chrome, "spawn");
    exited = once(chrome, "exit");
    const address = await waitFor("Chrome debugging port", async () => {
      assert.ok(chrome.exitCode === null && chrome.signalCode === null, "Chrome exited during startup");
      const file = await readFile(join(profile, "DevToolsActivePort"), "utf8").catch((error) => {
        if (error.code !== "ENOENT") throw error;
        return "";
      });
      const [port, path] = file.split(/\r?\n/);
      if (/^\d+$/.test(port) && path?.startsWith("/devtools/browser/")) return `ws://127.0.0.1:${port}${path}`;
    });
    socket = new WebSocket(address);
    await once(socket, "open", { signal: AbortSignal.timeout(10000) });
    cdp = client(socket);
    for (const [width, height] of [
      [1440, 900],
      [390, 844],
    ]) {
      const { browserContextId } = await cdp("Target.createBrowserContext");
      const { targetId } = await cdp("Target.createTarget", { url: "about:blank", browserContextId });
      const { sessionId } = await cdp("Target.attachToTarget", { targetId, flatten: true });
      await review((method, params) => cdp(method, params, sessionId), width, height);
      await cdp("Target.disposeBrowserContext", { browserContextId });
    }
  } finally {
    if (cdp && socket.readyState === WebSocket.OPEN) await cdp("Browser.close").catch(() => {});
    socket?.close();
    if (exited && !(await Promise.race([exited, sleep(3000, false, { ref: false })]))) {
      chrome.kill("SIGKILL");
      await exited;
    }
    await rm(profile, { recursive: true, force: true, maxRetries: 5 });
  }
}

await main();
