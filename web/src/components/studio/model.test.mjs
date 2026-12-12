import { act, createElement } from "react";

import { createRoot } from "react-dom/client";
import { renderToString } from "react-dom/server";

import { auth } from "../../lib/auth.ts";
import { NOTEBOOK_KEY, subscribeNotebook, useNotebook } from "./model.ts";
import assert from "node:assert/strict";
import test from "node:test";

const user = { id: "1", username: "甲:/%" };
const userKey = `${NOTEBOOK_KEY}:user:${encodeURIComponent(user.username)}`;
const previewKey = `${NOTEBOOK_KEY}:preview`;
const empty = { projects: [], projectId: "", lineId: "" };
const entry = {
  id: "e",
  title: "摘要",
  body: "记录",
  source: "notes.md",
  kind: "fact",
  createdAt: "2026-01-01T00:00:00.000Z",
};

function book(title, entries = [entry]) {
  return {
    projects: [
      { id: "a", title: "目录", lines: [] },
      {
        id: "b",
        title,
        targetId: "doc",
        lines: [
          { id: "x", title: "问题", entries: [] },
          { id: "y", title: "摘录", entries },
        ],
      },
    ],
    projectId: "b",
    lineId: "y",
  };
}

function encode(value) {
  return JSON.stringify({ version: 1, book: value });
}

function browser(t) {
  const data = new Map();
  const storage = { getItem: t.mock.fn((key) => data.get(key) ?? null), setItem: (key, value) => data.set(key, value) };
  const win = Object.assign(new EventTarget(), {
    localStorage: storage,
    navigator: {},
    document: new EventTarget(),
    user,
  });
  globalThis.window = win;
  const subscriptions = [];
  t.after(() => {
    for (const close of subscriptions) close();
    delete globalThis.window;
  });
  t.mock.method(auth, "getCurrentUser", () => win.user);
  function open(mode) {
    const tab = {};
    const close = subscribeNotebook((state) => Object.assign(tab, state), mode);
    subscriptions.push(close);
    return Object.assign(tab, { close });
  }
  function change(key, newValue, oldValue = data.get(key) ?? null) {
    if (key === null) data.clear();
    else if (newValue === null) data.delete(key);
    else data.set(key, newValue);
    win.dispatchEvent(Object.assign(new Event("storage"), { key, newValue, oldValue }));
  }
  return { data, storage, win, open, change };
}

test("server render is empty and not ready without browser globals", () => {
  function Reader({ mode }) {
    const state = useNotebook(mode);
    assert.deepEqual(state.book, empty);
    assert.equal(state.ready, false);
    assert.equal(state.error, "");
    return null;
  }
  renderToString(createElement(Reader));
  renderToString(createElement(Reader, { mode: "preview" }));
});

test("a mounted hook never renders the old namespace when switching modes or accounts", async (t) => {
  const { win, data } = browser(t);
  data.set(userKey, encode(book("个人")));
  data.set(previewKey, encode(book("预览")));
  // The reader renders no DOM children; React only needs an event target for its root.
  win.HTMLIFrameElement = class {};
  win.document.defaultView = win;
  const container = Object.assign(new EventTarget(), { nodeType: 1, tagName: "DIV", ownerDocument: win.document });
  const root = createRoot(container);
  const frames = [];
  function Reader({ mode }) {
    frames.push(useNotebook(mode));
    return null;
  }
  async function render(mode, expected) {
    frames.length = 0;
    await act(() => root.render(createElement(Reader, { mode })));
    for (const state of frames) assert.deepEqual(state.book, state.ready ? expected : empty);
    assert.equal(frames.at(-1).ready, true);
    return frames.at(-1);
  }
  globalThis.IS_REACT_ACT_ENVIRONMENT = true;
  try {
    const first = await render(undefined, book("个人"));
    await render("preview", book("预览"));
    first.update(book("过期"));
    await render(undefined, book("个人"));
    win.user = { id: user.id, username: "其他人" };
    const changed = await render(undefined, empty);
    assert.match(changed.error, /用户/);
    assert.equal(data.get(userKey), encode(book("个人")));
    assert.equal(data.get(previewKey), encode(book("预览")));
  } finally {
    await act(() => root.unmount());
    delete globalThis.IS_REACT_ACT_ENVIRONMENT;
  }
});

test("starts empty, then round-trips every entry kind and last selection without persisting extra fields", (t) => {
  const { open, data } = browser(t);
  const tab = open();
  assert.equal(tab.ready, true);
  assert.deepEqual(tab.book, empty);
  assert.equal(data.size, 0);
  const entries = ["fact", "hypothesis", "conflict", "todo", "checkpoint"].map((kind) => ({
    ...entry,
    id: kind,
    kind,
  }));
  const next = book("项目", entries);
  tab.update({ ...next, transient: true });
  assert.equal(tab.error, "");
  assert.deepEqual(JSON.parse(data.get(userKey)), { version: 1, book: next });
  tab.close();
  assert.deepEqual(open().book, next);
});

test("repairs a deleted selection without rewriting storage on read", (t) => {
  const { open, data } = browser(t);
  const raw = encode({ ...book("项目"), lineId: "gone" });
  data.set(userKey, raw);
  const tab = open();
  assert.equal(tab.book.lineId, "x");
  assert.equal(data.get(userKey), raw);
  tab.update({ ...tab.book, projectId: "gone" });
  assert.equal(tab.book.projectId, "a");
  assert.equal(tab.book.lineId, "");
  tab.update({ ...tab.book, projects: [] });
  assert.deepEqual(tab.book, empty);
});

test("malformed or unknown versions and invalid records never get overwritten", (t) => {
  const { open, data } = browser(t);
  for (const raw of [
    "{",
    JSON.stringify({ version: 2, book: empty }),
    encode({ projects: null }),
    encode(book("项目", [entry, entry])),
    encode(book("项目", [{ ...entry, kind: "invalid" }])),
    encode(book("项目", [{ ...entry, createdAt: "2026-02-30T00:00:00Z" }])),
    encode(book("项目", [{ ...entry, source: 1 }])),
  ]) {
    data.set(userKey, raw);
    const tab = open();
    assert.equal(tab.ready, true);
    assert.deepEqual(tab.book, empty);
    assert.match(tab.error, /格式|版本/);
    tab.update(book("草稿"));
    assert.deepEqual(tab.book, book("草稿"));
    assert.equal(data.get(userKey), raw);
    tab.close();
  }
});

test("invalid updates preserve the last valid book", (t) => {
  const { open, data } = browser(t);
  const tab = open();
  tab.update(book("原文"));
  const raw = data.get(userKey);
  tab.update(book("修改", [{ ...entry, id: " " }]));
  assert.match(tab.error, /格式/);
  assert.deepEqual(tab.book, book("原文"));
  assert.equal(data.get(userKey), raw);
});

test("an explicit ARTEX subject has a notebook distinct from the fallback name", (t) => {
  const { win, open, data, storage } = browser(t);
  const ambiguous = `${NOTEBOOK_KEY}:user:ARTEX`;
  data.set(ambiguous, encode(book("旧占位名")));
  win.user = { username: "ARTEX", explicitSubject: true };
  const tab = open();
  assert.deepEqual(tab.book, empty);
  tab.update(book("owner"));
  assert.deepEqual(open().book, book("owner"));
  assert.equal(data.has(NOTEBOOK_KEY), false);
  win.user = { username: "ARTEX", explicitSubject: false };
  win.dispatchEvent(new Event("focus"));
  assert.deepEqual(tab.book, empty);
  assert.deepEqual(open().book, empty);
  assert.equal(data.get(ambiguous), encode(book("旧占位名")));
  assert.ok(storage.getItem.mock.calls.every((call) => call.arguments[0] !== ambiguous));
});

test("missing or ambiguous identities never read or write any notebook or adopt a later login", (t) => {
  const { win, open, data, storage } = browser(t);
  data.set(NOTEBOOK_KEY, encode(book("旧共享")));
  data.set(previewKey, encode(book("预览")));
  data.set(userKey, encode(book("个人")));
  data.set(`${NOTEBOOK_KEY}:user:ARTEX`, encode(book("占位名")));
  const before = new Map(data);
  for (const identity of [
    null,
    {},
    { username: 1 },
    { username: " \t" },
    { username: "\ud800" },
    { username: "ARTEX" },
    { ...user, explicitSubject: false },
  ]) {
    win.user = identity;
    const tab = open();
    assert.equal(tab.ready, true);
    assert.deepEqual(tab.book, empty);
    assert.match(tab.error, /登录|身份/);
    tab.update(book("临时"));
    assert.deepEqual(tab.book, book("临时"));
    const stale = tab.update;
    win.user = user;
    win.dispatchEvent(new Event("pageshow"));
    stale(book("不得保存"));
    assert.deepEqual(tab.book, empty);
    assert.match(tab.error, /用户/);
    tab.close();
  }
  assert.equal(storage.getItem.mock.callCount(), 0);
  assert.deepEqual(data, before);
});

test("standalone preview bypasses auth and storage access never crosses namespaces", (t) => {
  const { open, data, storage, win } = browser(t);
  data.set(NOTEBOOK_KEY, encode(book("访客")));
  data.set(previewKey, encode(book("预览")));
  const real = open();
  assert.deepEqual(real.book, empty);
  real.update(book("个人"));
  real.close();
  assert.ok(storage.getItem.mock.calls.every((call) => call.arguments[0] === userKey));
  storage.getItem.mock.resetCalls();
  auth.getCurrentUser.mock.resetCalls();
  auth.getCurrentUser.mock.mockImplementation(() => {
    throw new Error("no auth in preview");
  });
  const tab = open("preview");
  assert.deepEqual(tab.book, book("预览"));
  tab.update(empty);
  win.dispatchEvent(new Event("focus"));
  assert.equal(auth.getCurrentUser.mock.callCount(), 0);
  assert.ok(storage.getItem.mock.calls.every((call) => call.arguments[0] === previewKey));
  assert.equal(data.get(previewKey), encode(empty));
  assert.equal(data.get(userKey), encode(book("个人")));
  assert.equal(data.get(NOTEBOOK_KEY), encode(book("访客")));
});

test("account switches invalidate open editors even when the auth adapter returns the same id", (t) => {
  const { win, open } = browser(t);
  win.user = { id: "1", username: "甲" };
  const first = open();
  first.update(book("甲"));
  win.user = { id: "1", username: "乙" };
  first.update(book("过期"));
  assert.match(first.error, /用户/);
  assert.deepEqual(first.book, empty);
  const second = open();
  assert.deepEqual(second.book, empty);
  second.update(book("乙"));
  win.user = null;
  win.dispatchEvent(new Event("focus"));
  assert.deepEqual(second.book, empty);
  assert.deepEqual(open().book, empty);
  win.user = { id: "1", username: "甲" };
  assert.deepEqual(open().book, book("甲"));
});

test("identity loss clears private content before validation, including blocked and dirty editors", (t) => {
  const { win, open, data } = browser(t);
  data.set(userKey, encode(book("个人")));
  const first = open();
  win.user = { username: " " };
  first.update(null);
  assert.deepEqual(first.book, empty);
  assert.match(first.error, /用户/);
  win.user = user;
  const second = open();
  data.set(userKey, encode(book("远端")));
  second.update(book("冲突草稿"));
  assert.match(second.error, /其他标签页/);
  const stale = second.update;
  win.user = null;
  second.update(book("不能显示"));
  assert.deepEqual(second.book, empty);
  assert.match(second.error, /用户/);
  assert.equal(win.dispatchEvent(new Event("beforeunload", { cancelable: true })), true);
  win.user = user;
  stale(book("过期回调"));
  assert.deepEqual(second.book, empty);
  assert.deepEqual(open().book, book("远端"));
});

test("auth read errors on a storage event invalidate an existing editor permanently", (t) => {
  const { win, open, data } = browser(t);
  data.set(userKey, encode(book("个人")));
  const tab = open();
  const stale = tab.update;
  auth.getCurrentUser.mock.mockImplementationOnce(() => {
    throw new DOMException("blocked", "SecurityError");
  });
  win.dispatchEvent(new Event("storage"));
  assert.deepEqual(tab.book, empty);
  assert.match(tab.error, /用户|身份/);
  win.dispatchEvent(new Event("focus"));
  stale(book("过期修改"));
  assert.deepEqual(tab.book, empty);
  assert.equal(data.get(userKey), encode(book("个人")));
});

test("returning to a hidden editor invalidates a changed account but leaves preview alone", (t) => {
  const { win, open, data } = browser(t);
  data.set(userKey, encode(book("个人")));
  data.set(previewKey, encode(book("预览")));
  const real = open();
  const preview = open("preview");
  win.user = { id: user.id, username: "其他人" };
  win.document.dispatchEvent(new Event("visibilitychange"));
  assert.deepEqual(real.book, empty);
  assert.match(real.error, /用户/);
  assert.deepEqual(preview.book, book("预览"));
  assert.equal(preview.error, "");
});

test("clean editors follow storage updates and clear; stale callbacks cannot undo remote edits", (t) => {
  const { change, open, data } = browser(t);
  const tab = open();
  change(userKey, encode(book("原文")));
  assert.deepEqual(tab.book, book("原文"));
  change(null, null);
  assert.deepEqual(tab.book, empty);
  const stale = tab.update;
  change(userKey, encode(book("新版本")));
  stale(book("旧版修改"));
  assert.match(tab.error, /其他标签页/);
  assert.deepEqual(tab.book, book("旧版修改"));
  assert.equal(data.get(userKey), encode(book("新版本")));
});

test("a sleeping tab cannot recreate a deleted notebook before the storage event", (t) => {
  const { open, data, win } = browser(t);
  data.set(userKey, encode(book("旧版")));
  const tab = open();
  data.delete(userKey);
  tab.update(book("草稿"));
  win.dispatchEvent(new Event("pageshow"));
  assert.match(tab.error, /其他标签页/);
  assert.deepEqual(tab.book, book("草稿"));
  assert.equal(data.has(userKey), false);
  tab.close();
  assert.deepEqual(open().book, empty);
});

test("clean editors recover from a failed read or repaired data without auto-saving a draft", (t) => {
  const { open, data, storage, win, change } = browser(t);
  data.set(userKey, encode(book("原文")));
  storage.getItem.mock.mockImplementationOnce(() => {
    throw new DOMException("blocked", "SecurityError");
  });
  const tab = open();
  assert.match(tab.error, /本地存储/);
  const stale = tab.update;
  win.dispatchEvent(new Event("pageshow"));
  assert.deepEqual(tab.book, book("原文"));
  assert.equal(tab.error, "");
  change(userKey, "{");
  assert.match(tab.error, /格式/);
  const dirty = open();
  dirty.update(book("本地草稿"));
  change(userKey, encode(book("修复")));
  assert.deepEqual(tab.book, book("修复"));
  assert.equal(tab.error, "");
  assert.deepEqual(dirty.book, book("本地草稿"));
  assert.ok(dirty.error);
  stale(book("旧版修改"));
  assert.match(tab.error, /其他标签页/);
  assert.equal(data.get(userKey), encode(book("修复")));
});

test("a write before the storage event or a simultaneous fallback write retains both versions", (t) => {
  const { change, open, data, win } = browser(t);
  const tab = open();
  const other = open();
  tab.update(book("本页"));
  other.update(book("另页"));
  assert.match(other.error, /其他标签页/);
  assert.deepEqual(other.book, book("另页"));
  other.close();
  assert.equal(data.get(userKey), encode(book("本页")));
  change(userKey, encode(book("并发")), null);
  assert.match(tab.error, /其他标签页/);
  assert.deepEqual(tab.book, book("本页"));
  assert.equal(win.dispatchEvent(new Event("beforeunload", { cancelable: true })), false);
  tab.update(book("本页草稿"));
  assert.equal(data.get(userKey), encode(book("并发")));
});

test("queued writes coalesce and recheck the stored snapshot inside the lock", (t) => {
  const { win, open, data } = browser(t);
  const queue = [];
  win.navigator.locks = {
    request(key, run) {
      assert.equal(key, userKey);
      return new Promise((resolve) => queue.push(() => resolve(run())));
    },
  };
  const first = open();
  const second = open();
  first.update(book("初稿"));
  first.update(book("定稿"));
  second.update(book("另页"));
  assert.equal(queue.length, 2);
  for (const run of queue) run();
  assert.equal(data.get(userKey), encode(book("定稿")));
  assert.match(second.error, /其他标签页/);
  assert.deepEqual(second.book, book("另页"));
});

test("switching users while waiting for a lock discards the pending write and disables stale callbacks", async (t) => {
  const { win, open, data } = browser(t);
  win.user = { id: "1", username: "甲" };
  win.navigator.locks = { request: (_key, run) => Promise.resolve().then(run) };
  const tab = open();
  const stale = tab.update;
  tab.update(book("甲的草稿"));
  win.user = { id: "1", username: "乙" };
  await Promise.resolve();
  assert.match(tab.error, /用户/);
  stale(book("过期修改"));
  assert.deepEqual(tab.book, empty);
  assert.equal(data.size, 0);
});

test("closed editors cannot commit pending writes or change a newly opened notebook", async (t) => {
  const { win, open, data } = browser(t);
  win.navigator.locks = { request: (_key, run) => Promise.resolve().then(run) };
  const tab = open();
  tab.update(book("待写入"));
  tab.close();
  const current = open();
  current.update(book("重开"));
  await Promise.resolve();
  assert.equal(current.error, "");
  assert.equal(data.get(userKey), encode(book("重开")));
});

test("stale callbacks cannot replace a newer pending draft or a later saved version", async (t) => {
  const { win, open, data } = browser(t);
  win.navigator.locks = { request: (_key, run) => Promise.resolve().then(run) };
  const tab = open();
  const stale = tab.update;
  tab.update(book("新版"));
  stale(book("旧稿"));
  assert.deepEqual(tab.book, book("新版"));
  await Promise.resolve();
  assert.equal(data.get(userKey), encode(book("新版")));
  stale(book("过期"));
  await Promise.resolve();
  assert.equal(data.get(userKey), encode(book("新版")));
});

test("a failed lock request cannot republish a draft after logout", async (t) => {
  const { win, open, data } = browser(t);
  win.navigator.locks = { request: () => Promise.reject(new Error("denied")) };
  const tab = open();
  tab.update(book("个人草稿"));
  win.user = null;
  await Promise.resolve();
  assert.match(tab.error, /用户/);
  assert.deepEqual(tab.book, empty);
  assert.equal(data.size, 0);
});

test("a failed verification read recovers on focus only when the saved draft matches", (t) => {
  const { win, open, data, storage } = browser(t);
  const tab = open();
  const write = storage.setItem;
  storage.setItem = (key, raw) => {
    write(key, raw);
    storage.getItem.mock.mockImplementationOnce(() => {
      throw new DOMException("blocked", "SecurityError");
    });
  };
  tab.update(book("待确认"));
  assert.match(tab.error, /本地存储/);
  win.dispatchEvent(new Event("focus"));
  assert.equal(tab.error, "");
  assert.equal(data.get(userKey), encode(book("待确认")));
  assert.equal(win.dispatchEvent(new Event("beforeunload", { cancelable: true })), true);
  tab.update(book("新草稿"));
  data.set(userKey, encode(book("远端")));
  win.dispatchEvent(new Event("focus"));
  assert.match(tab.error, /其他标签页/);
  assert.deepEqual(tab.book, book("新草稿"));
  assert.equal(data.get(userKey), encode(book("远端")));
});

test("quota failure keeps a retryable draft, warns on unload and does not damage stored notes", (t) => {
  const { open, data, storage, win } = browser(t);
  const tab = open();
  tab.update(book("原文"));
  const original = storage.setItem;
  storage.setItem = () => {
    throw new DOMException("full", "QuotaExceededError");
  };
  tab.update(book("草稿"));
  assert.match(tab.error, /空间不足/);
  assert.equal(data.get(userKey), encode(book("原文")));
  assert.deepEqual(tab.book, book("草稿"));
  assert.equal(win.dispatchEvent(new Event("beforeunload", { cancelable: true })), false);
  storage.setItem = original;
  tab.update(tab.book);
  assert.equal(tab.error, "");
  assert.equal(data.get(userKey), encode(book("草稿")));
  assert.equal(win.dispatchEvent(new Event("beforeunload", { cancelable: true })), true);
});

test("denied storage access allows in-memory editing without falling back to another account", (t) => {
  const { open, data } = browser(t);
  auth.getCurrentUser.mock.mockImplementation(() => {
    throw new DOMException("blocked", "SecurityError");
  });
  const tab = open();
  assert.equal(tab.ready, true);
  assert.match(tab.error, /本地存储/);
  tab.update(book("草稿"));
  assert.deepEqual(tab.book, book("草稿"));
  assert.equal(data.size, 0);
});
