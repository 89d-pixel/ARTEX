import ts from "typescript";

import * as runs from "./analysis-runs.ts";
import * as snapshots from "./runtime-snapshots.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import vm from "node:vm";

// Run the actual TSX effects and callbacks with a controlled transport. Fetch
// intentionally ignores abort so stale-response protection is exercised too.
function harness(filename) {
  const slots = [],
    effects = [],
    calls = [],
    timers = new Map(),
    listeners = new Map();
  let cursor = 0,
    dirty = false,
    alive = true,
    timerID = 0,
    afterUnmount = 0;
  const same = (a, b) => a && b && a.length === b.length && a.every((x, i) => Object.is(x, b[i]));
  const react = {
    useState(initial) {
      const i = cursor++;
      if (!(i in slots)) slots[i] = { value: typeof initial === "function" ? initial() : initial };
      return [
        slots[i].value,
        (value) => {
          if (!alive) {
            afterUnmount++;
            return;
          }
          const next = typeof value === "function" ? value(slots[i].value) : value;
          if (!Object.is(next, slots[i].value)) {
            slots[i].value = next;
            dirty = true;
          }
        },
      ];
    },
    useRef(initial) {
      const i = cursor++;
      slots[i] ??= { current: initial };
      return slots[i];
    },
    useCallback(fn, deps) {
      const i = cursor++;
      if (!same(slots[i]?.deps, deps)) slots[i] = { deps, value: fn };
      return slots[i].value;
    },
    useEffect(fn, deps) {
      const i = cursor++;
      if (!same(slots[i]?.deps, deps))
        effects.push(() => {
          slots[i]?.cleanup?.();
          slots[i] = { deps, cleanup: fn() };
        });
    },
  };
  const jsx = (type, props, key) => ({ type, props: props ?? {}, key });
  const module = { exports: {} };
  const mocks = {
    react,
    "react/jsx-runtime": { jsx, jsxs: jsx },
    "lucide-react": new Proxy({}, { get: (_, key) => key }),
    "@/components/ui/button": { Button: "button" },
    "@/i18n": { t: (key) => key },
    "@/lib/api-fetch": {
      apiFetch: (path, options = {}) =>
        new Promise((resolve, reject) => calls.push({ path, options, resolve, reject })),
      errorMessage: async () => "injected failure",
    },
    "./runtime-session-context": { useRuntimeSession: () => null },
    "./analysis-runs": runs,
    "./runtime-snapshots": snapshots,
    "./runtime-history-panel": { RuntimeHistoryPanel: "history" },
    "./runtime-snapshot-panel": { RuntimeSnapshotPanel: "snapshot-panel" },
    "./runtime-snapshot-section": { RuntimeSnapshotSection: "snapshot-section" },
  };
  const source = readFileSync(new URL(filename, import.meta.url), "utf8");
  const compiled = ts.transpileModule(source, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.ReactJSX, target: ts.ScriptTarget.ES2022 },
  }).outputText;
  const timer = (fn, ms) => {
    timers.set(++timerID, { fn, ms });
    return timerID;
  };
  vm.runInNewContext(compiled, {
    exports: module.exports,
    module,
    require: (name) => {
      assert.ok(name in mocks, name);
      return mocks[name];
    },
    AbortController,
    URLSearchParams,
    Date,
    setTimeout: timer,
    clearTimeout: (id) => timers.delete(id),
    setInterval: timer,
    clearInterval: (id) => timers.delete(id),
    document: {
      hidden: false,
      addEventListener: (key, fn) => listeners.set(key, fn),
      removeEventListener: (key) => listeners.delete(key),
    },
  });
  let component, props, tree;
  const render = () => {
    for (let i = 0; i < 30; i++) {
      cursor = 0;
      dirty = false;
      tree = component(props);
      while (effects.length) effects.shift()();
      if (!dirty) return tree;
    }
    throw Error("render did not settle");
  };
  return {
    calls,
    timers,
    render,
    tree: () => tree,
    mount(name, input, wrapper = false) {
      props = input;
      component = module.exports[name];
      if (wrapper) {
        const e = component(props);
        component = e.type;
        props = e.props;
      }
      return render();
    },
    update(input) {
      props = { ...props, ...input };
      return render();
    },
    async flush() {
      for (let i = 0; i < 12; i++) await Promise.resolve();
      return alive ? render() : tree;
    },
    respond(index, data, status = 200) {
      calls[index].resolve({ ok: status === 200, status, json: async () => data });
    },
    expire(ms) {
      for (const item of [...timers.values()]) if (item.ms === ms) item.fn();
    },
    poll() {
      listeners.get("visibilitychange")?.();
    },
    unmount() {
      alive = false;
      for (const slot of slots) slot?.cleanup?.();
    },
    afterUnmount: () => afterUnmount,
  };
}
function elements(tree) {
  if (!tree || typeof tree !== "object") return [];
  if (Array.isArray(tree)) return tree.flatMap(elements);
  return [tree, ...elements(tree.props?.children)];
}
function find(tree, key) {
  const result = elements(tree).find((x) => x.props?.["data-testid"] === key || x.type === key);
  assert.ok(result, key);
  return result;
}
const run = {
  id: "run-one",
  target_id: "target",
  project_id: "project",
  task_id: "101",
  state: "waiting",
  analysis_mode: "full",
  research_line_id: "",
  strategy: "static",
  goal: "fixture",
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z",
  stages: runs.stageIds.map((id) => ({ id, status: "completed", reason: "" })),
};
const binding = { host_id: "local", device_id: "dev", package: "com.example.demo", branch: "main", consent: true };
const baseline = {
  ...binding,
  id: "snap-one",
  target_id: run.target_id,
  project_id: run.project_id,
  run_id: run.id,
  task_id: run.task_id,
  phase: "baseline",
  created_at: run.created_at,
  modules: [],
  warnings: [],
};

test("snapshot timeout reconciles history before releasing writing; double clicks do not replay", async () => {
  const h = harness("runtime-snapshot-panel.tsx"),
    writing = [];
  h.mount("RuntimeSnapshotPanel", {
    run,
    value: binding,
    disabled: false,
    onChange: () => undefined,
    onWriting: (value) => writing.push(value),
  });
  h.respond(0, { snapshots: [] });
  await h.flush();
  const button = find(h.tree(), "runtime-baseline");
  assert.equal(button.props.disabled, false);
  button.props.onClick();
  button.props.onClick();
  assert.equal(h.calls.length, 2);
  assert.equal(writing.at(-1), true);
  assert.ok([...h.timers.values()].some((x) => x.ms === 210000));
  h.expire(210000);
  h.calls[1].reject(Error("timeout"));
  await h.flush();
  assert.equal(h.calls.length, 3);
  assert.equal(h.calls[2].options.method, "GET");
  assert.equal(writing.at(-1), true);
  assert.equal(find(h.tree(), "runtime-baseline").props.disabled, true);
  h.respond(2, { snapshots: [baseline] });
  await h.flush();
  assert.equal(writing.at(-1), false);
  assert.equal(h.calls.filter((c) => c.options.method === "POST").length, 1);
  assert.ok(elements(h.tree()).some((x) => x.props?.role === "alert"));
  h.unmount();
});

test("unmount releases writing; stale POST responses do not update the old scope", async () => {
  const h = harness("runtime-snapshot-panel.tsx"),
    writing = [];
  h.mount("RuntimeSnapshotPanel", {
    run,
    value: binding,
    disabled: false,
    onChange: () => undefined,
    onWriting: (value) => writing.push(value),
  });
  h.respond(0, { snapshots: [] });
  await h.flush();
  find(h.tree(), "runtime-baseline").props.onClick();
  h.unmount();
  assert.equal(writing.at(-1), false);
  assert.equal(h.calls[1].options.signal.aborted, true);
  h.respond(1, { snapshot: baseline });
  await h.flush();
  assert.equal(h.afterUnmount(), 0);
  assert.equal(h.calls.length, 2);
});

test("Section supplies every required prop, resets consent and coordinates both write flags", () => {
  const h = harness("runtime-snapshot-section.tsx"),
    writing = [];
  h.mount(
    "RuntimeSnapshotSection",
    { run: { ...run, runtime: binding }, disabled: false, onWriting: (value) => writing.push(value) },
    true,
  );
  const panel = find(h.tree(), "snapshot-panel");
  assert.equal(panel.props.value.consent, false);
  for (const key of ["run", "value", "onChange", "disabled", "onWriting"]) assert.ok(key in panel.props);
  panel.props.onWriting(true);
  h.render();
  assert.equal(find(h.tree(), "snapshot-panel").props.disabled, true);
  panel.props.onWriting(false);
  h.update({ experimentActivity: true });
  assert.equal(writing.at(-1), true);
  h.unmount();
  assert.equal(writing.at(-1), false);
});

test("current run selection is explicit; writes fence in-flight polling and controls", async () => {
  const h = harness("analysis-run-panel.tsx");
  const scope = runs.runScope({ targetId: run.target_id, projectId: run.project_id, mode: "full", lines: [] });
  h.mount("AnalysisRunPanel", { scope, onChanged: () => undefined }, true);
  h.respond(0, { runs: [run] });
  await h.flush();
  const detail = () => elements(h.tree()).find((x) => typeof x.type === "function" && x.props?.run?.id === run.id);
  assert.ok(detail());
  assert.equal(detail().props.current, false);
  detail().props.onSelectCurrent();
  h.render();
  assert.equal(detail().props.current, true);
  h.poll();
  assert.equal(h.calls.length, 2);
  detail().props.onRuntimeWriting(true);
  h.render();
  assert.equal(h.calls[1].options.signal.aborted, true);
  h.respond(1, { runs: [] });
  await h.flush();
  assert.ok(detail());
  h.poll();
  assert.equal(h.calls.length, 2);
  assert.equal(detail().props.busy, true);
  detail().props.onAction("cancel");
  assert.equal(h.calls.length, 2);
  detail().props.onRuntimeWriting(false);
  h.render();
  assert.equal(h.calls.length, 3);
  h.unmount();
});
