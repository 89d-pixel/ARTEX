import { availableModel, catalogLines, findLines, suggestLines } from "./catalog-assistant-utils.ts";
import assert from "node:assert/strict";
import test from "node:test";

const lines = catalogLines("Desk lamp\r\n \r\n  LED [A.*]  \r暖光\u2028USB\u2029USB");
const run = (host, signal = new AbortController().signal) => suggestLines(host, lines, "Light source?", signal);

function fixture(output = "[3]") {
  const calls = { created: 0, prompted: 0, destroyed: 0 };
  const session = {
    async prompt() {
      calls.prompted++;
      return output;
    },
    destroy() {
      calls.destroyed++;
    },
  };
  const LanguageModel = {
    availability: async () => "available",
    async create() {
      calls.created++;
      return session;
    },
  };
  return { LanguageModel, session, calls };
}

test("literal search preserves whitespace, duplicate lines and original one-based positions", () => {
  assert.deepEqual(findLines(lines, "[a.*]"), [{ line: 3, text: "  LED [A.*]  " }]);
  assert.deepEqual(findLines(lines, "暖光"), [{ line: 4, text: "暖光" }]);
  assert.deepEqual(
    findLines(lines, "usb").map((row) => row.line),
    [5, 6],
  );
  assert.deepEqual(findLines(lines, "L.*D"), []);
  assert.deepEqual(catalogLines("\n\t\n"), []);
});

test("missing, rejected or changed availability never starts creation", async () => {
  assert.equal((await run({})).status, "unavailable");
  const host = fixture();
  assert.ok(await availableModel(host));
  for (const value of ["downloadable", "downloading", "unavailable", true, undefined]) {
    host.LanguageModel.availability = async () => value;
    assert.equal((await run(host)).status, "unavailable");
  }
  host.LanguageModel.availability = async () => Promise.reject(new Error("disabled"));
  assert.equal((await run(host)).status, "unavailable");
  assert.equal(host.calls.created, 0);
});

test("suggestions use only original lines in document order and close the session", async () => {
  const host = fixture("[6,3]");
  assert.deepEqual(await run(host), { status: "done", picks: [lines[1], lines[4]] });
  assert.deepEqual(host.calls, { created: 1, prompted: 1, destroyed: 1 });
});

test("rejects unsupported text, blank lines, invalid IDs, duplicates and excess picks", async () => {
  for (const output of ["made up", '{"line":3}', "[2]", "[3,99]", "[3.5]", '["3"]', "[3,3]", "[1,3,4,5]", "[]"]) {
    assert.deepEqual(await run(fixture(output)), { status: "empty" });
  }
});

test("oversized or blank input is never prompted", async () => {
  const host = fixture();
  const { signal } = new AbortController();
  assert.equal((await suggestLines(host, [], "", signal)).status, "empty");
  assert.equal((await suggestLines(host, lines, "?".repeat(1001), signal)).status, "long");
  assert.equal((await suggestLines(host, catalogLines("a".repeat(12001)), "", signal)).status, "long");
  assert.equal(host.calls.created, 0);
});

test("cancelling during creation destroys the late session without prompting", async () => {
  const controller = new AbortController();
  const host = fixture();
  host.LanguageModel.create = async ({ signal }) => {
    assert.equal(signal, controller.signal);
    controller.abort();
    return host.session;
  };
  await assert.rejects(run(host, controller.signal), { name: "AbortError" });
  assert.equal(host.calls.prompted, 0);
  assert.equal(host.calls.destroyed, 1);
});

test("cancelling an uncooperative prompt closes it immediately and rejects its late output", async () => {
  const controller = new AbortController();
  const host = fixture();
  const started = Promise.withResolvers();
  const late = Promise.withResolvers();
  host.session.prompt = (_input, { signal }) => {
    started.resolve(signal);
    return late.promise;
  };
  const pending = run(host, controller.signal);
  assert.equal(await started.promise, controller.signal);
  controller.abort();
  assert.equal(host.calls.destroyed, 1);
  late.resolve("[1]");
  await assert.rejects(pending, { name: "AbortError" });
  assert.equal(host.calls.destroyed, 1);
});

test("prompt errors still release the session", async () => {
  const host = fixture();
  host.session.prompt = async () => Promise.reject(new Error("busy"));
  await assert.rejects(run(host), /busy/);
  assert.equal(host.calls.destroyed, 1);
});
