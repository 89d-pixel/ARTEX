import assert from "node:assert/strict";
import test from "node:test";
import {
  catalogFingerprint,
  featureRecord,
  reviewScope,
  selectedFeatures,
  attachedModules,
} from "./catalog-records.ts";
const a = { id: "a", title: "Schedule", source: "08:00", question: "When?", moduleIds: ["calendar"] };
const b = { id: "b", title: "Contacts", source: "Person", question: "Who?", moduleIds: ["user"] };
const base = {
  appId: "app.test",
  version: "1",
  features: [a, b],
  modules: [
    { id: "calendar", title: "Calendar", description: "" },
    { id: "user", title: "Users", description: "" },
  ],
};
test("document order does not fork a review; changed source, artifact or version do", async () => {
  const id = await catalogFingerprint(base);
  assert.equal(id, await catalogFingerprint({ ...base, features: [b, a] }));
  for (const change of [
    { appId: "app.other" },
    { version: "2" },
    { features: [{ ...a, source: "09:00" }, b] },
    { sha256: "0".repeat(64) },
  ])
    assert.notEqual(id, await catalogFingerprint({ ...base, ...change }));
  assert.notEqual(reviewScope("one", id), reviewScope("two", id));
});
test("focused selection is closed on unknown ids; no unrelated material is returned", () => {
  assert.deepEqual(selectedFeatures(base, "a"), [a]);
  assert.deepEqual(attachedModules(base, "a"), [base.modules[0]]);
  assert.deepEqual(selectedFeatures(base, null), [a, b]);
  assert.throws(() => selectedFeatures(base, "missing"));
});
test("cannot attach a saved response to a different feature or a changed source", () => {
  const doc = featureRecord(a);
  assert.equal(doc.version, 0);
  assert.throws(() => featureRecord(b, doc));
  assert.throws(() => featureRecord({ ...a, source: "changed" }, doc));
});
