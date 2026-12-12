import { visibleProjects } from "../revlab/visible-projects.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("server order wins over changing statistics; explicit legacy links stay accessible", () => {
  const a = { id: "first", sha256: "abc", node_count: 1 };
  const b = { id: "other", sha256: "abc", node_count: 200 };
  const c = { id: "unhashed", sha256: "" };
  const d = { id: "another", sha256: "" };
  const all = [a, b, c, d];
  assert.deepEqual(visibleProjects(all), [a, c, d]);
  assert.deepEqual(visibleProjects(all, b.id), [b, c, d]);
  assert.deepEqual(visibleProjects(all.slice(1), a.id), [b, c, d]);
  assert.equal(all.length, 4);
});
