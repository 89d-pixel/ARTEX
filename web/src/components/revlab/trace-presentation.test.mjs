import test from "node:test";
import assert from "node:assert/strict";
import { presentTrace, traceHasBody, rawNodeIdentity } from "./trace-presentation.ts";
test("legacy strings and tool-specific records have visible content without forged arguments", () => {
  const s = presentTrace("observed input");
  assert.equal(s.raw, "observed input");
  assert.equal(s.args, undefined);
  assert.ok(traceHasBody(s));
  const o = presentTrace({ id: "one", pc: "0x40", note: "recorded" });
  assert.deepEqual(JSON.parse(o.raw), { pc: "0x40", note: "recorded" });
  assert.ok(traceHasBody(o));
});
test("false and zero return values remain visible, empty metadata is not a sample body", () => {
  assert.equal(presentTrace({ ret: 0 }).ret, "0");
  assert.equal(presentTrace({ ret: false }).ret, "false");
  assert.equal(traceHasBody(presentTrace({ id: "only-id" })), false);
  assert.equal(traceHasBody(presentTrace(null)), false);
});
test("structured frames and arguments remain inspectable without rendering object children", () => {
  for (const x of [{ stack: [{ symbol: "f", address: "0x1" }] }, { args: [{ value: 2 }] }]) {
    const o = presentTrace(x);
    assert.ok(o.raw);
    assert.ok(traceHasBody(o));
  }
});
test("qualified identity is not prefixed twice", () => {
  assert.equal(
    rawNodeIdentity({ module_name: "core.so", symbol: "native:core.so!0x10", label: "f" }),
    "native:core.so!0x10",
  );
  assert.equal(rawNodeIdentity({ module_name: "core.so", address: "0x10", label: "f" }), "core.so!0x10");
});
