import assert from "node:assert/strict";
import test from "node:test";
import { toast } from "sonner";
import { notifyPause } from "./pause-notice.ts";

function feedback(items) {
  const before = toast.getHistory().length;
  notifyPause("Paused", items);
  const messages = toast.getHistory().slice(before);
  assert.equal(messages.length, 1);
  return messages[0];
}

test("confirmed pause keeps the regular success message", () => {
  assert.equal(feedback([{ id: "1" }]).type, "success");
});

test("a pause with uncertain cleanup warns without exposing runner details", () => {
  const result = feedback([{ id: "2", cleanup_warning: "runner error details" }]);
  assert.equal(result.type, "warning");
  assert.match(result.description, /#2/);
  assert.doesNotMatch(result.description, /runner error details/);
});

test("mixed batch warns once and lists only pending IDs, bounded to five", () => {
  const result = feedback([
    { id: "1" },
    ...[2, 3, 4, 5, 6, 7, 8].map((id) => ({ id: String(id), cleanup_warning: "unconfirmed" })),
  ]);
  assert.equal(result.type, "warning");
  assert.match(result.description, /#2, #3, #4, #5, #6, \+2/);
  assert.doesNotMatch(result.description, /#1|#7|#8/);
});
