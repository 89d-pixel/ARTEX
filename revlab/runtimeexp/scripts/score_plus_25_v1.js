"use strict";
if (typeof Java === "undefined" || !Java.available) throw new Error("Java bridge unavailable");
Java.perform(function () {
  const fixture = Java.use("io.artex.revlab.fixture.FixtureNative");
  const method = fixture.scoreDelta.overload("int");
  if (method.returnType.className !== "int") throw new Error("fixture signature changed");
  let sequence = 0;
  method.implementation = function (event) {
    const original = method.call(this, event);
    const value = event === 1 ? 25 : original;
    send({kind: "fixture_score", sequence: ++sequence, event: event, observed_original: original, returned: value});
    return value;
  };
});
