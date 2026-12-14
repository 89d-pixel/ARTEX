import { validateLocalOrigin, withTestLogin } from "./local-test-login.mjs";
import assert from "node:assert/strict";
import test from "node:test";

const account = { origin: "http://127.0.0.1:9876", username: "fixture", password: "synthetic" };

test("only local test origins and explicit test credentials are accepted", async () => {
  for (const value of [
    "https://example.org",
    "http://localhost@elsewhere.test",
    "http://user:pass@localhost",
    "file:///tmp",
    "http://localhost/path",
    "http://localhost?token=x",
  ]) {
    assert.throws(() => validateLocalOrigin(value));
  }
  for (const origin of ["https://localhost", "http://[::1]:9001", account.origin]) validateLocalOrigin(origin);
  await assert.rejects(withTestLogin({ ...account, password: "" }, assert.fail, assert.fail), /credentials/);
});

test("all API check exits revoke only the session issued by the test login", async () => {
  for (const fail of [true, false]) {
    const paths = [];
    const fake = async (url, init) => {
      paths.push(new URL(url).pathname);
      assert.equal(init.redirect, "error");
      if (paths.length === 1) return Response.json({ token: "synthetic-test-session" });
      assert.equal(init.headers.Authorization, "Bearer synthetic-test-session");
      return new Response(null, { status: 204 });
    };
    const result = withTestLogin(
      account,
      async () => {
        if (fail) throw Error("fixture failed");
        return 42;
      },
      fake,
    );
    if (fail) await assert.rejects(result, /fixture failed/);
    else assert.equal(await result, 42);
    assert.deepEqual(paths, ["/api/auth/login", "/api/auth/logout"]);
  }
});

test("login denial, malformed login and logout errors cannot yield acceptance", async () => {
  for (const response of [new Response(null, { status: 403 }), Response.json({ token: "" })]) {
    await assert.rejects(
      withTestLogin(account, assert.fail, async () => response),
      /login/,
    );
  }
  await assert.rejects(
    withTestLogin(
      account,
      async () => true,
      async (url) =>
        url.endsWith("/login") ? Response.json({ token: "fixture" }) : new Response(null, { status: 500 }),
    ),
    /logout/,
  );
});
