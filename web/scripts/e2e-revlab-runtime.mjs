// Offline archive checks. No connection to a running installation, database, or device.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../../", import.meta.url));
const temp = mkdtempSync(join(tmpdir(), "revlab-archive-check-"));
const digest = (value) => createHash("sha256").update(value).digest("hex");
const data = "temporary unit-test bytes";
const item = { path: "sample.txt", sha256: digest(data) };
const manifest = JSON.stringify({
  schema_version: 1,
  app_id: "io.artex.revlab",
  runtime_protocol: 1,
  installed_files: { executable: item, resources: item, hostd: item },
});
const release = digest(manifest);
const origin = "https://example.invalid";
const checks = Object.fromEntries(
  ["backup", "startup", "authenticated_routes", "browser", "shutdown", "rollback"].map((name) => [
    name,
    { status: "not_run" },
  ]),
);
const save = (name, text) => {
  const path = join(temp, name);
  writeFileSync(path, text, { mode: 0o600, flag: "wx" });
  return path;
};
const args = [
  save("release.json", manifest),
  temp,
  origin,
  save("instance.json", JSON.stringify({ release_sha256: release, origin, isolated: true, checks })),
  save("matrix.json", JSON.stringify({ release_sha256: release, entries: [] })),
];
const sample = save("sample.txt", data);
function verify(status, expected) {
  const result = spawnSync("scripts/verify-revlab-installed.sh", args, { cwd: root, encoding: "utf8" });
  assert.equal(result.status, status, result.stderr);
  const record = JSON.parse(result.stdout);
  assert.equal(record.evidence, expected);
  assert.equal(record.installation, "not_run");
  assert.equal(record.devices, "not_run");
}
verify(2, "incomplete");
writeFileSync(sample, "different");
verify(1, "invalid");
const test = spawnSync(
  "go",
  [
    "test",
    "-race",
    "./server",
    "-run",
    "^(TestRuntimeFixtureOfflineChain|TestRuntimeFixtureFailedRestoration|TestRecoveryAPI|TestRecoveryRestoreCASAndReconciliation|TestRecoveryConcurrentPublicationAndEvidenceScope|TestArchiveConflictExcludesUnverifiedClaims|TestArchiveTimelineScopeResumeAndDedup)$",
    "-count=1",
    "-json",
  ],
  {
    cwd: root,
    encoding: "utf8",
    timeout: 120000,
    env: { PATH: process.env.PATH, HOME: process.env.HOME, GOPROXY: "off", TMPDIR: temp, ARTEX_REVLAB_TEST_PG_DSN: "" },
  },
);
assert.equal(test.status, 0, test.stderr + test.stdout.slice(-2000));
const events = test.stdout
  .trim()
  .split("\n")
  .map((line) => JSON.parse(line));
const passed = events.filter((event) => event.Action === "pass" && event.Test).map((event) => event.Test);
assert.equal(passed.length, 7);
assert.ok(passed.includes("TestRuntimeFixtureOfflineChain") && passed.includes("TestRuntimeFixtureFailedRestoration"));
console.log(
  JSON.stringify({
    archive_http: "passed",
    fake_hostd_chain: "passed",
    failed_restoration_lock: "passed",
    invalid_release_checks: "passed",
    browser: "not_run",
    device: "not_run",
    installation: "not_run",
    runtime_execution: "not_run",
  }),
);
