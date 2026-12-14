import {
  boundPackage,
  originalIdentity,
  packageActions,
  packageOperation,
  parsePackage,
  splitProfile,
  validSet,
} from "./package-versions.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("package actions require a current backup and known SHA", () => {
  const v = { state: "backed_up", target_sample_sha: "original", current_installation_sha: "original" };
  assert.deepEqual(packageActions(v), []);
  v.backup = { complete: true };
  assert.deepEqual(packageActions(v), ["install"]);
  v.current_installation_sha = "other";
  assert.deepEqual(packageActions(v), []);
  for (const state of ["installing", "rollback_failed", "rolled_back", "failed"])
    assert.deepEqual(packageActions({ ...v, state }), []);
  assert.deepEqual(packageActions({ ...v, state: "installed_unverified" }), ["verify", "rollback"]);
});
test("package scope rejects stale run and binding responses", () => {
  const b = { host_id: "h", device_id: "dev", package: "fixture", branch: "main" };
  const run = { project_id: "p", id: "r", target_id: "t", task_id: "1" };
  const v = { scope: { ...b, ...run, run_id: run.id } };
  assert.ok(boundPackage(v, run, b));
  assert.ok(!boundPackage(v, { ...run, id: "other" }, b));
  assert.ok(!boundPackage(v, run, { ...b, device_id: "other" }));
});

const sha = (c) => c.repeat(64);
function fixture(chars) {
  const common = { package: "io.artex.revlab.fixture", version_code: 1, signature: sha("f"), bytes: 512 };
  const base = { ...common, config: "base", abis: ["arm64-v8a", "x86_64"], sha256: sha(chars[1]) };
  const splits = ["en", "fr"].map((lang, i) => ({
    ...common,
    config: lang,
    split: `config.${lang}`,
    abis: [],
    sha256: sha(chars[i + 2]),
  }));
  return {
    base,
    splits,
    package: common.package,
    version_code: 1,
    certificate_sha256: [common.signature],
    installation_set_sha256: sha(chars[0]),
  };
}

test("split parsing, approval and execution use the whole set identity", () => {
  const original = fixture("abcd"),
    candidate = fixture("1234");
  assert.ok(validSet(original));
  assert.equal(originalIdentity(splitProfile, original.base.sha256, original), sha("a"));
  assert.equal(originalIdentity(splitProfile, sha("e"), original), null);
  assert.equal(originalIdentity(splitProfile, original.base.sha256), null);
  const v = {
    build_profile_id: splitProfile,
    version_id: "apk-v",
    revision: 2,
    state: "backed_up",
    signature: sha("f"),
    scope: { device_id: "dev", package: original.package },
    rollback_state: "not_required",
    build_status: "compiled",
    source_patch_version: sha("e"),
    source_version_ids: ["src"],
    source_patch_artifact_id: "export-id",
    target_sample_sha: original.base.sha256,
    candidate_apk_sha: candidate.base.sha256,
    current_installation_sha: original.installation_set_sha256,
    original_installation_set: original,
    candidate_installation_set: candidate,
    current_installation_set: original,
    backup: {
      version_id: "apk-v",
      device_id: "dev",
      backup_id: "backup-a",
      complete: true,
      installation_set_sha256: sha("a"),
      files: [original.base, ...original.splits],
    },
  };
  assert.deepEqual(packageActions(parsePackage(v)), ["install"]);
  const approved = { ...v, revision: 3, approval: { action: "install", approval_id: "approval-a" } };
  assert.deepEqual(packageOperation(v, approved, "install"), {
    expected_revision: 3,
    approval_id: "approval-a",
    expected_installation_sha: sha("a"),
    backup_id: "backup-a",
  });
  assert.equal(packageOperation(v, { ...approved, revision: 4 }, "install"), null);
  for (const changed of [
    { current_installation_sha: original.base.sha256 },
    { current_installation_set: undefined },
    { backup: { ...v.backup, files: [original.base] } },
    { candidate_installation_set: undefined },
    { original_installation_set: undefined },
    { build_profile_id: undefined },
  ]) {
    assert.equal(parsePackage({ ...v, ...changed }), null);
    assert.deepEqual(packageActions({ ...v, ...changed }), []);
  }
  const installed = {
    ...v,
    state: "installed_unverified",
    current_installation_sha: candidate.installation_set_sha256,
    current_installation_set: candidate,
  };
  assert.deepEqual(packageActions(installed), ["verify", "rollback"]);
  assert.deepEqual(packageActions({ ...installed, state: "verified" }), ["rollback"]);
  assert.deepEqual(packageActions({ ...installed, state: "rollback_failed" }), []);
  const altered = structuredClone(candidate);
  altered.splits[0].sha256 = sha("9");
  assert.deepEqual(packageActions({ ...installed, current_installation_set: altered }), []);
});

test("incomplete, reordered or incompatible splits cannot be accepted", () => {
  const s = fixture("abcd");
  const [en, fr] = s.splits;
  for (const splits of [
    [en],
    [fr, en],
    [en, en],
    [en, { ...fr, signature: sha("8") }],
    [en, { ...fr, version_code: 2 }],
    [en, { ...fr, abis: ["x86"] }],
    [en, { ...fr, package: "other" }],
  ])
    assert.equal(validSet({ ...s, splits }), false);
});
