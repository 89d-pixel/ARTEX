import type { Run, RuntimeBinding } from "./analysis-runs";

export const splitProfile = "android-runtime-lab-split-en-fr-v1";
export const singleProfile = "android-runtime-lab-v1";
type Member = {
  package: string;
  version_code: number;
  signature: string;
  sha256: string;
  bytes: number;
  abis: string[];
  split?: string;
  config: string;
};
export type InstallationSet = {
  package: string;
  version_code: number;
  certificate_sha256: string[];
  installation_set_sha256: string;
  base: Member;
  splits: Member[];
};
const digest = (value: unknown) => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
export function validSet(s?: InstallationSet): s is InstallationSet {
  if (
    s?.package !== "io.artex.revlab.fixture" ||
    s.version_code !== 1 ||
    !digest(s.installation_set_sha256) ||
    !Array.isArray(s.certificate_sha256) ||
    s.certificate_sha256.length !== 1 ||
    !digest(s.certificate_sha256[0]) ||
    !Array.isArray(s.splits) ||
    s.splits.length !== 2
  )
    return false;
  const parts = [s.base, ...s.splits];
  return (
    parts.every(
      (part, i) =>
        part?.package === s.package &&
        part.version_code === s.version_code &&
        part.signature === s.certificate_sha256[0] &&
        digest(part.sha256) &&
        Number.isSafeInteger(part.bytes) &&
        part.bytes > 0 &&
        part.bytes <= 32 * 1024 * 1024 &&
        part.config === ["base", "en", "fr"][i] &&
        part.split === [undefined, "config.en", "config.fr"][i] &&
        Array.isArray(part.abis) &&
        (i === 0
          ? part.abis.length === 2 && part.abis[0] === "arm64-v8a" && part.abis[1] === "x86_64"
          : part.abis.length === 0),
    ) && new Set([s.installation_set_sha256, ...parts.map((p) => p.sha256)]).size === 4
  );
}

function sameFiles(set: InstallationSet, files?: Member[]) {
  return (
    Array.isArray(files) &&
    files.length === 3 &&
    [set.base, ...set.splits].every((part, i) => {
      const f = files[i];
      return (
        f?.sha256 === part.sha256 &&
        f.bytes === part.bytes &&
        f.signature === part.signature &&
        f.package === part.package &&
        f.version_code === part.version_code &&
        f.split === part.split &&
        f.config === part.config &&
        Array.isArray(f.abis) &&
        f.abis.length === part.abis.length &&
        f.abis.every((abi, index) => abi === part.abis[index])
      );
    })
  );
}

export function originalIdentity(profile: string, sample: string, set?: InstallationSet) {
  if (profile === singleProfile && !set && digest(sample)) return sample;
  if (profile === splitProfile && validSet(set) && set.base.sha256 === sample) return set.installation_set_sha256;
  return null;
}

export function installationIdentity(set: InstallationSet | undefined, single: string) {
  return set ? set.installation_set_sha256 : single;
}

export type PackageRecord = {
  build_profile_id?: string;
  original_installation_set?: InstallationSet;
  candidate_installation_set?: InstallationSet;
  current_installation_set?: InstallationSet;
  approval?: { approval_id: string; action: string };
  version_id: string;
  revision: number;
  state: string;
  build_status: string;
  target_sample_sha: string;
  current_installation_sha: string;
  candidate_apk_sha: string;
  signature: string;
  rollback_state: string;
  source_patch_version: string;
  source_version_ids: string[];
  source_patch_artifact_id: string;
  scope: RuntimeBinding & { run_id: string; project_id: string; target_id: string; task_id: string };
  backup?: {
    backup_id: string;
    complete: boolean;
    installation_set_sha256?: string;
    files?: Member[];
    version_id?: string;
    device_id?: string;
  };
  result?: { stage: string; error?: string };
};

function validManifests(v: PackageRecord) {
  const original = v.original_installation_set,
    candidate = v.candidate_installation_set,
    current = v.current_installation_set;
  if (v.build_profile_id !== splitProfile)
    return (
      (!v.build_profile_id || v.build_profile_id === singleProfile) &&
      !original &&
      !candidate &&
      !current &&
      !(v.backup?.files && v.backup.files.length !== 1)
    );
  if (
    !validSet(original) ||
    original.base.sha256 !== v.target_sample_sha ||
    original.base.signature !== v.signature ||
    v.scope?.package !== original.package
  )
    return false;
  if (
    (candidate || v.candidate_apk_sha) &&
    (!validSet(candidate) ||
      candidate.base.sha256 !== v.candidate_apk_sha ||
      candidate.base.signature !== v.signature ||
      candidate.base.sha256 === v.target_sample_sha ||
      candidate.installation_set_sha256 === original.installation_set_sha256)
  )
    return false;
  if (
    (current || v.current_installation_sha) &&
    (!validSet(current) || current.installation_set_sha256 !== v.current_installation_sha)
  )
    return false;
  if (
    v.backup &&
    (!v.backup.backup_id ||
      v.backup.version_id !== v.version_id ||
      v.backup.device_id !== v.scope.device_id ||
      v.backup.installation_set_sha256 !== original.installation_set_sha256 ||
      !sameFiles(original, v.backup.files))
  )
    return false;
  return true;
}

export function parsePackage(raw: unknown): PackageRecord | null {
  if (!raw || typeof raw !== "object") return null;
  const v = raw as PackageRecord;
  if (
    typeof v.version_id !== "string" ||
    !/^apk-[a-zA-Z0-9_-]+$/.test(v.version_id) ||
    !Number.isSafeInteger(v.revision) ||
    v.revision < 1 ||
    !v.scope ||
    typeof v.state !== "string" ||
    typeof v.rollback_state !== "string" ||
    typeof v.build_status !== "string" ||
    !digest(v.target_sample_sha) ||
    !digest(v.signature) ||
    !digest(v.source_patch_version) ||
    (v.candidate_apk_sha !== "" && !digest(v.candidate_apk_sha)) ||
    (v.current_installation_sha !== "" && !digest(v.current_installation_sha)) ||
    !Array.isArray(v.source_version_ids) ||
    typeof v.source_patch_artifact_id !== "string" ||
    !validManifests(v)
  )
    return null;
  return v;
}

export function packageOperation(v: PackageRecord, approved: PackageRecord, action: string) {
  if (
    !packageActions(v).includes(action) ||
    !packageActions(approved).includes(action) ||
    !approved.approval?.approval_id ||
    approved.approval.action !== action ||
    approved.version_id !== v.version_id ||
    approved.revision !== v.revision + 1 ||
    approved.state !== v.state ||
    approved.current_installation_sha !== v.current_installation_sha ||
    approved.backup?.backup_id !== v.backup?.backup_id ||
    approved.original_installation_set?.installation_set_sha256 !==
      v.original_installation_set?.installation_set_sha256 ||
    approved.candidate_installation_set?.installation_set_sha256 !==
      v.candidate_installation_set?.installation_set_sha256
  )
    return null;
  return {
    expected_revision: approved.revision,
    approval_id: approved.approval.approval_id,
    expected_installation_sha: v.current_installation_sha,
    backup_id: v.backup?.backup_id,
  };
}
export function boundPackage(v: PackageRecord | null, run: Run, b: RuntimeBinding) {
  return (
    !!v?.scope &&
    v.scope.project_id === run.project_id &&
    v.scope.run_id === run.id &&
    v.scope.target_id === run.target_id &&
    v.scope.task_id === run.task_id &&
    v.scope.host_id === b.host_id &&
    v.scope.device_id === b.device_id &&
    v.scope.package === b.package &&
    v.scope.branch === b.branch
  );
}
export function packageActions(v: PackageRecord) {
  if (!validManifests(v)) return [];
  if (v.build_profile_id === splitProfile && v.state !== "candidate") {
    if (!v.candidate_installation_set) return [];
    if (v.state !== "ready") {
      const want = v.state === "backed_up" ? v.original_installation_set : v.candidate_installation_set;
      const current = v.current_installation_set;
      if (
        v.backup?.complete !== true ||
        !want ||
        !current ||
        current.installation_set_sha256 !== want.installation_set_sha256 ||
        !sameFiles(want, [current.base, ...current.splits])
      )
        return [];
    }
  }
  switch (v.state) {
    case "candidate":
      return ["build"];
    case "ready":
      return ["backup"];
    case "backed_up":
      return v.backup?.complete &&
        v.current_installation_sha === installationIdentity(v.original_installation_set, v.target_sample_sha)
        ? ["install"]
        : [];
    case "installed_unverified":
      return ["verify", "rollback"];
    case "verified":
    case "rollback_required":
      return v.candidate_apk_sha &&
        installationIdentity(v.candidate_installation_set, v.candidate_apk_sha) === v.current_installation_sha
        ? ["rollback"]
        : [];
    default:
      return [];
  }
}
