// Standalone TypeScript domain types for ARTEX RevLab.
// Kept isolated inside components/revlab/ so upstream web/src/lib/types.ts stays untouched.

import type { Task } from "@/lib/types";

export type RevlabPlatform =
  | "android"
  | "ios"
  | "windows"
  | "macos"
  | "linux"
  | "firmware"
  | "native"
  | "any"
  | (string & {});

export type RevlabPhase = "static_triage" | "deep_static" | "dynamic" | "hybrid";

export type RevlabTargetKind =
  | "apk"
  | "aab"
  | "dex"
  | "ipa"
  | "macho"
  | "dylib"
  | "elf"
  | "shared_object"
  | "pe"
  | "dll"
  | "firmware"
  | "unity_il2cpp"
  | "flutter_aot"
  | (string & {});

export type RevlabHostOS = "darwin" | "windows" | "linux";

export type RevlabHostArch = "arm64" | "amd64";

export type RevlabExecutionPlane = "sandbox_mcp" | "host_daemon" | "sidecar";

export type RevlabToolApprovalTier = "read_only" | "mutating";

export type RevlabToolClass =
  | "static"
  | "deobfuscate"
  | "emulation"
  | "dynamic"
  | "unpack"
  | "provisioning"
  | "network";

export type RevlabToolAvailability = "bundled" | "host_native" | "host_mcp" | "external";

export type RevlabEmulatorKind = "mumu" | "ldplayer" | "avd" | "redroid" | "corellium" | "usb_android" | "usb_ios";

export type CallGraphLang =
  | "java"
  | "kotlin"
  | "native"
  | "objc"
  | "swift"
  | "pe_native"
  | "dart"
  | "csharp"
  | "js"
  | "lua"
  | "rust"
  | "go"
  | "smali"
  | "asm"
  | (string & {});

export type CallGraphEdgeKind =
  | "static"
  | "jni"
  | "reflect"
  | "dynamic"
  | "vm_handler"
  | "deobf_recovered"
  | "ipc"
  | "hook"
  | "mem_rw"
  | "syscall"
  | "network"
  | "data_flow"
  | "objc_msg"
  | "xref";

/**
 * Swimlane a method belongs to, left → right: how a user action travels from an
 * entry point through app code and JNI / IPC bridges into native code and finally
 * a system-visible behavior (the "sink").
 */
export type CallGraphLayer = "entry" | "app" | "bridge" | "native" | "sink";

/** What a method does to the outside world; drives the colored behavior badge. */
export type CallGraphBehavior =
  | "memory"
  | "process"
  | "hook"
  | "network"
  | "crypto"
  | "storage"
  | "ipc"
  | "device"
  | "ui_render"
  | "kernel_driver"
  | (string & {});

export type DeviceControlHolder = "operator" | "agent" | "idle";

export type DeviceControlAction = "take" | "release" | "start" | "stop" | "screenshot";

export interface DeviceControlState {
  holder: DeviceControlHolder;
  operator: boolean;
  agent?: string;
  /** ISO-8601 timestamp or unix seconds when operator lock expires. */
  locked_until?: string | number;
  /** Remaining or configured lease duration in seconds. */
  lease_seconds?: number;
  /** Optional reason the agent paused for human intervention (e.g. CAPTCHA/OTP/slider). */
  reason?: string;
  width: number;
  height: number;
  running: boolean;
  proxy_enabled?: boolean;
  proxy_addr?: string;
  error?: string;
}

export interface RevlabDevice {
  id: string;
  host_id?: string;
  host_name?: string;
  host_os?: RevlabHostOS;
  name: string;
  kind: RevlabEmulatorKind;
  platform: RevlabPlatform;
  abi?: string;
  online: boolean;
  adb_addr?: string;
  width?: number;
  height?: number;
  proxy_enabled?: boolean;
  control?: DeviceControlState;
}

export interface RevlabHost {
  id: string;
  name: string;
  os: RevlabHostOS;
  arch: RevlabHostArch;
  endpoint: string;
  online: boolean;
  last_seen?: string | number;
  latency_ms?: number;
  version?: string;
  tools: string[];
  tool_versions?: Record<string, string>;
  custom_tools?: RevlabCustomToolSpec[];
  devices?: RevlabDevice[];
}

export interface RevlabTarget {
  id: string;
  task_id?: string;
  asset_id?: string;
  kind: RevlabTargetKind;
  platform: RevlabPlatform;
  sha256: string;
  label?: string;
  filename?: string;
  size_bytes?: number;
  phase?: RevlabPhase;
  packer?: string;
  obfuscation_level?: "none" | "L1" | "L2" | "L3";
  is_packed?: boolean;
  arch?: string;
  recognition_source?: string;
  recognition_confidence?: string | number;
  protection_summary?: RevlabProtectionPostureSummary;
  notes?: string;
  /**
   * Path of the stored sample relative to the task workspace (e.g. "revlab/app.apk"
   * or "uploads/app.apk"). Older servers omit it; see sampleRelPath() in api.ts.
   */
  rel_path?: string;
  created_at?: string | number;
  updated_at?: string | number;

  // ---- Project summary (GET /revlab/targets). Every field is optional: older servers omit them. ----
  /** Device bound to this project (PATCH /targets/{id}); the workspace's Live Screen opens it by default. */
  device_id?: string;
  host_id?: string;
  package_name?: string;
  node_count?: number;
  edge_count?: number;
  sink_count?: number;
  flow_count?: number;
  task_ids?: string[];
  active_task_id?: string;
  active_task_status?: string;
  /** Set by upload / pull-apk when the SHA-256 matched an existing project, which is returned instead. */
  deduplicated?: boolean;
  /** Server-persisted project research summary (GET /revlab/targets). */
  research_goal?: string;
  research_line_count?: number;
  research_entry_count?: number;
  research_checkpoint_count?: number;
}

/** PATCH /revlab/targets/{id}; empty strings clear a field (e.g. unbind the device). */
export interface RevlabTargetPatch {
  label?: string;
  notes?: string;
  device_id?: string;
  host_id?: string;
  package_name?: string;
}

/** One ARTEX task linked to a RevLab project (GET /revlab/targets/{id}/tasks). */
export interface RevlabProjectTask {
  id: string;
  name?: string;
  status: string;
  created_at?: string | number;
  /** Total tokens; the server may send the TokenTotal breakdown instead of a number. */
  tokens?:
    | number
    | { input_tokens?: number; output_tokens?: number; cache_read_tokens?: number; cache_write_tokens?: number };
  goals_total?: number;
  goals_met?: number;
  /** Total findings, or the per-severity buckets of a regular Task. */
  findings?: number | { critical?: number; high?: number; medium?: number; low?: number };
  paused?: boolean;
  queued?: boolean;
  subgraph_node_count?: number;
  subgraph_edge_count?: number;
}

export interface RevlabLaunchProjectTaskResult {
  task: Task;
  target_id: string;
  workspace_rel_path?: string;
  warnings?: string[];
}

export interface RevlabTool {
  id: string;
  name: string;
  class: RevlabToolClass;
  plane: RevlabExecutionPlane;
  approval: RevlabToolApprovalTier;
  platforms: RevlabPlatform[];
  host_os?: RevlabHostOS[];
  phases: RevlabPhase[];
  availability: RevlabToolAvailability;
  skill?: string;
  purpose: string;
  version?: string;
  upstream?: string;
  license_note?: string;
}

export interface CallGraphTraceSample {
  id?: string;
  timestamp?: string | number;
  thread?: string;
  hook_engine?: string;
  args?: string[];
  ret?: string;
  stack?: string[];
}

export interface CallGraphEvidenceLink {
  id: string;
  kind: "traffic" | "evidence" | "finding" | "file";
  label: string;
  method?: string;
  url?: string;
  status_code?: number;
  timestamp?: string | number;
  href?: string;
}

export interface CallGraphNode {
  id: string;
  label: string;
  symbol?: string;
  package_name?: string;
  class_name?: string;
  module_name?: string;
  address?: string;
  language: CallGraphLang;
  hit_count: number;
  dynamic_hits?: number;
  dynamic_verified?: boolean;
  first_hit_at?: string | number;
  is_entry?: boolean;
  is_jni_bridge?: boolean;
  is_obfuscated?: boolean;
  pseudocode?: string;
  decompiler?: string;
  trace_samples?: CallGraphTraceSample[];
  evidence_links?: CallGraphEvidenceLink[];
  /** Human-readable name from AI / static semantics, e.g. "登录请求签名". */
  semantic_name?: string;
  summary?: string;
  layer?: CallGraphLayer;
  behavior?: CallGraphBehavior;
  /** Where the code runs: "target_process", "system_server", "kernel"… */
  process_zone?: string;
  /** Origin classification for FLIRT / SDK noise collapsing (e.g. "app", "system_lib", "compiler_stub", "third_party_sdk"). */
  origin?: "app" | "system_lib" | "compiler_stub" | "third_party_sdk" | string;
  /** Strings, URLs, paths, offsets and imports that justified the classification. */
  static_evidence?: string[];
  tags?: string[];
}

export interface CallGraphEdge {
  id: string;
  source: string;
  target: string;
  kind: CallGraphEdgeKind;
  hit_count: number;
  is_jni?: boolean;
  label?: string;
  first_hit_at?: string | number;
}

export interface CallGraphStats {
  total_nodes: number;
  total_edges: number;
  dynamic_nodes: number;
  dynamic_verified_count?: number;
  dynamic_verified_nodes?: number;
  dynamic_edges: number;
  jni_bridges: number;
  sink_nodes?: number;
  flows_count?: number;
}

/** One ordered step of a feature flow; older writers send plain strings. */
export interface CallGraphFlowStep {
  id?: string;
  title?: string;
  label?: string;
  summary?: string;
  description?: string;
  node_id?: string;
  node_ids?: string[];
  behavior?: CallGraphBehavior;
}

/** A feature slice: the sub-graph implementing one user-visible capability. */
export interface CallGraphFeatureFlow {
  id: string;
  title: string;
  summary?: string;
  /** Free-form; behavior names (network, crypto…) get the matching color. */
  category?: string;
  entry_node_id?: string;
  sink_node_ids?: string[];
  node_ids?: string[];
  steps?: Array<string | CallGraphFlowStep>;
}

export interface CallGraphPath {
  node_ids: string[];
  edges: CallGraphEdge[];
  length: number;
}

export type CallGraphPathMode = "pair" | "sinks";

export interface CallGraphPathsResult {
  target_id: string;
  mode: CallGraphPathMode;
  from?: string;
  to?: string;
  paths: CallGraphPath[];
}

export interface CallGraphReport {
  target_id: string;
  filename: string;
  markdown: string;
}

export interface RevlabSubgraphScopeMeta {
  task_id?: number;
  intent_id?: number;
  protection_categories?: string[];
  matched_nodes: number;
  matched_edges: number;
  total_target_nodes: number;
  total_target_edges: number;
  unattributed_legacy?: boolean;
}

export interface RevlabProtectionCategorySummary {
  category: string;
  label?: string;
  label_zh?: string;
  status: "detected" | "suspected" | "not_found";
  evidence_node_count: number;
  dynamic_verified_count: number;
  representative_node_ids?: string[];
  matched_signals?: string[];
  related_gap_ids?: string[];
}

export interface RevlabProtectionTechniqueSummary {
  id: string;
  label: string;
  group: string;
  status: "detected" | "suspected";
  evidence_node_count: number;
  dynamic_verified_count?: number;
  matched_signals?: string[];
  representative_node_ids?: string[];
}

export interface RevlabProtectionPostureSummary {
  categories?: RevlabProtectionCategorySummary[];
  dimensions?: RevlabProtectionCategorySummary[];
  detected_techniques?: RevlabProtectionTechniqueSummary[];
  detected_categories?: string[];
  suspected_categories?: string[];
  detected_count?: number;
  suspected_count?: number;
  not_found_count?: number;
  total_protection_nodes?: number;
}

export interface CallGraphData {
  target_id: string;
  target_label?: string;
  nodes: CallGraphNode[];
  edges: CallGraphEdge[];
  stats?: CallGraphStats;
  truncated?: boolean;
  flows?: CallGraphFeatureFlow[];
  task_scope?: RevlabSubgraphScopeMeta;
}

export type RevlabCallGraphResponse = CallGraphData;

export type DeviceInputEvent =
  | {
      kind: "tap";
      x: number;
      y: number;
    }
  | {
      kind: "swipe";
      x1: number;
      y1: number;
      x2: number;
      y2: number;
      duration_ms?: number;
    }
  | {
      kind: "text";
      text: string;
    }
  | {
      kind: "key";
      keycode: "BACK" | "HOME" | "APP_SWITCH" | "ENTER" | "DEL" | "POWER" | "VOLUME_UP" | "VOLUME_DOWN" | string;
    };

export type DeviceStreamEvent =
  | {
      type: "status";
      status: DeviceControlState;
    }
  | {
      type: "frame";
      data: string;
      mime?: string;
      width?: number;
      height?: number;
      ts?: number;
    }
  | {
      type: "error";
      message: string;
    }
  | {
      type: "ping";
    };

export interface RevlabStatus {
  enabled: boolean;
  version?: string;
  hosts_online: number;
  hosts_total: number;
  devices_online: number;
  targets_count: number;
  active_streams: number;
  proxy_addr?: string;
  ca_cert_available?: boolean;
  ca_cert_url?: string;
}

export interface DeviceProxyResult {
  proxy_enabled: boolean;
  proxy_addr?: string;
  ca_installed?: boolean;
  message?: string;
}

export interface CallGraphQueryOptions {
  dynamicOnly?: boolean;
  hideNoise?: boolean;
  language?: CallGraphLang | "all";
  packagePrefix?: string;
  search?: string;
  limit?: number;
  taskId?: number | null;
  intentId?: number | null;
  protectionCategory?: string | null;
  contextHops?: number;
  signal?: AbortSignal;
}

export interface TopicCallGraphQueryOptions {
  taskId?: number | null;
  intentId?: number | null;
  protectionCategory?: string | null;
  contextHops?: number;
  signal?: AbortSignal;
}

export type RevlabEmulatorState = "running" | "stopped" | "starting" | "stopping" | "unknown";

export type RevlabEmulatorAction = "start" | "stop";

/**
 * One emulator instance a revlab-hostd node discovered on disk (AVD profile,
 * MuMu / LDPlayer index, redroid container), whether or not it is booted.
 * Booted instances also show up in /revlab/devices once adb sees them.
 */
export interface RevlabEmulator {
  /** Stable instance id when the host reports one; otherwise host_id + kind + name identify it. */
  id?: string;
  host_id: string;
  host_name?: string;
  host_os?: RevlabHostOS;
  kind: RevlabEmulatorKind;
  /** Instance identifier passed back to /emulators/action, e.g. "pixel_6_api35" or MuMu index "0". */
  name: string;
  display_name?: string;
  abi?: string;
  api_level?: number;
  adb_addr?: string;
  state?: RevlabEmulatorState;
  /** Older hosts report a boolean instead of state. */
  running?: boolean;
  /** Device id in /revlab/devices when the instance is booted. */
  device_id?: string;
  /** False when the host lacks the CLI to drive this instance (e.g. no adb); start/stop would fail. */
  controllable?: boolean;
  platform?: RevlabPlatform;
  error?: string;
}

/** Per-host failure or warning from GET /emulators (host unreachable, list truncated...). */
export interface RevlabEmulatorHostError {
  host_id: string;
  host_name?: string;
  error: string;
}

export interface RevlabEmulatorList {
  emulators: RevlabEmulator[];
  errors: RevlabEmulatorHostError[];
}

export interface RevlabEmulatorActionResult {
  ok?: boolean;
  state?: RevlabEmulatorState;
  message?: string;
  device?: RevlabDevice;
}

export interface RevlabADBConnectResult {
  connected?: boolean;
  ok?: boolean;
  address?: string;
  message?: string;
  device?: RevlabDevice;
}

export interface RevlabInstallResult {
  installed?: boolean;
  ok?: boolean;
  package?: string;
  message?: string;
}

// ---------- Environment Doctor (mirrors revlab/doctor.go) ----------

export type DoctorCategory = "core" | "android" | "ios" | "native" | "deobfuscate" | "windows_pe" | "traffic";

export type DoctorTier = "required" | "recommended" | "optional";

export type DoctorCheckStatus = "ok" | "missing" | "optional_missing" | "not_applicable";

/** Copy-pasteable remediation for one dependency on one OS (OSInstallGuide). */
export interface DoctorInstallGuide {
  /** brew / winget / apt / pip / docker command; absent for licensed tools such as IDA. */
  command?: string;
  /** "NAME" (must be set, value is up to you) or "NAME=value" (suggested value). */
  env_vars?: string[];
  verify_cmd?: string;
  docs_url?: string;
  notes?: string;
}

export interface DoctorCheckResult {
  id: string;
  tool_id?: string;
  name: string;
  category: DoctorCategory | "custom";
  tier: DoctorTier;
  status: DoctorCheckStatus;
  detected_path?: string;
  error?: string;
  impact_missing: string;
  fallback?: string;
  guide: DoctorInstallGuide;
}

/**
 * Readiness of one host, or a synthetic template for an OS when no host is
 * connected (host_id empty, online false) so first-time users still see what to install.
 */
export interface DoctorReport {
  host_id: string;
  host_name: string;
  os: RevlabHostOS;
  arch?: RevlabHostArch;
  online: boolean;
  ready_count: number;
  missing_required: number;
  missing_recommended?: number;
  missing_optional: number;
  total_applicable: number;
  score_percent: number;
  checks: DoctorCheckResult[];
}

// ---------- Host tool configuration (GET/PUT /api/revlab/hosts/{id}/tool-config) ----------

/** Doctor categories plus "custom" for operator-registered tools; unknown values still render. */
export type RevlabCustomToolCategory = DoctorCategory | "custom";

/** Where hostd found the path it uses for a tool. */
export type RevlabToolPathSource = "override" | "env" | "auto_probe";

/** An operator-registered CLI that hostd probes alongside the built-in catalog. */
export interface RevlabCustomToolSpec {
  id: string;
  name: string;
  /** core | android | ios | native | deobfuscate | windows_pe | traffic | custom */
  category: RevlabCustomToolCategory | string;
  /** Absolute path or a name resolved on PATH. */
  binary: string;
  /** Arguments that print a version, e.g. ["--version"]. */
  version_args?: string[];
  platforms?: string[];
  /** false = the tool may change the target (patch, install, write); agents gate it accordingly. */
  read_only: boolean;
  purpose?: string;
  // Probe results filled in by hostd; never sent back on PUT.
  available?: boolean;
  resolved_path?: string;
  detected_version?: string;
  error?: string;
}

/**
 * Per-host tool resolution settings. overrides maps a catalog tool id (DoctorCheckResult.tool_id,
 * e.g. "ida", "ghidra", "neverd") to an explicit path; env sets path variables hostd honours
 * (REVLAB_IDA_PATH, GHIDRA_INSTALL_DIR, ...). Saving hot-reloads hostd and re-probes.
 */
export interface RevlabHostToolConfig {
  config_path?: string;
  overrides: Record<string, string>;
  env: Record<string, string>;
  custom_tools: RevlabCustomToolSpec[];
  /** tool id → where its path came from; tools absent here were not detected. */
  sources?: Record<string, RevlabToolPathSource | string>;
  probed_tools?: string[];
  tool_paths?: Record<string, string>;
}

export type RevlabHostToolConfigUpdate = Pick<RevlabHostToolConfig, "overrides" | "env" | "custom_tools">;

// ---------- Installed apps on a live device (pull-apk / app-action) ----------

/** One installed package as reported by `pm list packages -f` on the device. */
export interface RevlabDevicePackage {
  package: string;
  /** On-device path of base.apk, e.g. /data/app/~~abc==/com.foo-xyz==/base.apk. */
  apk_path: string;
  is_system: boolean;
  running: boolean;
  pid?: number;
}

export interface RevlabDevicePackageList {
  device_id: string;
  host_id: string;
  packages: RevlabDevicePackage[];
}

/** pull-apk stores the APK as a normal RevLab target, so it slots into the sample list as-is. */
export type RevlabPullApkResult = RevlabTarget & {
  launched?: boolean;
  remote_path?: string;
};

export type RevlabAppAction = "launch" | "stop" | "debug_info";

export interface RevlabAppActionResult {
  ok?: boolean;
  package: string;
  action: string;
  message?: string;
}

/** What an operator needs to pick a strategy: JDWP when debuggable, Frida otherwise. */
export interface RevlabAppDebugInfo {
  package: string;
  running: boolean;
  pid?: number;
  apk_path?: string;
  debuggable?: boolean;
  frida_server_running?: boolean;
  abi?: string;
}

// ---------- Server-persisted project research workspace ----------

export type RevlabResearchKind = "fact" | "hypothesis" | "conflict" | "todo" | "checkpoint";

export type RevlabResearchLineStatus = "active" | "archived" | "merged";

export type RevlabResearchLedgerStatus = "draft" | "evidenced" | "reviewed" | "conflicted" | "stale";

export interface RevlabResearchEntry {
  id: string;
  target_id: string;
  line_id: string;
  kind: RevlabResearchKind;
  title: string;
  body: string;
  source: string;
  task_id?: number;
  version?: number;
  applicable_target_id?: string;
  created_at: string;
  updated_at: string;
  /** Commercial Evidence Ledger status (V2.2). */
  status?: RevlabResearchLedgerStatus | string;
  ledger_status?: RevlabResearchLedgerStatus | string;
  review_status?: RevlabResearchLedgerStatus | string;
  reviewed_by?: string;
  reviewed_at?: string;
  review_note?: string;
  node_id?: string;
  node_ids?: string[];
  cited_node_ids?: string[];
  supporting_refs?: string[];
  contradicting_refs?: string[];
  evidence_refs?: string[];
  inherited_from_target_id?: string;
  inherited_from_entry_id?: string;
  inheritance_score?: number;
  inheritance_reasons?: string[];
  meta?: Record<string, unknown>;
}

export interface RevlabResearchEntryReviewPayload {
  status?: RevlabResearchLedgerStatus;
  ledger_status?: RevlabResearchLedgerStatus;
  review_note?: string;
  note?: string;
  reason?: string;
  expected_version?: number;
  supporting_refs?: string[];
  contradicting_refs?: string[];
  applicable_target_id?: string | null;
}

export type RevlabReplayDetectedTechnique = RevlabProtectionTechniqueSummary | string;

export interface RevlabReplayTargetIdentity {
  id?: string;
  target_id?: string;
  name?: string;
  label?: string;
  filename?: string;
  sha256?: string;
  kind?: string;
  format?: string;
  platform?: string;
  arch?: string;
  package_name?: string;
  detected_techniques?: RevlabReplayDetectedTechnique[];
}

export interface RevlabReplayCitedNode {
  id: string;
  label?: string;
  name?: string;
  semantic_name?: string;
  language?: string;
  lang?: string;
  layer?: string;
  address?: string;
  addr?: string;
  hit_count?: number;
  dynamic_hits?: number;
  meta?: Record<string, unknown>;
}

export interface RevlabReplayRevision {
  id?: string;
  version?: number;
  action?: string;
  status?: string;
  from_state?: string;
  to_state?: string;
  actor?: string;
  reviewed_by?: string;
  note?: string;
  summary?: string;
  timestamp?: string;
  created_at?: string;
}

export interface RevlabResearchEntryReplay {
  target_id?: string;
  entry_id?: string;
  target?: RevlabReplayTargetIdentity;
  target_identity?: RevlabReplayTargetIdentity;
  entry: RevlabResearchEntry;
  line_title?: string;
  ledger_status?: RevlabResearchLedgerStatus | string;
  reviewed_by?: string;
  reviewed_at?: string;
  review_note?: string;
  inheritance?: {
    from_target_id?: string;
    from_target_label?: string;
    from_entry_id?: string;
    match_score?: number;
    match_reasons?: string[];
    inherited_at?: string;
  } | null;
  linked_nodes?: RevlabReplayCitedNode[];
  cited_nodes?: RevlabReplayCitedNode[];
  nodes?: RevlabReplayCitedNode[];
  timeline_events?: RevlabTimelineEvent[];
  events?: RevlabTimelineEvent[];
  revisions?: RevlabReplayRevision[];
  history?: RevlabReplayRevision[];
}

export interface RevlabResearchLine {
  id: string;
  target_id: string;
  project_id?: string;
  title: string;
  summary?: string;
  status: RevlabResearchLineStatus;
  created_at: string;
  updated_at: string;
  entries: RevlabResearchEntry[];
}

export interface RevlabResearchWorkspace {
  target_id: string;
  research_goal: string;
  lines: RevlabResearchLine[];
}

export interface RevlabResearchImportResult {
  imported_lines: number;
  imported_entries: number;
  workspace: RevlabResearchWorkspace;
}

// ---------- Multi-object business projects & version diff (R02/R03/R11) ----------

export type RevlabProjectObjectRole = "primary" | "version" | "component" | "companion";

export interface RevlabProjectObject {
  project_id: string;
  target_id: string;
  role: RevlabProjectObjectRole;
  version_tag?: string;
  notes?: string;
  added_at: string;
  label?: string;
  kind?: string;
  platform?: string;
  sha256?: string;
  package_name?: string;
  node_count: number;
  flow_count: number;
  sink_count: number;
}

export interface RevlabBusinessProject {
  id: string;
  name: string;
  description?: string;
  research_goal?: string;
  status: "active" | "archived";
  default_device_id?: string;
  default_host_id?: string;
  created_at: string;
  updated_at: string;
  objects: RevlabProjectObject[];
}

export interface RevlabDiffNodeItem {
  id: string;
  name: string;
  semantic_name?: string;
  lang?: string;
  layer?: string;
  behavior?: string;
  addr?: string;
  change?: string;
}

export interface RevlabTargetDiffSide {
  id: string;
  label: string;
  kind: string;
  platform: string;
  sha256: string;
  is_packed: boolean;
  node_count: number;
  edge_count: number;
  flow_count: number;
  symbol_maps: number;
}

export interface RevlabTargetDiff {
  base: RevlabTargetDiffSide;
  head: RevlabTargetDiffSide;
  summary: {
    same_sha256: boolean;
    common_nodes: number;
    added_nodes: number;
    removed_nodes: number;
    changed_nodes: number;
    added_sinks: number;
    removed_sinks: number;
    inheritable_syms: number;
    protected_reviewed: number;
  };
  added_nodes: RevlabDiffNodeItem[];
  removed_nodes: RevlabDiffNodeItem[];
  changed_nodes: RevlabDiffNodeItem[];
  added_sinks: RevlabDiffNodeItem[];
  removed_sinks: RevlabDiffNodeItem[];
  added_flows: string[];
  removed_flows: string[];
}

// ---------- Code / decompilation reader & semantic symbols (R06/R08) ----------

export interface RevlabCodeFileItem {
  path: string;
  name: string;
  kind: "archive" | "workspace";
  category: "manifest" | "dex" | "native_lib" | "source" | "config" | "resource" | "binary" | (string & {});
  size: number;
}

export interface RevlabCodeSymbolItem {
  id: string;
  original_name: string;
  semantic_name?: string;
  comment?: string;
  reviewed: boolean;
  mapping_source?: string;
  lang?: string;
  pkg?: string;
  addr?: string;
  layer?: string;
  behavior?: string;
  has_pseudocode: boolean;
  hit_count: number;
  evidence_count: number;
}

export interface RevlabCodeTree {
  target_id: string;
  files: RevlabCodeFileItem[];
  files_truncated: boolean;
  symbols: RevlabCodeSymbolItem[];
  stats: {
    file_count: number;
    symbol_count: number;
    pseudocode_count: number;
    reviewed_count: number;
  };
}

export interface RevlabSymbolMapping {
  target_id: string;
  symbol_id: string;
  original_name: string;
  semantic_name: string;
  comment?: string;
  reviewed: boolean;
  source: "human" | "ai" | "inherited";
  updated_at: string;
}

export interface RevlabCodeXref {
  id: string;
  name: string;
  semantic_name?: string;
  edge_kind: string;
  hit_count: number;
}

export interface RevlabCodeFileContent {
  kind: "symbol" | "archive" | "workspace";
  path?: string;
  node_id?: string;
  title: string;
  language: string;
  size?: number;
  truncated?: boolean;
  is_synthetic?: boolean;
  is_binary: boolean;
  content: string;
  mapping?: RevlabSymbolMapping | null;
  callers?: RevlabCodeXref[];
  callees?: RevlabCodeXref[];
}

export interface RevlabSymbolInheritResult {
  ok: boolean;
  target_id: string;
  from_target_id: string;
  inherited: number;
  skipped_reviewed: number;
}

/** POST /devices/{id}/frida/ensure: pushes (if needed) and starts frida-server on an Android device. */
export interface RevlabFridaEnsureResult {
  ok: boolean;
  device_id: string;
  running: boolean;
  /** true when this call launched frida-server; false when it was already running. */
  started: boolean;
  pid?: number;
  binary_path?: string;
  device_abi?: string;
  host_frida_version?: string;
  message?: string;
}

/** One call-graph method the dynamic trace observed, already written back onto the graph. */
export interface RevlabDynamicTraceHit {
  node_id: string;
  name?: string;
  hit_count: number;
}

export interface RevlabSkippedTraceTarget {
  index?: number;
  node_id?: string;
  name?: string;
  lang?: string;
  reason?: string;
}

/** POST /targets/{id}/dynamic-trace: ensure Frida, launch the app, sample hooks, write hits back. */
export interface RevlabDynamicTraceResult {
  ok: boolean;
  target_id: string;
  host_id?: string;
  device_id: string;
  package: string;
  pid?: number;
  frida_started?: boolean;
  hooked_count?: number;
  java_bridge_ready?: boolean;
  java_hooked_count?: number;
  task_id?: number;
  hit_nodes: number;
  total_hits: number;
  duration_ms?: number;
  diff_phase?: "baseline" | "triggered";
  hits?: RevlabDynamicTraceHit[];
  warnings?: string[];
  skipped_targets?: RevlabSkippedTraceTarget[];
}

// ---------- RevLab 2.0 Commercial Workbench Domain Types ----------

export type RevlabTopicLens = "feature-trace" | "decision-flow" | "protection-map" | "security-audit";

export type RevlabEdgeGranularity = "module" | "class" | "function" | "branch";

export type RevlabGapReason =
  | "packed"
  | "reflection"
  | "async"
  | "permission"
  | "truncated"
  | "unobserved"
  | "native_boundary"
  | "server_boundary"
  | "obfuscated";

export interface RevlabEvidenceFlags {
  static_fact: boolean;
  dynamic_verified: boolean;
  inferred: boolean;
  conflict: boolean;
  human_reviewed: boolean;
  dynamic_hit_count?: number;
  seq_numbers?: number[];
  conflict_reason?: string;
}

export interface RevlabGapAnchor {
  id: string;
  anchor_node_id: string;
  reason: RevlabGapReason | string;
  summary: string;
  suggested_action?: string;
  source_label?: string;
  target_label?: string;
  template_key?: string;
  lens_relevant?: boolean;
}

export interface RevlabTopicNode {
  id: string;
  name?: string;
  semantic_name?: string;
  layer?: string;
  swimlane: string;
  granularity?: RevlabEdgeGranularity;
  evidence: RevlabEvidenceFlags;
  relevance?: number;
  highlight?: boolean;
  protection_categories?: string[];
}

export interface RevlabTopicEdge {
  src_id: string;
  dst_id: string;
  kind: string;
  hit_count?: number;
  granularity: RevlabEdgeGranularity;
  evidence: RevlabEvidenceFlags;
}

export interface RevlabTopicProjection {
  target_id: string;
  lens: RevlabTopicLens;
  swimlanes: string[];
  nodes: RevlabTopicNode[];
  edges: RevlabTopicEdge[];
  module_edges?: RevlabTopicEdge[];
  method_edges?: RevlabTopicEdge[];
  gaps: RevlabGapAnchor[];
  task_scope?: RevlabSubgraphScopeMeta;
  protection_summary?: RevlabProtectionPostureSummary;
  stats: {
    total_nodes: number;
    total_edges?: number;
    module_edge_count?: number;
    method_edge_count?: number;
    static_fact_nodes: number;
    dynamic_verified_nodes: number;
    dynamic_verified_count?: number;
    inferred_nodes: number;
    human_reviewed_nodes: number;
    conflict_nodes: number;
    conflict_edges?: number;
    gap_count: number;
    highlighted_nodes?: number;
    lens_core_nodes?: number;
  };
}

export interface RevlabTimelineEvent {
  seq: number;
  id?: string;
  target_id: string;
  line_id?: string;
  kind: string;
  scope?: "project" | "target_shared" | (string & {});
  title?: string;
  node_id?: string;
  summary?: string;
  payload?: Record<string, unknown>;
  created_at: string;
}

export interface RevlabTimelineResponse {
  target_id: string;
  events: RevlabTimelineEvent[];
  latest_seq: number;
}

export interface RevlabDiffCandidate {
  node_id: string;
  name: string;
  layer?: string;
  triggered_hits: number;
  baseline_hits: number;
  score: number;
  reason: string;
  exclusive_blocks?: string[];
}

export interface RevlabStructField {
  offset: number;
  name: string;
  type:
    | "int8"
    | "uint8"
    | "int16"
    | "uint16"
    | "int32"
    | "uint32"
    | "int64"
    | "uint64"
    | "float32"
    | "float64"
    | "bool"
    | "ptr"
    | "cstring"
    | "bytes"
    | "protobuf"
    | "tlv"
    | (string & {});
  size: number;
  endian?: "little" | "big";
  comment?: string;
  node_refs?: string[];
  verified?: boolean;
}

export interface RevlabStructRecord {
  id: string;
  target_id: string;
  name: string;
  base_addr?: string;
  protocol_hint?: string;
  endian?: "little" | "big";
  pointer_size?: 4 | 8;
  fields: RevlabStructField[];
  created_at?: string;
  updated_at?: string;
}

export interface RevlabPointerPreview {
  offset?: number;
  field_offset?: number;
  field_name?: string;
  address?: string;
  target_addr?: string;
  symbol?: string;
  module_offset?: string;
  hex_preview?: string;
  ascii_preview?: string;
  readable?: boolean;
  error?: string;
}

export interface RevlabDecodedField {
  offset: number;
  name: string;
  type: string;
  raw_hex: string;
  value: string;
  confidence?: number;
  warning?: string;
  target_address?: string;
  pointer_target?: string;
  module_offset?: string;
  pointer_preview?: RevlabPointerPreview;
}

export interface RevlabStructDecodeResult {
  struct_def: RevlabStructRecord;
  fields: RevlabDecodedField[];
  c_header: string;
  python_struct: string;
}

export interface RevlabLiveMemoryReadRequest {
  address: string;
  size: number;
  host_id?: string;
  device_id?: string;
  pid?: number;
  package?: string;
  package_name?: string;
  process_name?: string;
  module?: string;
  endian?: "little" | "big";
  endianness?: "little" | "big";
  pointer_size?: 4 | 8;
  ptr_size?: 4 | 8;
  deref_offsets?: number[];
  struct_id?: string;
  struct_def?: Partial<RevlabStructRecord>;
}

export interface RevlabLiveMemoryReadResult {
  ok?: boolean;
  target_id?: string;
  host_id?: string;
  device_id?: string;
  pid?: number;
  resolved_pid?: number;
  process?: string;
  resolved_process?: string;
  address?: string;
  resolved_address?: string;
  module_offset?: string;
  module?: string;
  module_name?: string;
  offset?: number | string;
  size: number;
  hex: string;
  ascii_preview?: string;
  raw_base64?: string;
  backend?: string;
  timestamp?: string | number;
  read_at?: string | number;
  pointer_previews?: Record<string, RevlabPointerPreview> | RevlabPointerPreview[];
  struct_id?: string;
  struct_def?: RevlabStructRecord;
  decoded_fields?: RevlabDecodedField[];
  decode_error?: string;
  decoded?: RevlabStructDecodeResult;
  warnings?: string[];
  error?: string;
}

export interface RevlabAdapterImportResult {
  adapter: string;
  nodes_added: number;
  edges_added: number;
  symbols_imported: number;
  warnings?: string[];
  rpc_findings?: string[];
}

export interface RevlabBridgeSymbol {
  id?: string;
  addr?: string;
  original_name: string;
  semantic_name: string;
  comment?: string;
  reviewed?: boolean;
  source?: string;
}

export interface RevlabToolBridgeBundle {
  tool: "ida" | "ghidra" | "jadx";
  target_id: string;
  exported_at?: string;
  symbols: RevlabBridgeSymbol[];
  bookmarks?: Array<{ addr: string; label: string; comment?: string; category?: string }>;
}

export interface RevlabBridgeSyncPreview {
  tool: string;
  to_add: RevlabBridgeSymbol[];
  to_update: RevlabBridgeSymbol[];
  conflicts: Array<{
    key: string;
    existing: RevlabBridgeSymbol;
    incoming: RevlabBridgeSymbol;
    protected_reviewed: boolean;
    reason: string;
  }>;
  unchanged: number;
}

export interface RevlabSearchResult {
  kind: string;
  id: string;
  title: string;
  subtitle?: string;
  location?: string;
  score: number;
  meta?: Record<string, unknown>;
}

export interface RevlabSearchResponse {
  query: string;
  total: number;
  results: RevlabSearchResult[];
  partial_errors?: Record<string, string>;
}

export interface RevlabCapabilityRow {
  platform: string;
  format: string;
  arch: string;
  arches?: string[];
  capability: string;
  status: "verified" | "available" | "preview_only" | "unavailable";
  tool?: string;
  tools: string[];
  missing_tools: string[];
  notes?: string;
  host_ids?: string[];
}

export interface RevlabCapabilitiesResponse {
  hosts: Array<{
    host_id: string;
    host_name?: string;
    host_os: string;
    host_arch: string;
    online: boolean;
    live: boolean;
    rows: RevlabCapabilityRow[];
  }>;
  matrix: RevlabCapabilityRow[];
}

export interface RevlabTargetPolicy {
  target_id: string;
  auth_mode: "read_only" | "authorized_test";
  egress_mode: "allow_external" | "redacted_only" | "local_only";
  require_approval: boolean;
  owner_note?: string;
  notes?: string;
  updated_at?: string;
}

export interface RevlabAIContextResponse {
  target_id: string;
  target_sha256?: string;
  node_id?: string;
  line_id?: string;
  lens?: string;
  action?: string;
  egress_mode?: string;
  policy?: RevlabTargetPolicy;
  external_model_blocked: boolean;
  redacted_count: number;
  injection_warnings: string[];
  included_items: Array<{ kind: string; id: string; label?: string; title?: string }>;
  excluded_items: Array<{ kind: string; id: string; reason: string }>;
  safe_prompt_envelope: string;
}

export interface RevlabVerificationTrial {
  case_id: string;
  input?: Record<string, unknown>;
  client_outcome: "allowed" | "blocked" | "mutated" | "crash" | "error";
  server_status?: number;
  server_rejected?: boolean;
  stack_matched: boolean;
  call_stack?: string[];
  protection_triggered?: boolean;
  crash_detected?: boolean;
  restored_ok?: boolean;
  notes?: string;
}

export interface RevlabVerificationPlan {
  id: string;
  target_id: string;
  line_id?: string;
  node_id: string;
  title: string;
  mode: string;
  test_kind?: string;
  status: string;
  verdict?: string;
  verdict_summary?: string;
  restore_status?: string;
  restore_verified?: boolean;
  approved_by?: string;
  approval_note?: string;
  approved_at?: string;
  test_matrix?: Array<Record<string, unknown>>;
  results?: Record<string, unknown>;
  attribution?: Record<string, unknown>;
  created_at?: string;
  updated_at?: string;
}

export interface RevlabBaselineRecord {
  id: string;
  target_id: string;
  label: string;
  target_sha256?: string;
  node_count: number;
  edge_count: number;
  created_at: string;
}

export interface RevlabRegressionResult {
  target_id?: string;
  baseline_id: string;
  baseline_label?: string;
  baseline_target_id?: string;
  current_target_id: string;
  diff: {
    baseline_id: string;
    current_target_id: string;
    added_nodes?: string[];
    removed_nodes?: string[];
    changed_nodes?: string[];
    migrated_nodes?: Array<{
      old_node_id: string;
      new_node_id: string;
      old_id?: string;
      new_id?: string;
      name?: string;
      reason: string;
      confidence?: number;
      match_score?: number;
      match_reasons?: string[];
      needs_review?: boolean;
    }>;
    added_flows?: string[];
    removed_flows?: string[];
    stale_evidence_ids?: string[];
    summary: string;
  };
  stale_entries: Array<{
    entry_id: string;
    line_id: string;
    kind: string;
    title: string;
    source: string;
    reason: string;
  }>;
}

export interface RevlabPlaybookStep {
  id: string;
  title: string;
  action: string;
  description: string;
}

export interface RevlabPlaybook {
  id: string;
  title: string;
  name?: string;
  category?: string;
  summary: string;
  recommended_lens: RevlabTopicLens;
  required_tools: string[];
  steps: Array<RevlabPlaybookStep | string>;
  prompt_template?: string;
  prompt_templates?: string[];
}

export type RevlabIDELayoutPreset = "research" | "reading" | "observation" | "compare" | "focus";

export interface RevlabDiffMigratedNode {
  old_node_id?: string;
  new_node_id?: string;
  old_id?: string;
  new_id?: string;
  name?: string;
  reason?: string;
  match_score?: number;
  match_reasons?: string[];
  needs_review?: boolean;
}

export type RevlabInheritanceBucket = "reusable" | "needs_confirm" | "invalidated" | "new_findings";

export interface RevlabInheritanceItem {
  id: string;
  item_kind?: "symbol" | "research_entry" | "struct" | "node" | string;
  item_type?: "research_entry" | "semantic_name" | "struct_binding" | "new_node" | string;
  bucket?: RevlabInheritanceBucket | string;
  title?: string;
  name?: string;
  semantic_name?: string;
  old_node_id?: string;
  new_node_id?: string;
  source_node_id?: string;
  target_node_id?: string;
  entry_id?: string;
  source_entry_id?: string;
  symbol_id?: string;
  struct_id?: string;
  line_id?: string;
  summary?: string;
  reason?: string;
  confidence?: number;
  match_score?: number;
  match_reasons?: string[];
  needs_review?: boolean;
  old_status?: string;
  recommended_status?: string;
  target_status?: RevlabResearchLedgerStatus | string;
}

export interface RevlabInheritanceDiffSummary {
  unchanged?: number;
  changed?: number;
  added?: number;
  removed?: number;
  migrated?: number;
  needs_review?: number;
  added_edges?: number;
  removed_edges?: number;
}

export interface RevlabInheritanceReport {
  project_id?: string;
  from_target_id: string;
  to_target_id: string;
  from_label?: string;
  to_label?: string;
  generated_at?: string;
  diff_summary?: RevlabInheritanceDiffSummary;
  summary?: {
    reusable?: number;
    needs_confirm?: number;
    invalidated?: number;
    new_findings?: number;
    total_evaluated?: number;
  };
  reusable: RevlabInheritanceItem[];
  needs_confirm: RevlabInheritanceItem[];
  invalidated: RevlabInheritanceItem[];
  new_findings: RevlabInheritanceItem[];
}

export type RevlabVersionInheritancePreview = RevlabInheritanceReport;

export interface RevlabVersionInheritanceApplyPayload {
  from_target_id: string;
  to_target_id: string;
  item_ids: string[];
  target_line_id?: string;
  idempotency_key?: string;
}

export interface RevlabVersionInheritanceApplyItemResult {
  item_id: string;
  item_type?: string;
  bucket?: string;
  status: "applied" | "skipped" | "failed" | (string & {});
  reason?: string;
  target_node_id?: string;
  created_id?: string;
  needs_review?: boolean;
  ledger_status?: string;
}

export interface RevlabVersionInheritanceApplyResult {
  ok?: boolean;
  project_id?: string;
  from_target_id?: string;
  to_target_id?: string;
  applied_count?: number;
  skipped_count?: number;
  failed_count?: number;
  results?: RevlabVersionInheritanceApplyItemResult[];
  idempotent_replay?: boolean;
  warnings?: string[];
}

export interface RevlabDiffOverlay {
  added: string[];
  removed: string[];
  changed: string[];
  migrated?: RevlabDiffMigratedNode[];
  label: string;
}

export interface RevlabReportIntegrityManifest {
  completeness?: string;
  evaluation_status?: string;
  restore_health?: string;
  failed_sources?: string[];
  generated_at?: string;
}

export interface RevlabReportQualityAssessment {
  runtime_audit?: {
    experiments: number;
    verified: number;
    review_conflict: number;
    missing_provenance: number;
    code_versions: number;
    automated: Record<string, number>;
    manual: Record<string, number>;
    recovery: Record<string, number>;
  };
  target_id?: string;
  project_id?: string;
  delivery_ready?: boolean;
  research_entries?: RevlabResearchEntry[];
  integrity?: RevlabReportIntegrityManifest;
  assessment?: {
    completeness?: string;
    evaluation_status?: string;
    restore_health?: string;
    clean_verified?: boolean;
    conclusion?: string;
    verdict_counts?: Record<string, number>;
    remediation_priorities?: Array<{
      priority?: string;
      title?: string;
      detail?: string;
      node_id?: string;
    }>;
  };
  graph_summary?: {
    conflict_count?: number;
    flows_count?: number;
    gaps?: RevlabGapAnchor[];
    stats?: RevlabTopicProjection["stats"];
  };
  protection_summary?: RevlabProtectionPostureSummary;
}

export type {
  RuntimeExecution,
  RuntimeExperiment,
  RuntimeExperimentScope,
  RuntimePreflight,
} from "./runtime-experiments";
