"use client";

import * as React from "react";

import {
  AlertTriangleIcon,
  CheckCircle2Icon,
  CheckIcon,
  ChevronDownIcon,
  ChevronUpIcon,
  CopyIcon,
  DownloadIcon,
  FileTextIcon,
  GitBranchIcon,
  GitCompareIcon,
  Loader2Icon,
  RefreshCwIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  WrenchIcon,
} from "lucide-react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { intlLocale, t } from "@/i18n";
import { cn, copyText } from "@/lib/utils";

import {
  applyRevlabVersionInheritance,
  createBaseline,
  exportAudienceReport,
  getCallGraphReport,
  getReportQualityAssessment,
  getRevlabVersionInheritance,
  listBaselines,
  runRegressionAgainstBaseline,
  sampleRelPath,
} from "./api";
import {
  createInheritancePreviewGuard,
  type InheritanceApplySummary,
  normalizeDetectedTechniques,
  resolveGraphCoverage,
  summarizeInheritanceApplyResult,
  summarizeLedgerEvidence,
} from "./contract-utils";
import { present, targetLabel } from "./device-meta";
import { projectKindLabel } from "./project-list";
import {
  createRegressionGuard,
  isRegressionResultCurrent,
  matchesDeliveryLedger,
  resolveRegressionBaselineLabel,
  shouldApplyFreezeSelection,
} from "./report-utils";
import type {
  CallGraphReport,
  RevlabBaselineRecord,
  RevlabDevice,
  RevlabInheritanceBucket,
  RevlabInheritanceItem,
  RevlabProjectTask,
  RevlabProtectionTechniqueSummary,
  RevlabRegressionResult,
  RevlabReportQualityAssessment,
  RevlabResearchEntry,
  RevlabResearchWorkspace,
  RevlabTarget,
  RevlabVersionInheritancePreview,
} from "./types";

export type ProjectReportDiffOverlay = {
  added: string[];
  removed: string[];
  changed: string[];
  migrated?: Array<{ old_node_id?: string; new_node_id?: string; old_id?: string; new_id?: string; reason?: string }>;
  label: string;
};

export interface ProjectReportProps {
  project: RevlabTarget;
  businessProjectId?: string;
  projectTargets?: RevlabTarget[];
  boundDevice?: RevlabDevice;
  research: RevlabResearchWorkspace | null;
  tasks: RevlabProjectTask[];
  onViewDiffOnGraph?: (diff: ProjectReportDiffOverlay) => void;
  onHighlightDiffOnGraph?: (diff: ProjectReportDiffOverlay) => void;
  onContinueWork?: (sub: "graph" | "research" | "code") => void;
  onResearchMutated?: () => void;
  refreshVersion?: number;
}

function formatMatchScorePct(score: number | undefined): string | null {
  if (typeof score !== "number" || !Number.isFinite(score)) return null;
  const pct = score <= 1 ? Math.round(score * 100) : Math.round(score);
  return `${Math.max(0, Math.min(100, pct))}%`;
}

function localizeMatchReason(raw: string): string {
  const norm = raw.trim().toLowerCase();
  switch (norm) {
    case "cfg":
    case "cfg_shape":
    case "cfg_topology":
      return t("CFG");
    case "string_xref":
    case "strings":
    case "string_xrefs":
      return t("String Xref");
    case "call_sig":
    case "call_signature":
    case "signature":
      return t("Call signature");
    case "simhash":
    case "code_simhash":
      return t("SimHash");
    case "semantic_name":
    case "reviewed_semantic":
      return t("Reviewed name");
    case "exact_symbol":
    case "exact_id":
      return t("Exact symbol");
    default:
      return raw;
  }
}

const BUILTIN_SUMMARY_RE =
  /^nodes:\s*\+(\d+)\s*-(\d+)\s*~(\d+)\s*migrated:(\d+)\s*\|\s*edges:\s*\+(\d+)\s*-(\d+)\s*\|\s*flows:\s*\+(\d+)\s*-(\d+)\s*\|\s*stale_evidence:\s*(\d+)$/i;
const STALE_REF_RE = /^references node\(s\) removed, changed, or migrated since baseline (.+)$/i;
const MATCH_SIG_RE = /^matched by symbol signature \((.+)\)$/i;
const MATCH_SEM_RE = /^matched by reviewed semantic name \((.+)\)$/i;

function localizeRegressionSummary(diff: RevlabRegressionResult["diff"]): string {
  const raw = diff.summary?.trim() ?? "";
  const m = raw.match(BUILTIN_SUMMARY_RE);
  if (m) {
    return t(
      "Nodes +{added} -{removed} ~{changed} (migrated {migrated}) · Edges +{addedEdges} -{removedEdges} · Flows +{addedFlows} -{removedFlows} · Stale evidence {stale}",
      {
        added: Number(m[1]),
        removed: Number(m[2]),
        changed: Number(m[3]),
        migrated: Number(m[4]),
        addedEdges: Number(m[5]),
        removedEdges: Number(m[6]),
        addedFlows: Number(m[7]),
        removedFlows: Number(m[8]),
        stale: Number(m[9]),
      },
    );
  }
  return raw;
}

function localizeRegressionReason(reason: string): string {
  const trimmed = reason.trim();
  const normalized = trimmed.toLowerCase();
  switch (normalized) {
    case "added":
      return t("Added");
    case "removed":
    case "node_removed":
      return t("Node removed");
    case "changed":
    case "node_changed":
      return t("Node changed");
    case "migrated":
    case "node_migrated":
      return t("Node migrated");
    case "signature_changed":
      return t("Signature changed");
    case "evidence_invalidated":
      return t("Evidence invalidated");
    case "flow_changed":
      return t("Feature flow changed");
    case "hash_changed":
      return t("Binary hash changed");
    default:
      break;
  }
  const staleMatch = trimmed.match(STALE_REF_RE);
  if (staleMatch) {
    return t("References node(s) removed, changed, or migrated since baseline {baseline}", {
      baseline: staleMatch[1],
    });
  }
  const sigMatch = trimmed.match(MATCH_SIG_RE);
  if (sigMatch) {
    return t("Matched by symbol signature ({sig})", { sig: sigMatch[1] });
  }
  const semMatch = trimmed.match(MATCH_SEM_RE);
  if (semMatch) {
    return t("Matched by reviewed semantic name ({name})", { name: semMatch[1] });
  }
  return reason;
}

type ExportAudienceOption = "consolidated" | "rd" | "security" | "executive" | "ci";
type ServerAudienceOption = Exclude<ExportAudienceOption, "consolidated">;

function audienceFormatMeta(audience: ExportAudienceOption): {
  ext: string;
  mime: string;
  isJson: boolean;
  exportLabel: string;
} {
  switch (audience) {
    case "security":
      return {
        ext: "json",
        mime: "application/json;charset=utf-8",
        isJson: true,
        exportLabel: t("Export .json"),
      };
    case "ci":
      return {
        ext: "sarif.json",
        mime: "application/json;charset=utf-8",
        isJson: true,
        exportLabel: t("Export .sarif.json"),
      };
    default:
      return {
        ext: "md",
        mime: "text/markdown;charset=utf-8",
        isJson: false,
        exportLabel: t("Export .md"),
      };
  }
}

function formatJsonPreview(raw: string): string {
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

function localizeTaskStatus(status?: string): string {
  const raw = (status ?? "").trim();
  switch (raw.toLowerCase()) {
    case "running":
    case "in_progress":
    case "active":
      return t("Running");
    case "pending":
    case "queued":
    case "created":
      return t("Pending");
    case "paused":
    case "waiting":
      return t("Paused");
    case "completed":
    case "done":
    case "succeeded":
    case "success":
      return t("Completed");
    case "failed":
    case "error":
      return t("Failed");
    case "cancelled":
    case "canceled":
    case "stopped":
    case "aborted":
      return t("Cancelled");
    default:
      return t("Unknown ({status})", { status: raw || "—" });
  }
}

const exportAudienceReportScoped = exportAudienceReport as (
  targetId: string,
  audience: ServerAudienceOption,
  projectId?: string,
) => Promise<string>;

function researchKindLabel(kind: RevlabResearchEntry["kind"]): string {
  switch (kind) {
    case "checkpoint":
      return t("Checkpoint");
    case "fact":
      return t("Fact");
    case "conflict":
      return t("Conflict");
    case "hypothesis":
      return t("Hypothesis");
    case "todo":
      return t("To-do");
    default:
      return kind;
  }
}

function reportCoverage(quality?: RevlabReportQualityAssessment | null) {
  if (quality?.integrity?.failed_sources?.some((source) => /^(call_?graph|graph)[: ]/i.test(source))) return undefined;
  return resolveGraphCoverage(quality?.graph_summary?.stats);
}

function coverageText(coverage: ReturnType<typeof reportCoverage>) {
  if (!coverage) return t("Unavailable");
  return [
    t("{nodes} nodes", { nodes: coverage.total }),
    t("{count} dynamically verified", { count: coverage.verified }),
  ].join(" · ");
}

function buildComprehensiveMarkdown(opts: {
  project: RevlabTarget;
  boundDevice?: RevlabDevice;
  research: RevlabResearchWorkspace | null;
  tasks: RevlabProjectTask[];
  graphReport: CallGraphReport | null;
  detectedTechniques?: RevlabProtectionTechniqueSummary[];
  qualityAssessment?: RevlabReportQualityAssessment | null;
}): string {
  const { project, boundDevice, research, tasks, graphReport, detectedTechniques = [], qualityAssessment } = opts;
  const lines: string[] = [];

  lines.push(`# ${t("ARTEX RevLab Comprehensive Research Report")} · ${targetLabel(project)}`);
  lines.push("");
  lines.push(`> ${t("Generated at: {time}", { time: new Date().toLocaleString(intlLocale) })}`);
  lines.push("");
  lines.push(`## 1. ${t("Project & Sample Information")}`);
  lines.push("");
  lines.push(`- **${t("Project ID")}**: \`${project.id}\``);
  lines.push(`- **${t("Sample name")}**: ${targetLabel(project)}`);
  lines.push(`- **${t("Kind / Platform")}**: \`${projectKindLabel(project.kind)}\` / \`${project.platform}\``);
  if (present(project.package_name)) lines.push(`- **${t("Package / Bundle ID")}**: \`${project.package_name}\``);
  if (project.sha256) lines.push(`- **SHA-256**: \`${project.sha256}\``);
  const rel = sampleRelPath(project);
  if (rel) lines.push(`- **${t("Workspace path")}**: \`${rel}\``);
  lines.push(`- **${t("Call graph coverage")}**: ${coverageText(reportCoverage(qualityAssessment))}`);
  const audit = qualityAssessment?.runtime_audit;
  if (audit) {
    lines.push(`- **${t("Runtime experiments")}**: ${audit.verified} / ${audit.experiments} ${t("Verified")}`);
    lines.push(
      `- **${t("Automatic tests")}**: ${audit.automated.passed ?? 0} ${t("Passed")} · ${audit.automated.failed ?? 0} ${t("Failed")} · ${audit.automated.not_run ?? 0} ${t("Not run")}`,
    );
    lines.push(
      `- **${t("Operator reviews")}**: ${audit.manual.verified ?? 0} ${t("Verified")} · ${audit.manual.rejected ?? 0} ${t("Rejected")} · ${audit.manual.unverified ?? 0} ${t("Unverified")}`,
    );
    lines.push(
      `- **${t("Recovery")}**: ${audit.recovery.verified ?? 0} ${t("Verified")} · ${audit.recovery.pending ?? 0} ${t("Pending")} · ${audit.recovery.unknown ?? 0} ${t("Unknown")}`,
    );
    lines.push(`- **${t("Recovery versions")}**: ${audit.code_versions}`);
    lines.push(
      `- **${t("Review conflicts")}**: ${audit.review_conflict} · ${t("Missing evidence links")}: ${audit.missing_provenance}`,
    );
  }
  const normalizedTech = normalizeDetectedTechniques(detectedTechniques);
  const confirmedTech = normalizedTech.filter((tech) => tech.status === "detected");
  const suspectedTech = normalizedTech.filter((tech) => tech.status === "suspected");
  if (confirmedTech.length > 0 || suspectedTech.length > 0) {
    if (confirmedTech.length > 0) {
      lines.push(
        `- **${t("Detected protections")}**: ${confirmedTech
          .map((tech) => `${tech.label} (${t("Detected")}, ${tech.evidence_node_count})`)
          .join(", ")}`,
      );
    }
    if (suspectedTech.length > 0) {
      lines.push(
        `- **${t("Suspected protections")}**: ${suspectedTech
          .map((tech) => `${tech.label} (${t("Suspected")}, ${tech.evidence_node_count})`)
          .join(", ")}`,
      );
    }
  } else {
    if (project.is_packed)
      lines.push(`- **${t("Packer")}**: ${project.packer ? project.packer : t("Packed binary detected")}`);
    if (project.obfuscation_level && project.obfuscation_level !== "none") {
      lines.push(`- **${t("Obfuscation level")}**: ${project.obfuscation_level}`);
    }
  }
  if (boundDevice) {
    lines.push(
      `- **${t("Bound device")}**: ${boundDevice.name} (\`${boundDevice.id}\`, ${boundDevice.online ? t("Online") : t("Offline")})`,
    );
  }
  lines.push("");

  const goal = (research?.research_goal ?? project.research_goal ?? "").trim();
  lines.push(`## 2. ${t("Research Goal")}`);
  lines.push("");
  lines.push(goal || `_${t("No research goal specified yet.")}_`);
  lines.push("");

  lines.push(`## 3. ${t("Research Lines & Evidence Conclusions")}`);
  lines.push("");
  const researchLines = research?.lines ?? [];
  if (researchLines.length === 0) {
    lines.push(`_${t("No research lines recorded yet.")}_`);
    lines.push("");
  } else {
    for (const rl of researchLines) {
      lines.push(`### ${rl.title} (${t("{count} entries", { count: rl.entries.length })})`);
      if (rl.summary) {
        lines.push("");
        lines.push(rl.summary);
      }
      lines.push("");
      if (rl.entries.length === 0) {
        lines.push(`_${t("No entries in this research line yet.")}_`);
        lines.push("");
        continue;
      }
      for (const entry of rl.entries) {
        const badge = researchKindLabel(entry.kind);
        lines.push(`- **[${badge}] ${entry.title || t("Untitled entry")}**`);
        if (entry.body) {
          for (const bodyLine of entry.body.split("\n")) {
            lines.push(`  ${bodyLine}`);
          }
        }
        const sources = entry.source
          .split("\n")
          .map((s) => s.trim())
          .filter(Boolean);
        if (sources.length > 0) {
          lines.push(`  - ${t("Evidence sources")}: ${sources.map((s) => `\`${s}\``).join(", ")}`);
        }
      }
      lines.push("");
    }
  }

  lines.push(`## 4. ${t("Linked ARTEX AI Analysis Tasks")}`);
  lines.push("");
  if (tasks.length === 0) {
    lines.push(`_${t("No linked AI tasks yet.")}_`);
    lines.push("");
  } else {
    lines.push(`| ${t("Task ID")} | ${t("Name")} | ${t("Status")} | ${t("Goals")} | ${t("Findings")} |`);
    lines.push("|---|---|---|---|---|");
    for (const task of tasks) {
      const f =
        typeof task.findings === "number"
          ? task.findings
          : task.findings
            ? (task.findings.critical ?? 0) +
              (task.findings.high ?? 0) +
              (task.findings.medium ?? 0) +
              (task.findings.low ?? 0)
            : 0;
      const g = task.goals_total ? `${task.goals_met ?? 0}/${task.goals_total}` : "—";
      const statusLabel = localizeTaskStatus(task.status);
      lines.push(
        `| #${task.id} | ${(task.name ? task.name : t("Untitled task")).replace(/\|/g, "\\|")} | ${statusLabel} | ${g} | ${f} |`,
      );
    }
    lines.push("");
  }

  lines.push(`## 5. ${t("Call Graph & Behavior Chains Report")}`);
  lines.push("");
  if (graphReport?.markdown?.trim()) {
    lines.push(graphReport.markdown.trim());
  } else {
    lines.push(
      `_${t("Call graph has not been generated yet or contains no nodes. Run static skeleton analysis or launch an AI task from the Call Graph tab.")}_`,
    );
  }
  lines.push("");

  return lines.join("\n");
}

const MARKDOWN_COMPONENTS: React.ComponentProps<typeof ReactMarkdown>["components"] = {
  pre: ({ children, ...props }) => (
    <pre
      {...props}
      className="my-3 max-w-full overflow-x-auto rounded-lg border border-border/50 bg-muted/50 p-3 font-mono text-xs leading-relaxed"
    >
      {children}
    </pre>
  ),
  table: ({ children, ...props }) => (
    <div className="my-3 w-full max-w-full overflow-x-auto rounded-md border border-border/60">
      <table {...props} className="w-full border-collapse text-xs">
        {children}
      </table>
    </div>
  ),
  code: ({ className, children, ...props }) => {
    const isBlock = Boolean(className?.includes("language-"));
    if (isBlock) {
      return (
        <code {...props} className={cn("font-mono text-xs", className)}>
          {children}
        </code>
      );
    }
    return (
      <code {...props} className={cn("break-words [overflow-wrap:anywhere] font-mono text-[11.5px]", className)}>
        {children}
      </code>
    );
  },
};

export function ProjectReport({
  project,
  businessProjectId,
  projectTargets,
  boundDevice,
  research,
  tasks,
  onViewDiffOnGraph,
  onHighlightDiffOnGraph,
  onContinueWork,
  onResearchMutated,
  refreshVersion = 0,
}: ProjectReportProps) {
  const emitDiffOnGraph = onHighlightDiffOnGraph ?? onViewDiffOnGraph;
  const [graphReport, setGraphReport] = React.useState<CallGraphReport | null>(null);
  const [reportError, setReportError] = React.useState<string | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [qualityAssessment, setQualityAssessment] = React.useState<RevlabReportQualityAssessment | null>(null);
  const [qualityLoading, setQualityLoading] = React.useState(false);
  const [qualityError, setQualityError] = React.useState<string | null>(null);
  const [mode, setMode] = React.useState<"preview" | "source">("preview");
  const [copied, setCopied] = React.useState(false);
  const [selectedAudience, setSelectedAudience] = React.useState<ExportAudienceOption>("rd");
  const [audienceState, setAudienceState] = React.useState<{ key: string; content: string } | null>(null);
  const [audienceLoading, setAudienceLoading] = React.useState(false);
  const [audienceError, setAudienceError] = React.useState<string | null>(null);
  const [exporting, setExporting] = React.useState(false);
  const [sidebarOpen, setSidebarOpen] = React.useState(true);

  const audienceCacheRef = React.useRef<Map<string, string>>(new Map());
  const audienceReqSeqRef = React.useRef(0);

  // Baseline & cross-version regression state
  const targetOptions = React.useMemo(() => {
    const list = projectTargets && projectTargets.length > 0 ? [...projectTargets] : [project];
    if (!list.some((item) => item.id === project.id)) {
      list.unshift(project);
    }
    return list;
  }, [project, projectTargets]);

  const siblingTargets = React.useMemo(
    () => targetOptions.filter((item) => item.id !== project.id),
    [targetOptions, project.id],
  );

  // V2.2 Version Research Inheritance state (P0-01 & P2-03)
  const [inheritOpen, setInheritOpen] = React.useState(false);
  const [inheritFromId, setInheritFromId] = React.useState<string>(() => siblingTargets[0]?.id ?? "");
  const [inheritPreview, setInheritPreview] = React.useState<RevlabVersionInheritancePreview | null>(null);
  const [inheritLoading, setInheritLoading] = React.useState(false);
  const [inheritApplying, setInheritApplying] = React.useState(false);
  const [inheritError, setInheritError] = React.useState<string | null>(null);
  const [inheritApplyOutcome, setInheritApplyOutcome] = React.useState<{
    summary: InheritanceApplySummary;
    labelsById: Record<string, string>;
  } | null>(null);
  const [activeInheritBucket, setActiveInheritBucket] = React.useState<RevlabInheritanceBucket>("reusable");
  const [selectedInheritIds, setSelectedInheritIds] = React.useState<Record<string, boolean>>({});
  const effectiveInheritProjectId = businessProjectId ? businessProjectId : "compare";
  const checkboxPrefix = React.useId();
  const inheritGuardRef = React.useRef(
    createInheritancePreviewGuard(effectiveInheritProjectId, siblingTargets[0]?.id ?? "", project.id),
  );

  React.useEffect(() => {
    const nextFrom = siblingTargets.some((item) => item.id === inheritFromId)
      ? inheritFromId
      : (siblingTargets[0]?.id ?? "");
    inheritGuardRef.current.invalidate(effectiveInheritProjectId, nextFrom, project.id);
    if (nextFrom !== inheritFromId) {
      setInheritFromId(nextFrom);
    }
    setInheritLoading(false);
    setInheritPreview(null);
    setInheritError(null);
    setInheritApplyOutcome(null);
    setSelectedInheritIds({});
  }, [effectiveInheritProjectId, project.id, siblingTargets, inheritFromId]);

  const loadInheritancePreview = React.useCallback(
    async (fromId: string) => {
      if (!fromId || fromId === project.id) return;
      const token = inheritGuardRef.current.next(effectiveInheritProjectId, fromId, project.id);
      setInheritLoading(true);
      setInheritError(null);
      try {
        const preview = await getRevlabVersionInheritance(token.projectId, token.fromTargetId, token.toTargetId);
        if (
          !inheritGuardRef.current.isCurrent(token) ||
          activeTargetIdRef.current !== token.toTargetId ||
          (activeBusinessProjectIdRef.current || "compare") !== token.projectId
        ) {
          return;
        }
        setInheritPreview(preview);
        const initialSelection: Record<string, boolean> = {};
        for (const item of preview.reusable) {
          initialSelection[item.id] = true;
        }
        setSelectedInheritIds(initialSelection);
        if (preview.reusable.length > 0) setActiveInheritBucket("reusable");
        else if (preview.needs_confirm.length > 0) setActiveInheritBucket("needs_confirm");
        else if (preview.invalidated.length > 0) setActiveInheritBucket("invalidated");
        else setActiveInheritBucket("new_findings");
      } catch (e) {
        if (
          !inheritGuardRef.current.isCurrent(token) ||
          activeTargetIdRef.current !== token.toTargetId ||
          (activeBusinessProjectIdRef.current || "compare") !== token.projectId
        ) {
          return;
        }
        setInheritError(e instanceof Error ? e.message : t("Failed to analyze version inheritance"));
      } finally {
        if (
          inheritGuardRef.current.isCurrent(token) &&
          activeTargetIdRef.current === token.toTargetId &&
          (activeBusinessProjectIdRef.current || "compare") === token.projectId
        ) {
          setInheritLoading(false);
        }
      }
    },
    [effectiveInheritProjectId, project.id],
  );

  const handleApplyInheritance = async () => {
    if (!inheritPreview || !inheritFromId) return;
    const selectableItems: Array<RevlabInheritanceItem & { resolvedBucket: RevlabInheritanceBucket }> = [
      ...inheritPreview.reusable.map((it) => ({ ...it, resolvedBucket: "reusable" as const })),
      ...inheritPreview.needs_confirm.map((it) => ({ ...it, resolvedBucket: "needs_confirm" as const })),
    ];
    const chosen = selectableItems.filter((it) => selectedInheritIds[it.id]);
    if (chosen.length === 0) {
      toast.info(t("Select at least one item to inherit"));
      return;
    }
    const labelsById: Record<string, string> = {};
    for (const item of chosen) {
      labelsById[item.id] =
        item.title || item.semantic_name || item.name || item.target_node_id || item.source_node_id || item.id;
    }
    const reqProjectId = effectiveInheritProjectId;
    const reqFromId = inheritFromId;
    const reqToId = project.id;
    setInheritApplying(true);
    try {
      const res = await applyRevlabVersionInheritance(reqProjectId, {
        from_target_id: reqFromId,
        to_target_id: reqToId,
        item_ids: chosen.map((it) => it.id),
      });
      if (activeTargetIdRef.current !== reqToId || (activeBusinessProjectIdRef.current || "compare") !== reqProjectId) {
        return;
      }
      const summary = summarizeInheritanceApplyResult(res);
      setInheritApplyOutcome({ summary, labelsById });
      if (summary.countsUnknown) {
        toast.warning(
          t(
            "Inheritance request completed, but the server omitted item counts; check per-item results before assuming success.",
          ),
        );
      } else if ((summary.failedCount ?? 0) > 0) {
        toast.warning(
          t("Inheritance finished: {applied} applied · {skipped} skipped · {failed} failed", {
            applied: summary.appliedCount ?? 0,
            skipped: summary.skippedCount ?? 0,
            failed: summary.failedCount ?? 0,
          }),
        );
      } else if ((summary.appliedCount ?? 0) === 0 && (summary.skippedCount ?? 0) > 0) {
        toast.info(t("No items were applied ({skipped} skipped)", { skipped: summary.skippedCount ?? 0 }));
      } else if ((summary.skippedCount ?? 0) > 0) {
        toast.success(
          t("Inherited {applied} item(s) ({skipped} skipped)", {
            applied: summary.appliedCount ?? 0,
            skipped: summary.skippedCount ?? 0,
          }),
        );
      } else {
        toast.success(t("Inherited {count} item(s) into current version", { count: summary.appliedCount ?? 0 }));
      }
      onResearchMutated?.();
      void loadInheritancePreview(reqFromId);
    } catch (e) {
      toast.error(e instanceof Error ? e.message : t("Failed to apply version inheritance"));
    } finally {
      setInheritApplying(false);
    }
  };

  const [baselineTargetId, setBaselineTargetId] = React.useState<string>(project.id);
  const [baselines, setBaselines] = React.useState<RevlabBaselineRecord[]>([]);
  const [loadingBaselines, setLoadingBaselines] = React.useState(false);
  const [baselinesError, setBaselinesError] = React.useState<string | null>(null);
  const [baselineLabel, setBaselineLabel] = React.useState("");
  const [selectedBaselineId, setSelectedBaselineId] = React.useState("");
  const [regression, setRegression] = React.useState<RevlabRegressionResult | null>(null);
  const [runningRegression, setRunningRegression] = React.useState(false);
  const [freezingBaseline, setFreezingBaseline] = React.useState(false);

  // R2-P1-03 & P2-02: Generation & identity guards preventing stale async responses from committing
  const regressionReqSeqRef = React.useRef(0);
  const regressionGuardRef = React.useRef(createRegressionGuard(project.id, "", project.id));
  const baselinesReqSeqRef = React.useRef(0);
  const baselineSelectionSeqRef = React.useRef(0);
  const graphReportReqSeqRef = React.useRef(0);

  const activeTargetIdRef = React.useRef(project.id);
  activeTargetIdRef.current = project.id;
  const activeBusinessProjectIdRef = React.useRef(businessProjectId ?? "");
  activeBusinessProjectIdRef.current = businessProjectId ?? "";
  const activeBaselineTargetIdRef = React.useRef(baselineTargetId);
  activeBaselineTargetIdRef.current = baselineTargetId;
  const activeBaselineIdRef = React.useRef(selectedBaselineId);
  activeBaselineIdRef.current = selectedBaselineId;

  const invalidateRegression = React.useCallback(
    (nextTargetId?: string, nextBaselineId?: string, nextBaselineTargetId?: string) => {
      regressionReqSeqRef.current += 1;
      regressionGuardRef.current.invalidate(nextTargetId, nextBaselineId, nextBaselineTargetId);
      setRegression(null);
      setRunningRegression(false);
    },
    [],
  );

  const loadGraphReport = React.useCallback(async () => {
    const reqSeq = ++graphReportReqSeqRef.current;
    const reqTargetId = project.id;
    setLoading(true);
    try {
      const rep = await getCallGraphReport(reqTargetId);
      if (graphReportReqSeqRef.current !== reqSeq || activeTargetIdRef.current !== reqTargetId) return;
      setGraphReport(rep);
      setReportError(null);
    } catch (e) {
      if (graphReportReqSeqRef.current !== reqSeq || activeTargetIdRef.current !== reqTargetId) return;
      setReportError(e instanceof Error ? e.message : t("Failed to load call graph report"));
    } finally {
      if (graphReportReqSeqRef.current === reqSeq && activeTargetIdRef.current === reqTargetId) {
        setLoading(false);
      }
    }
  }, [project.id]);

  const qualityReqSeqRef = React.useRef(0);
  const loadQualityAssessment = React.useCallback(async () => {
    const reqSeq = ++qualityReqSeqRef.current;
    const reqTargetId = project.id;
    const reqProjectId = businessProjectId ?? "";
    setQualityLoading(true);
    setQualityAssessment(null);
    setQualityError(null);
    try {
      const qa = await getReportQualityAssessment(reqTargetId, businessProjectId);
      if (
        qualityReqSeqRef.current !== reqSeq ||
        activeTargetIdRef.current !== reqTargetId ||
        activeBusinessProjectIdRef.current !== reqProjectId
      )
        return;
      if (qa.target_id !== reqTargetId || qa.project_id !== reqProjectId)
        throw new Error(t("Failed to load pre-delivery quality gates"));
      setQualityAssessment(qa);
      setQualityError(null);
    } catch (e) {
      if (qualityReqSeqRef.current !== reqSeq || activeTargetIdRef.current !== reqTargetId) return;
      setQualityError(e instanceof Error ? e.message : t("Failed to load pre-delivery quality gates"));
    } finally {
      if (qualityReqSeqRef.current === reqSeq && activeTargetIdRef.current === reqTargetId) {
        setQualityLoading(false);
      }
    }
  }, [project.id, businessProjectId]);

  React.useEffect(() => {
    setGraphReport(null);
    setReportError(null);
    void loadGraphReport();
    void loadQualityAssessment();
  }, [loadGraphReport, loadQualityAssessment]);

  const loadBaselinesForTarget = React.useCallback(
    async (
      sourceTargetId: string,
      preferredBaselineId?: string,
      opts?: { preserveSelectionOnError?: boolean; reqSelectionSeq?: number },
    ) => {
      const reqSeq = ++baselinesReqSeqRef.current;
      const reqTargetId = activeTargetIdRef.current;
      const reqBaselineTargetId = sourceTargetId;
      const reqSelectionSeq = opts?.reqSelectionSeq ?? baselineSelectionSeqRef.current;
      setLoadingBaselines(true);
      try {
        const list = await listBaselines(sourceTargetId);
        if (
          baselinesReqSeqRef.current !== reqSeq ||
          activeTargetIdRef.current !== reqTargetId ||
          activeBaselineTargetIdRef.current !== reqBaselineTargetId
        ) {
          return;
        }
        setBaselines(list);
        setBaselinesError(null);
        const canUsePreferred =
          Boolean(preferredBaselineId) &&
          shouldApplyFreezeSelection(
            reqTargetId,
            activeTargetIdRef.current,
            reqBaselineTargetId,
            activeBaselineTargetIdRef.current,
            reqSelectionSeq,
            baselineSelectionSeqRef.current,
          ) &&
          list.some((b) => b.id === preferredBaselineId);
        if (canUsePreferred) {
          activeBaselineIdRef.current = preferredBaselineId!;
          setSelectedBaselineId(preferredBaselineId!);
        } else if (baselineSelectionSeqRef.current === reqSelectionSeq) {
          const nextId = list.some((b) => b.id === activeBaselineIdRef.current)
            ? activeBaselineIdRef.current
            : (list[0]?.id ?? "");
          activeBaselineIdRef.current = nextId;
          setSelectedBaselineId(nextId);
        }
      } catch (e) {
        if (
          baselinesReqSeqRef.current !== reqSeq ||
          activeTargetIdRef.current !== reqTargetId ||
          activeBaselineTargetIdRef.current !== reqBaselineTargetId
        ) {
          return;
        }
        // Preserve last successful baselines & selection on transient error; surface honest error alert.
        setBaselinesError(e instanceof Error ? e.message : t("Failed to load baselines"));
      } finally {
        if (
          baselinesReqSeqRef.current === reqSeq &&
          activeTargetIdRef.current === reqTargetId &&
          activeBaselineTargetIdRef.current === reqBaselineTargetId
        ) {
          setLoadingBaselines(false);
        }
      }
    },
    [],
  );

  // Reset baseline target and invalidate any in-flight regression when switching active project
  React.useEffect(() => {
    baselineSelectionSeqRef.current += 1;
    activeTargetIdRef.current = project.id;
    activeBaselineTargetIdRef.current = project.id;
    activeBaselineIdRef.current = "";
    setBaselineTargetId(project.id);
    setSelectedBaselineId("");
    setBaselines([]);
    setBaselinesError(null);
    invalidateRegression(project.id, "", project.id);
    void loadBaselinesForTarget(project.id);
  }, [project.id, invalidateRegression, loadBaselinesForTarget]);

  // Reset stale regression whenever businessProjectId changes so stale evidence from another project never shows.
  // biome-ignore lint/correctness/useExhaustiveDependencies: the project is the boundary even when two projects share the target.
  React.useEffect(() => {
    invalidateRegression(project.id, activeBaselineIdRef.current, activeBaselineTargetIdRef.current);
  }, [businessProjectId, project.id, invalidateRegression]);

  // Reload report & baselines cleanly when parent bumps refreshVersion
  const prevRefreshVersionRef = React.useRef(refreshVersion);
  React.useEffect(() => {
    if (prevRefreshVersionRef.current === refreshVersion) return;
    prevRefreshVersionRef.current = refreshVersion;
    void loadGraphReport();
    void loadQualityAssessment();
    void loadBaselinesForTarget(activeBaselineTargetIdRef.current || project.id, undefined, {
      preserveSelectionOnError: true,
    });
  }, [refreshVersion, project.id, loadGraphReport, loadQualityAssessment, loadBaselinesForTarget]);

  const handleSelectBaselineTarget = (nextTargetId: string) => {
    baselineSelectionSeqRef.current += 1;
    activeBaselineTargetIdRef.current = nextTargetId;
    activeBaselineIdRef.current = "";
    setBaselineTargetId(nextTargetId);
    setSelectedBaselineId("");
    setBaselines([]);
    setBaselinesError(null);
    invalidateRegression(project.id, "", nextTargetId);
    void loadBaselinesForTarget(nextTargetId);
  };

  // R2-P1-03: Invalidate in-flight & displayed regression whenever baseline changes
  const handleSelectBaseline = (nextId: string) => {
    baselineSelectionSeqRef.current += 1;
    activeBaselineIdRef.current = nextId;
    setSelectedBaselineId(nextId);
    invalidateRegression(project.id, nextId, baselineTargetId);
  };

  const handleFreezeBaseline = async () => {
    const reqTargetId = project.id;
    const reqBaselineTargetId = activeBaselineTargetIdRef.current || project.id;
    const reqSelSeq = baselineSelectionSeqRef.current;

    setFreezingBaseline(true);
    try {
      const b = await createBaseline(
        reqTargetId,
        baselineLabel.trim() || `baseline-${new Date().toISOString().slice(0, 10)}`,
      );
      if (activeTargetIdRef.current !== reqTargetId) return;
      setBaselineLabel("");

      const applySelection = shouldApplyFreezeSelection(
        reqTargetId,
        activeTargetIdRef.current,
        reqBaselineTargetId,
        activeBaselineTargetIdRef.current,
        reqSelSeq,
        baselineSelectionSeqRef.current,
      );

      if (applySelection) {
        activeBaselineTargetIdRef.current = reqTargetId;
        setBaselineTargetId(reqTargetId);
        activeBaselineIdRef.current = b.id;
        setSelectedBaselineId(b.id);
        invalidateRegression(reqTargetId, b.id, reqTargetId);
        await loadBaselinesForTarget(reqTargetId, b.id, {
          preserveSelectionOnError: true,
          reqSelectionSeq: reqSelSeq,
        });
      } else if (activeBaselineTargetIdRef.current === reqTargetId) {
        // User changed baseline selection while freeze was in flight:
        // refresh the baselines list for the matching target WITHOUT overwriting selectedBaselineId,
        // invalidating regression, or clearing selection if the follow-up list refresh fails.
        await loadBaselinesForTarget(reqTargetId, undefined, {
          preserveSelectionOnError: true,
          reqSelectionSeq: reqSelSeq,
        });
      }
      toast.success(t("Frozen version baseline"));
    } catch (e) {
      if (activeTargetIdRef.current === reqTargetId) {
        toast.error(e instanceof Error ? e.message : t("Failed to freeze baseline"));
      }
    } finally {
      setFreezingBaseline(false);
    }
  };

  const handleRunRegression = async () => {
    if (!selectedBaselineId) return;
    const reqTargetId = project.id;
    const reqBusinessProjectId = businessProjectId ?? "";
    const reqBaselineId = selectedBaselineId;
    const reqBaselineTargetId = baselineTargetId || project.id;
    const reqSeq = ++regressionReqSeqRef.current;
    const token = regressionGuardRef.current.next(reqTargetId, reqBaselineId, reqBaselineTargetId);
    const requestedLabel = baselines.find((b) => b.id === reqBaselineId)?.label || reqBaselineId;

    setRunningRegression(true);
    try {
      const res = await runRegressionAgainstBaseline(
        reqTargetId,
        reqBaselineId,
        reqBaselineTargetId,
        reqBusinessProjectId || undefined,
      );
      const isCurrent =
        reqBusinessProjectId === activeBusinessProjectIdRef.current &&
        regressionGuardRef.current.isCurrent(token) &&
        isRegressionResultCurrent(
          reqSeq,
          regressionReqSeqRef.current,
          reqTargetId,
          activeTargetIdRef.current,
          reqBaselineId,
          activeBaselineIdRef.current,
          reqBaselineTargetId,
          activeBaselineTargetIdRef.current,
        );
      if (!isCurrent) return;
      setRegression({
        ...res,
        baseline_id: res.baseline_id || reqBaselineId,
        baseline_label: res.baseline_label || requestedLabel,
        baseline_target_id: res.baseline_target_id || reqBaselineTargetId,
      });
      toast.success(t("Regression diff computed"));
    } catch (e) {
      if (reqSeq === regressionReqSeqRef.current && activeTargetIdRef.current === reqTargetId) {
        toast.error(e instanceof Error ? e.message : t("Failed to run regression"));
      }
    } finally {
      if (reqSeq === regressionReqSeqRef.current) {
        setRunningRegression(false);
      }
    }
  };

  const audienceCacheKey = React.useMemo(
    () => `${project.id}::${businessProjectId ?? ""}::${selectedAudience}::${refreshVersion}`,
    [project.id, businessProjectId, selectedAudience, refreshVersion],
  );
  const activeAudienceKeyRef = React.useRef(audienceCacheKey);
  activeAudienceKeyRef.current = audienceCacheKey;

  const loadAudienceReport = React.useCallback(
    async (audience: ServerAudienceOption, opts?: { force?: boolean }) => {
      const cacheKey = `${project.id}::${businessProjectId ?? ""}::${audience}::${refreshVersion}`;
      if (!opts?.force) {
        const cached = audienceCacheRef.current.get(cacheKey);
        if (cached !== undefined) {
          setAudienceState({ key: cacheKey, content: cached });
          setAudienceError(null);
          setAudienceLoading(false);
          return cached;
        }
      }
      const reqSeq = ++audienceReqSeqRef.current;
      const reqTargetId = project.id;
      setAudienceLoading(true);
      setAudienceError(null);
      try {
        const content = await exportAudienceReportScoped(reqTargetId, audience, businessProjectId);
        if (
          audienceReqSeqRef.current !== reqSeq ||
          activeTargetIdRef.current !== reqTargetId ||
          activeAudienceKeyRef.current !== cacheKey
        ) {
          return content;
        }
        audienceCacheRef.current.set(cacheKey, content);
        setAudienceState({ key: cacheKey, content });
        setAudienceError(null);
        return content;
      } catch (e) {
        if (
          audienceReqSeqRef.current === reqSeq &&
          activeTargetIdRef.current === reqTargetId &&
          activeAudienceKeyRef.current === cacheKey
        ) {
          setAudienceError(e instanceof Error ? e.message : t("Export failed"));
        }
        throw e;
      } finally {
        if (
          audienceReqSeqRef.current === reqSeq &&
          activeTargetIdRef.current === reqTargetId &&
          activeAudienceKeyRef.current === cacheKey
        ) {
          setAudienceLoading(false);
        }
      }
    },
    [project.id, businessProjectId, refreshVersion],
  );

  React.useEffect(() => {
    if (selectedAudience === "consolidated") {
      setAudienceLoading(false);
      setAudienceError(null);
      return;
    }
    void loadAudienceReport(selectedAudience).catch(() => {
      /* surfaced via audienceError banner */
    });
  }, [selectedAudience, loadAudienceReport]);

  const detectedTechniques = React.useMemo<RevlabProtectionTechniqueSummary[]>(() => {
    if (project.protection_summary?.detected_techniques?.length) {
      return normalizeDetectedTechniques(project.protection_summary.detected_techniques);
    }
    if (qualityAssessment?.protection_summary?.detected_techniques?.length) {
      return normalizeDetectedTechniques(qualityAssessment.protection_summary.detected_techniques);
    }
    return [];
  }, [project.protection_summary, qualityAssessment?.protection_summary]);

  const consolidatedMarkdown = React.useMemo(
    () =>
      buildComprehensiveMarkdown({
        project,
        boundDevice,
        research,
        tasks,
        graphReport,
        detectedTechniques,
        qualityAssessment,
      }),
    [project, boundDevice, research, tasks, graphReport, detectedTechniques, qualityAssessment],
  );

  const audienceMeta = audienceFormatMeta(selectedAudience);
  const currentAudienceContent =
    selectedAudience === "consolidated"
      ? consolidatedMarkdown
      : audienceState?.key === audienceCacheKey
        ? audienceState.content
        : "";
  const activeReportLoading =
    selectedAudience === "consolidated" ? loading && !graphReport : audienceLoading && !currentAudienceContent;
  const activeReportError = selectedAudience === "consolidated" ? reportError : audienceError;

  const refreshActiveReport = React.useCallback(() => {
    if (selectedAudience === "consolidated") {
      void loadGraphReport();
      return;
    }
    audienceCacheRef.current.delete(audienceCacheKey);
    void loadAudienceReport(selectedAudience, { force: true }).catch(() => {
      /* surfaced via audienceError banner */
    });
  }, [selectedAudience, audienceCacheKey, loadGraphReport, loadAudienceReport]);

  const copyActiveReport = async () => {
    if (!currentAudienceContent) return;
    const ok = await copyText(currentAudienceContent);
    if (ok) {
      setCopied(true);
      toast.success(t("Copied report to clipboard"));
      setTimeout(() => setCopied(false), 1800);
    } else {
      toast.error(t("Failed to write clipboard; switch to source view to copy manually"));
    }
  };

  const triggerDownload = (content: string, filename: string, mime: string) => {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10_000);
  };

  const handlePrimaryExport = async (opts: { draft: boolean }) => {
    if (!opts.draft && !canDeliver) {
      toast.error(t("CleanVerified gate not yet satisfied"));
      return;
    }
    const suffix = opts.draft ? "-draft" : "";
    const generation = deliveryGeneration.current;
    const isCurrent = () =>
      generation === deliveryGeneration.current && activeAudienceKeyRef.current === audienceCacheKey;
    const audience = selectedAudience;
    setExporting(true);
    try {
      if (audience === "consolidated") {
        let content = consolidatedMarkdown;
        if (!opts.draft) {
          // The formal document must be rendered from the very snapshot that
          // passed the server gate, including graph and ledger contents.
          content = await exportAudienceReport(project.id, "rd", businessProjectId, "formal");
          if (!isCurrent()) return;
        }
        if (!content.trim()) throw new Error(t("Export failed"));
        triggerDownload(content, `revlab-report-${project.id}${suffix}.md`, "text/markdown;charset=utf-8");
        toast.success(opts.draft ? t("Exported draft report") : t("Started consolidated report download"));
        return;
      }
      const meta = audienceFormatMeta(audience);
      const content = opts.draft
        ? currentAudienceContent || (await loadAudienceReport(audience))
        : await exportAudienceReport(project.id, audience, businessProjectId, "formal");
      if (!isCurrent()) return;
      if (!content.trim()) throw new Error(t("Export failed"));
      triggerDownload(content, `revlab-${project.id}-${audience}${suffix}.${meta.ext}`, meta.mime);
      toast.success(
        opts?.draft
          ? t("Exported {audience} draft report", { audience: audience.toUpperCase() })
          : t("Exported {audience} report", { audience: audience.toUpperCase() }),
      );
    } catch (e) {
      if (isCurrent()) {
        toast.error(e instanceof Error ? e.message : t("Export failed"));
        if (!opts.draft) void loadQualityAssessment();
      }
    } finally {
      setExporting(false);
    }
  };

  const coverage = reportCoverage(qualityAssessment);
  const preDeliveryGates = React.useMemo(() => {
    const allEntries = (research?.lines ?? []).flatMap((l) => l.entries);
    const { conflictCount: openConflicts } = summarizeLedgerEvidence(allEntries);
    const openHypotheses = allEntries.filter((e) => e.kind === "hypothesis").length;
    const staleCount = regression?.stale_entries?.length ?? 0;
    const failedSources = qualityAssessment?.integrity?.failed_sources ?? [];
    const completeness = qualityAssessment?.integrity?.completeness ?? qualityAssessment?.assessment?.completeness;
    const cleanVerified = qualityAssessment?.assessment?.clean_verified;
    const verdictCounts = qualityAssessment?.assessment?.verdict_counts ?? {};
    const inconclusiveCount = (verdictCounts["inconclusive"] ?? 0) + (verdictCounts["execution-failed"] ?? 0);
    const graphConflicts = qualityAssessment?.graph_summary?.conflict_count ?? 0;
    const totalConflicts = openConflicts + graphConflicts;

    const issues: string[] = [];
    const audit = qualityAssessment?.runtime_audit;
    if (audit?.review_conflict) issues.push(`${t("Review conflicts")}: ${audit.review_conflict}`);
    if (audit?.missing_provenance) issues.push(`${t("Missing evidence links")}: ${audit.missing_provenance}`);
    if (qualityAssessment && !coverage) issues.push(`${t("Call graph coverage")}: ${t("Unavailable")}`);
    if (failedSources.length > 0 || (completeness && completeness !== "complete")) {
      issues.push(
        failedSources.length > 0
          ? t("Incomplete data sources: {sources}", { sources: failedSources.join(", ") })
          : t("Report completeness: {status}", { status: completeness ?? "partial" }),
      );
    }
    if (inconclusiveCount > 0) {
      issues.push(t("{count} verification plan(s) inconclusive or failed", { count: inconclusiveCount }));
    }
    if (staleCount > 0) {
      issues.push(t("{count} stale evidence item(s) since baseline", { count: staleCount }));
    }
    if (totalConflicts > 0) {
      issues.push(t("{count} open conflict(s) require resolution", { count: totalConflicts }));
    }
    if (openHypotheses > 0) {
      issues.push(t("{count} unverified hypothesis item(s)", { count: openHypotheses }));
    }
    if (cleanVerified === false && issues.length === 0) {
      issues.push(qualityAssessment?.assessment?.conclusion || t("CleanVerified gate not yet satisfied"));
    }

    return {
      cleanVerified: cleanVerified === true && coverage != null && completeness === "complete" && issues.length === 0,
      hasWarnings: issues.length > 0 || cleanVerified === false,
      issues,
      failedSourcesCount: failedSources.length,
      inconclusiveCount,
      staleCount,
      totalConflicts,
      openHypotheses,
    };
  }, [qualityAssessment, research, regression, coverage]);

  const refreshingReport = selectedAudience === "consolidated" ? loading : audienceLoading;
  const canDeliver =
    preDeliveryGates.cleanVerified &&
    !qualityLoading &&
    !qualityError &&
    !runningRegression &&
    matchesDeliveryLedger(project.id, businessProjectId, research, qualityAssessment) &&
    !refreshingReport &&
    !activeReportError &&
    !!currentAudienceContent.trim();
  const deliveryGeneration = React.useRef(0);
  // biome-ignore lint/correctness/useExhaustiveDependencies: each dependency invalidates any in-flight delivery.
  React.useEffect(
    () => () => {
      deliveryGeneration.current++;
    },
    [audienceCacheKey, research, canDeliver],
  );
  const resolvedRegressionLabel = resolveRegressionBaselineLabel(regression, baselines);

  return (
    <div className="flex min-w-0 max-w-full flex-col gap-3">
      {/* Compact Header Action Bar: Preview/Source + Audience Selector + Single Primary Export */}
      <div className="flex min-w-0 max-w-full flex-wrap items-center gap-2 rounded-xl border bg-muted/20 px-3 py-2">
        <div className="inline-flex h-8 shrink-0 items-center rounded-lg bg-muted p-0.5 text-xs">
          <button
            type="button"
            onClick={() => setMode("preview")}
            className={cn(
              "h-7 rounded-md px-3 font-medium transition-colors",
              mode === "preview" ? "bg-background text-foreground shadow-xs" : "text-muted-foreground",
            )}
          >
            {t("Report preview")}
          </button>
          <button
            type="button"
            onClick={() => setMode("source")}
            className={cn(
              "h-7 rounded-md px-3 font-medium transition-colors",
              mode === "source" ? "bg-background text-foreground shadow-xs" : "text-muted-foreground",
            )}
          >
            {audienceMeta.isJson ? t("Raw source") : t("Markdown source")}
          </button>
        </div>

        <div className="ml-auto flex min-w-0 flex-wrap items-center gap-1.5">
          <Button
            size="icon"
            variant="outline"
            className="size-8 shrink-0"
            disabled={selectedAudience === "consolidated" ? loading : audienceLoading}
            onClick={refreshActiveReport}
            title={t("Refresh report")}
            aria-label={t("Refresh report")}
          >
            <RefreshCwIcon
              className={cn(
                "size-3.5",
                (selectedAudience === "consolidated" ? loading : audienceLoading) && "animate-spin",
              )}
            />
          </Button>
          <Button
            size="icon"
            variant="outline"
            className="size-8 shrink-0"
            disabled={!currentAudienceContent || activeReportLoading}
            onClick={() => void copyActiveReport()}
            title={t("Copy report")}
            aria-label={t("Copy report")}
          >
            {copied ? <CheckIcon className="size-3.5 text-emerald-500" /> : <CopyIcon className="size-3.5" />}
          </Button>
          <select
            aria-label={t("Commercial Delivery, Baselines & Regression")}
            value={selectedAudience}
            onChange={(e) => setSelectedAudience(e.target.value as ExportAudienceOption)}
            className="h-8 max-w-full min-w-0 rounded-md border border-input bg-background px-2 text-xs"
          >
            <option value="rd">{t("R&D Report (.md)")}</option>
            <option value="security">{t("Security Evidence (.json)")}</option>
            <option value="executive">{t("Executive Redacted")}</option>
            <option value="ci">{t("CI SARIF 2.1.0")}</option>
            <option value="consolidated">{t("Consolidated Workbench (.md)")}</option>
          </select>
          <Button
            size="sm"
            className="h-8 shrink-0 gap-1.5 text-xs"
            disabled={exporting || activeReportLoading}
            onClick={() => void handlePrimaryExport({ draft: !canDeliver })}
          >
            {exporting ? <Loader2Icon className="size-3.5 animate-spin" /> : <DownloadIcon className="size-3.5" />}
            {canDeliver ? audienceMeta.exportLabel : t("Export draft")}
          </Button>
        </div>
      </div>

      {/* Pre-Delivery Quality Checklist (交付前体检) + Dynamic Protection Badges */}
      <section
        aria-label={t("Pre-Delivery Checklist")}
        className={cn(
          "flex min-w-0 flex-col gap-2.5 rounded-xl border p-3 text-xs",
          canDeliver ? "border-emerald-500/30 bg-emerald-500/[0.04]" : "border-amber-500/35 bg-amber-500/[0.04]",
        )}
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex min-w-0 flex-wrap items-center gap-2">
            {canDeliver ? (
              <CheckCircle2Icon className="size-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
            ) : (
              <ShieldAlertIcon className="size-4 shrink-0 text-amber-600 dark:text-amber-400" />
            )}
            <span className="font-semibold text-foreground">{t("Pre-Delivery Quality Checklist")}</span>
            <span
              data-testid="report-coverage"
              data-total-nodes={coverage?.total}
              data-dynamic-verified={coverage?.verified}
              data-coverage-state={qualityLoading ? "loading" : coverage ? "ready" : "unavailable"}
              className="text-muted-foreground tabular-nums"
            >
              {t("Call graph coverage")}: {qualityLoading ? "…" : coverageText(coverage)}
            </span>
            {qualityLoading ? (
              <Badge variant="outline" className="h-5 gap-1 text-[10px]">
                <Loader2Icon className="size-2.5 animate-spin" />
                {t("Checking gates…")}
              </Badge>
            ) : qualityError ? (
              <Badge variant="destructive" className="h-5 text-[10px]">
                {t("Gate check failed")}
              </Badge>
            ) : canDeliver ? (
              <Badge className="h-5 bg-emerald-500/15 text-[10px] text-emerald-700 dark:text-emerald-300">
                {t("CleanVerified · Ready for formal delivery")}
              </Badge>
            ) : (
              <Badge className="h-5 bg-amber-500/15 text-[10px] text-amber-800 dark:text-amber-300">
                {t("{count} gate item(s) need attention", { count: Math.max(1, preDeliveryGates.issues.length) })}
              </Badge>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            {onContinueWork && !canDeliver && (
              <Button
                size="sm"
                variant="outline"
                className="h-7 gap-1 text-xs"
                onClick={() =>
                  onContinueWork(
                    preDeliveryGates.totalConflicts > 0 || preDeliveryGates.openHypotheses > 0 ? "research" : "graph",
                  )
                }
              >
                <WrenchIcon className="size-3" />
                {t("Continue refining")}
              </Button>
            )}
            <Button
              size="sm"
              variant="outline"
              className="h-7 gap-1 text-xs"
              disabled={exporting || activeReportLoading}
              onClick={() => void handlePrimaryExport({ draft: true })}
            >
              <DownloadIcon className="size-3" />
              {t("Export draft")}
            </Button>
            <Button
              size="sm"
              className="h-7 gap-1 text-xs"
              disabled={exporting || !canDeliver}
              title={canDeliver ? undefined : t("CleanVerified gate not yet satisfied")}
              onClick={() => void handlePrimaryExport({ draft: false })}
            >
              {exporting ? <Loader2Icon className="size-3 animate-spin" /> : <ShieldCheckIcon className="size-3" />}
              {t("Formal delivery")}
            </Button>
          </div>
        </div>

        {(preDeliveryGates.issues.length > 0 || qualityError) && (
          <div className="flex flex-wrap gap-1.5">
            {qualityError && (
              <span className="inline-flex items-center gap-1 rounded border border-red-500/40 bg-red-500/10 px-2 py-0.5 text-[11px] text-red-700 dark:text-red-300">
                <AlertTriangleIcon className="size-3 shrink-0" />
                {qualityError}
              </span>
            )}
            {preDeliveryGates.issues.map((issue, idx) => (
              <span
                key={idx}
                className="inline-flex items-center gap-1 rounded border border-amber-500/35 bg-background/80 px-2 py-0.5 text-[11px] text-amber-800 dark:text-amber-200"
              >
                <AlertTriangleIcon className="size-3 shrink-0" />
                {issue}
              </span>
            ))}
          </div>
        )}

        {detectedTechniques.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5 border-t border-border/50 pt-2">
            <span className="text-[11px] font-medium text-muted-foreground">{t("Detected protections")}:</span>
            {detectedTechniques.map((tech) => (
              <Badge
                key={tech.id}
                variant="outline"
                className={cn(
                  "h-5 px-1.5 text-[10px]",
                  tech.status === "detected"
                    ? "border-rose-500/40 bg-rose-500/10 text-rose-700 dark:text-rose-300"
                    : "border-dashed border-amber-500/50 bg-amber-500/10 text-amber-700 dark:text-amber-300",
                )}
              >
                {tech.label} ({tech.evidence_node_count})
              </Badge>
            ))}
          </div>
        )}
      </section>

      {/* V2.2 Version Research Inheritance & Structural BinDiff (when >= 2 target versions exist) */}
      {siblingTargets.length > 0 && (
        <section
          data-testid="version-inheritance-section"
          aria-label={t("Version Research Inheritance")}
          className="flex min-w-0 flex-col rounded-xl border bg-card text-xs"
        >
          <button
            type="button"
            onClick={() => {
              const nextOpen = !inheritOpen;
              setInheritOpen(nextOpen);
              if (nextOpen && !inheritPreview && !inheritLoading && inheritFromId) {
                void loadInheritancePreview(inheritFromId);
              }
            }}
            aria-expanded={inheritOpen}
            className="flex w-full min-w-0 flex-wrap items-center justify-between gap-2 px-3 py-2.5 text-left font-medium hover:bg-muted/30"
          >
            <span className="flex min-w-0 flex-wrap items-center gap-2">
              <GitBranchIcon className="size-4 shrink-0 text-indigo-500" />
              <span className="font-semibold text-foreground">{t("Version Research Inheritance")}</span>
              <Badge variant="outline" className="h-5 px-1.5 text-[10px]">
                {t("{count} version(s) available", { count: targetOptions.length })}
              </Badge>
              {inheritPreview && (
                <span className="flex flex-wrap items-center gap-1 text-[10.5px] font-normal">
                  <Badge className="h-5 bg-emerald-500/15 px-1.5 text-[10px] text-emerald-700 dark:text-emerald-300">
                    {t("Reusable")} {inheritPreview.reusable.length}
                  </Badge>
                  <Badge className="h-5 bg-amber-500/15 px-1.5 text-[10px] text-amber-800 dark:text-amber-300">
                    {t("Needs confirm")} {inheritPreview.needs_confirm.length}
                  </Badge>
                  <Badge className="h-5 bg-rose-500/15 px-1.5 text-[10px] text-rose-700 dark:text-rose-300">
                    {t("Invalidated")} {inheritPreview.invalidated.length}
                  </Badge>
                  <Badge className="h-5 bg-sky-500/15 px-1.5 text-[10px] text-sky-700 dark:text-sky-300">
                    {t("New findings")} {inheritPreview.new_findings.length}
                  </Badge>
                </span>
              )}
            </span>
            {inheritOpen ? (
              <ChevronUpIcon className="size-4 shrink-0 text-muted-foreground" />
            ) : (
              <ChevronDownIcon className="size-4 shrink-0 text-muted-foreground" />
            )}
          </button>

          {inheritOpen && (
            <div className="min-w-0 space-y-3 border-t p-3">
              {/* Source version selector & analyze button */}
              <div className="flex min-w-0 flex-wrap items-center gap-2">
                <span className="text-[11px] font-medium text-muted-foreground">{t("Inherit from version")}:</span>
                <select
                  aria-label={t("Inherit from version")}
                  value={inheritFromId}
                  onChange={(e) => {
                    const nextId = e.target.value;
                    inheritGuardRef.current.invalidate(effectiveInheritProjectId, nextId, project.id);
                    setInheritFromId(nextId);
                    setInheritPreview(null);
                    setInheritError(null);
                    setInheritApplyOutcome(null);
                    setSelectedInheritIds({});
                    if (nextId) void loadInheritancePreview(nextId);
                  }}
                  className="h-8 max-w-full min-w-[160px] rounded-md border border-input bg-background px-2 text-xs"
                >
                  {siblingTargets.map((tgt) => (
                    <option key={tgt.id} value={tgt.id}>
                      {targetLabel(tgt)}
                    </option>
                  ))}
                </select>
                <span className="text-[11px] text-muted-foreground">→ {targetLabel(project)}</span>
                <Button
                  size="sm"
                  variant="outline"
                  className="h-8 gap-1.5 text-xs"
                  disabled={inheritLoading || !inheritFromId}
                  onClick={() => void loadInheritancePreview(inheritFromId)}
                >
                  {inheritLoading ? (
                    <Loader2Icon className="size-3.5 animate-spin" />
                  ) : (
                    <GitCompareIcon className="size-3.5" />
                  )}
                  {t("Analyze inheritance")}
                </Button>
              </div>

              {inheritError && (
                <div
                  role="alert"
                  className="flex min-w-0 items-center justify-between gap-2 rounded-lg border border-red-500/40 bg-red-500/5 px-3 py-2 text-xs text-red-600 dark:text-red-400"
                >
                  <span className="min-w-0 break-words">{inheritError}</span>
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-6 shrink-0 text-[11px]"
                    disabled={inheritLoading}
                    onClick={() => void loadInheritancePreview(inheritFromId)}
                  >
                    {t("Retry")}
                  </Button>
                </div>
              )}

              {inheritApplyOutcome && (
                <div
                  data-testid="inheritance-apply-results"
                  className="min-w-0 space-y-2 rounded-lg border border-border/70 bg-muted/20 p-2.5 text-[11px]"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-1.5 font-medium">
                      <span>{t("Last inheritance apply result")}</span>
                      {inheritApplyOutcome.summary.countsUnknown ? (
                        <Badge
                          variant="outline"
                          className="h-4 border-amber-500/50 bg-amber-500/10 px-1.5 text-[10px] text-amber-800 dark:text-amber-300"
                        >
                          {t("Counts unavailable")}
                        </Badge>
                      ) : (
                        <>
                          <Badge className="h-4 bg-emerald-500/15 px-1.5 text-[10px] text-emerald-700 dark:text-emerald-300">
                            {t("Applied")} {inheritApplyOutcome.summary.appliedCount ?? 0}
                          </Badge>
                          <Badge className="h-4 bg-amber-500/15 px-1.5 text-[10px] text-amber-800 dark:text-amber-300">
                            {t("Skipped")} {inheritApplyOutcome.summary.skippedCount ?? 0}
                          </Badge>
                          {(inheritApplyOutcome.summary.failedCount ?? 0) > 0 && (
                            <Badge className="h-4 bg-rose-500/15 px-1.5 text-[10px] text-rose-700 dark:text-rose-300">
                              {t("Failed")} {inheritApplyOutcome.summary.failedCount ?? 0}
                            </Badge>
                          )}
                        </>
                      )}
                    </div>
                    <Button
                      size="sm"
                      variant="ghost"
                      className="h-5 px-1.5 text-[10px]"
                      onClick={() => setInheritApplyOutcome(null)}
                    >
                      {t("Dismiss")}
                    </Button>
                  </div>
                  {inheritApplyOutcome.summary.results.length > 0 && (
                    <div className="max-h-40 space-y-1 overflow-y-auto pr-1">
                      {inheritApplyOutcome.summary.results.map((item, idx) => {
                        const statusKey = String(item.status ?? "").toLowerCase();
                        const isApplied = statusKey === "applied";
                        const isSkipped = statusKey === "skipped";
                        const itemLabel =
                          inheritApplyOutcome.labelsById[item.item_id] || item.target_node_id || item.item_id;
                        return (
                          <div
                            key={`${item.item_id}-${idx}`}
                            data-inheritance-result-status={statusKey}
                            className="flex min-w-0 flex-wrap items-start justify-between gap-1.5 rounded border border-border/50 bg-background/70 px-2 py-1"
                          >
                            <div className="min-w-0 flex-1 space-y-0.5">
                              <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                                <span className="min-w-0 truncate font-medium text-foreground">{itemLabel}</span>
                                {item.item_type && (
                                  <Badge variant="outline" className="h-4 px-1 text-[9.5px]">
                                    {item.item_type}
                                  </Badge>
                                )}
                                {item.needs_review && (
                                  <Badge
                                    variant="outline"
                                    className="h-4 border-amber-500/50 bg-amber-500/10 px-1 text-[9.5px] text-amber-800 dark:text-amber-300"
                                  >
                                    {t("Needs review")}
                                  </Badge>
                                )}
                              </div>
                              {item.reason && (
                                <div className="break-words text-[10.5px] text-muted-foreground">{item.reason}</div>
                              )}
                            </div>
                            <Badge
                              variant="outline"
                              className={cn(
                                "h-4 shrink-0 px-1.5 text-[9.5px]",
                                isApplied
                                  ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                                  : isSkipped
                                    ? "border-amber-500/40 bg-amber-500/10 text-amber-800 dark:text-amber-300"
                                    : "border-rose-500/40 bg-rose-500/10 text-rose-700 dark:text-rose-300",
                              )}
                            >
                              {isApplied ? t("Applied") : isSkipped ? t("Skipped") : t("Failed")}
                            </Badge>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>
              )}

              {inheritLoading && !inheritPreview && (
                <div className="flex items-center gap-2 py-4 text-muted-foreground">
                  <Loader2Icon className="size-4 animate-spin" />
                  {t("Computing structural BinDiff and inheritable research items…")}
                </div>
              )}

              {inheritPreview && (
                <div className="min-w-0 space-y-2.5">
                  {/* 4 Bucket Tabs */}
                  <div className="flex flex-wrap items-center gap-1.5">
                    {(
                      [
                        {
                          key: "reusable" as const,
                          label: t("Reusable"),
                          count: inheritPreview.reusable.length,
                          tone: "border-emerald-500/40 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300",
                        },
                        {
                          key: "needs_confirm" as const,
                          label: t("Needs confirm"),
                          count: inheritPreview.needs_confirm.length,
                          tone: "border-amber-500/40 bg-amber-500/10 text-amber-800 dark:text-amber-300",
                        },
                        {
                          key: "invalidated" as const,
                          label: t("Invalidated"),
                          count: inheritPreview.invalidated.length,
                          tone: "border-rose-500/40 bg-rose-500/10 text-rose-700 dark:text-rose-300",
                        },
                        {
                          key: "new_findings" as const,
                          label: t("New findings"),
                          count: inheritPreview.new_findings.length,
                          tone: "border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300",
                        },
                      ] as const
                    ).map((bucket) => (
                      <button
                        key={bucket.key}
                        type="button"
                        onClick={() => setActiveInheritBucket(bucket.key)}
                        className={cn(
                          "inline-flex h-7 items-center gap-1.5 rounded-md border px-2.5 text-xs font-medium transition-colors",
                          activeInheritBucket === bucket.key
                            ? bucket.tone
                            : "border-border/60 bg-muted/20 text-muted-foreground hover:bg-muted",
                        )}
                      >
                        <span>{bucket.label}</span>
                        <span className="font-mono text-[11px] tabular-nums">{bucket.count}</span>
                      </button>
                    ))}
                  </div>

                  {activeInheritBucket === "needs_confirm" && inheritPreview.needs_confirm.length > 0 && (
                    <div className="flex items-start gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 px-2.5 py-2 text-[11px] text-amber-800 dark:text-amber-200">
                      <AlertTriangleIcon className="mt-0.5 size-3.5 shrink-0" />
                      <span>
                        {t(
                          "Items in Needs Confirm will be imported as Draft / Needs Review and are never silently marked as verified.",
                        )}
                      </span>
                    </div>
                  )}

                  {/* Active Bucket Items */}
                  {(() => {
                    const bucketItems = inheritPreview[activeInheritBucket] ?? [];
                    const isSelectable = activeInheritBucket === "reusable" || activeInheritBucket === "needs_confirm";
                    if (bucketItems.length === 0) {
                      return (
                        <div className="rounded-md border border-dashed py-5 text-center text-xs text-muted-foreground">
                          {t("No items in this bucket.")}
                        </div>
                      );
                    }
                    return (
                      <div className="max-h-64 space-y-1.5 overflow-y-auto pr-1">
                        {bucketItems.map((item) => {
                          const scorePct = formatMatchScorePct(item.match_score ?? item.confidence);
                          const checked = Boolean(selectedInheritIds[item.id]);
                          const displayKind = item.item_type || item.item_kind;
                          const srcNode = item.source_node_id || item.old_node_id;
                          const dstNode = item.target_node_id || item.new_node_id;
                          const Row = isSelectable ? "label" : "div";
                          const checkboxId = `${checkboxPrefix}-${encodeURIComponent(item.id)}`;
                          return (
                            <Row
                              htmlFor={isSelectable ? checkboxId : undefined}
                              key={item.id}
                              className={cn(
                                "flex min-w-0 items-start gap-2 rounded-md border px-2.5 py-2 transition-colors",
                                isSelectable && "cursor-pointer hover:bg-muted/30",
                                checked && isSelectable
                                  ? "border-primary/50 bg-primary/[0.04]"
                                  : "border-border/60 bg-muted/10",
                              )}
                            >
                              {isSelectable && (
                                <input
                                  id={checkboxId}
                                  type="checkbox"
                                  checked={checked}
                                  onChange={(e) =>
                                    setSelectedInheritIds((prev) => ({ ...prev, [item.id]: e.target.checked }))
                                  }
                                  className="mt-0.5 size-3.5 shrink-0 accent-primary"
                                />
                              )}
                              <div className="min-w-0 flex-1 space-y-1">
                                <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                                  <span className="min-w-0 truncate font-medium text-foreground">
                                    {item.title || item.semantic_name || item.name || dstNode || srcNode || item.id}
                                  </span>
                                  {displayKind && (
                                    <Badge variant="outline" className="h-4 px-1 text-[9.5px]">
                                      {displayKind}
                                    </Badge>
                                  )}
                                  {scorePct && (
                                    <Badge
                                      variant="secondary"
                                      className="h-4 px-1.5 font-mono text-[10px] font-semibold"
                                    >
                                      {scorePct}
                                    </Badge>
                                  )}
                                  {(activeInheritBucket === "needs_confirm" || item.needs_review) && (
                                    <Badge
                                      variant="outline"
                                      className="h-4 border-amber-500/50 bg-amber-500/15 px-1.5 text-[9.5px] text-amber-800 dark:text-amber-200"
                                    >
                                      {t("Imports as draft / needs review")}
                                    </Badge>
                                  )}
                                </div>
                                {(srcNode || dstNode) && (
                                  <div className="truncate font-mono text-[10.5px] text-muted-foreground">
                                    {srcNode || "—"} → {dstNode || "—"}
                                  </div>
                                )}
                                {(item.summary || item.reason) && (
                                  <div className="break-words text-[11px] text-muted-foreground">
                                    {item.summary || localizeRegressionReason(item.reason ?? "")}
                                  </div>
                                )}
                                {(item.match_reasons?.length ?? 0) > 0 && (
                                  <div className="flex flex-wrap gap-1">
                                    {item.match_reasons?.map((mr, i) => (
                                      <Badge key={i} variant="outline" className="h-4 px-1.5 text-[9.5px]">
                                        {localizeMatchReason(mr)}
                                      </Badge>
                                    ))}
                                  </div>
                                )}
                              </div>
                            </Row>
                          );
                        })}
                      </div>
                    );
                  })()}

                  {/* Confirm Inherit Footer */}
                  {(inheritPreview.reusable.length > 0 || inheritPreview.needs_confirm.length > 0) && (
                    <div className="flex flex-wrap items-center justify-between gap-2 border-t pt-2">
                      <span className="text-[11px] text-muted-foreground">
                        {t("{count} item(s) selected for inheritance", {
                          count: [...inheritPreview.reusable, ...inheritPreview.needs_confirm].filter(
                            (it) => selectedInheritIds[it.id],
                          ).length,
                        })}
                      </span>
                      <Button
                        size="sm"
                        className="h-7 gap-1.5 text-xs"
                        disabled={
                          inheritApplying ||
                          [...inheritPreview.reusable, ...inheritPreview.needs_confirm].every(
                            (it) => !selectedInheritIds[it.id],
                          )
                        }
                        onClick={() => void handleApplyInheritance()}
                      >
                        {inheritApplying ? (
                          <Loader2Icon className="size-3 animate-spin" />
                        ) : (
                          <CheckCircle2Icon className="size-3" />
                        )}
                        {t("Confirm inherit selected")}
                      </Button>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </section>
      )}

      {/* Report-Body-First Split: Prominent Report Content + Collapsible Baseline/Regression Sidebar */}
      <div className="flex min-w-0 max-w-full flex-col gap-3 xl:flex-row xl:items-start">
        {/* Main Report Column */}
        <div className="min-w-0 flex-1 space-y-3 overflow-hidden rounded-xl border bg-card p-4 sm:p-5">
          {activeReportError && (
            <div
              role="alert"
              className="flex min-w-0 items-center justify-between gap-2 rounded-lg border border-red-500/40 bg-red-500/5 px-3 py-2 text-xs text-red-600 dark:text-red-400"
            >
              <span className="flex min-w-0 items-center gap-1.5">
                <AlertTriangleIcon className="size-3.5 shrink-0" />
                <span className="min-w-0 break-words">
                  {selectedAudience === "consolidated"
                    ? t("Call graph report failed to load: {error}", { error: activeReportError })
                    : t("Audience report failed to load: {error}", { error: activeReportError })}
                </span>
              </span>
              <Button
                size="sm"
                variant="outline"
                className="h-7 shrink-0 gap-1 text-xs"
                disabled={selectedAudience === "consolidated" ? loading : audienceLoading}
                onClick={refreshActiveReport}
              >
                <RefreshCwIcon
                  className={cn(
                    "size-3",
                    (selectedAudience === "consolidated" ? loading : audienceLoading) && "animate-spin",
                  )}
                />
                {t("Retry")}
              </Button>
            </div>
          )}
          {activeReportLoading ? (
            <div className="flex min-h-[260px] items-center justify-center gap-2 text-sm text-muted-foreground">
              <Loader2Icon className="size-4 animate-spin" />
              {selectedAudience === "consolidated"
                ? t("Consolidating call graph and research evidence...")
                : t("Loading audience report...")}
            </div>
          ) : mode === "source" ? (
            <pre className="max-h-[70vh] max-w-full overflow-auto rounded-lg bg-muted/40 p-4 font-mono text-xs leading-relaxed whitespace-pre-wrap break-words">
              {currentAudienceContent}
            </pre>
          ) : audienceMeta.isJson ? (
            <div className="min-w-0 space-y-2">
              <div className="flex min-w-0 items-center gap-1.5 text-xs text-muted-foreground">
                <FileTextIcon className="size-3.5 shrink-0" />
                <span className="min-w-0 break-words">
                  {t("Structured JSON output matching the exact exported file")}
                </span>
                <Badge variant="outline" className="ml-auto shrink-0 font-mono text-[10px]">
                  .{audienceMeta.ext}
                </Badge>
              </div>
              <pre className="max-h-[70vh] max-w-full overflow-auto rounded-lg border border-border/50 bg-muted/40 p-4 font-mono text-xs leading-relaxed whitespace-pre-wrap break-words">
                {formatJsonPreview(currentAudienceContent)}
              </pre>
            </div>
          ) : (
            <article className="prose prose-sm dark:prose-invert min-w-0 max-w-full break-words [&_a]:break-all [&_li]:break-words">
              <div className="mb-3 flex min-w-0 items-center gap-1.5 text-xs text-muted-foreground">
                <FileTextIcon className="size-3.5 shrink-0" />
                <span className="min-w-0 break-words">
                  {selectedAudience === "consolidated"
                    ? t(
                        "Consolidates sample metadata, research goal, thread evidence, linked AI tasks, and call graph report",
                      )
                    : t("Server-generated audience report matching the exact exported file")}
                </span>
              </div>
              <ReactMarkdown remarkPlugins={[remarkGfm]} components={MARKDOWN_COMPONENTS}>
                {currentAudienceContent}
              </ReactMarkdown>
            </article>
          )}
        </div>

        {/* Collapsible Right Sidebar: Baseline Freeze + Cross-Version Regression Diff */}
        <aside className="w-full min-w-0 shrink-0 rounded-xl border bg-card text-xs xl:w-[320px]">
          <button
            type="button"
            onClick={() => setSidebarOpen((open) => !open)}
            className="flex w-full min-w-0 items-center justify-between gap-2 px-3 py-2.5 text-left font-medium hover:bg-muted/30"
          >
            <span className="flex min-w-0 items-center gap-1.5">
              <ShieldCheckIcon className="size-4 shrink-0 text-primary" />
              <span className="truncate">{t("Commercial Delivery, Baselines & Regression")}</span>
            </span>
            {sidebarOpen ? (
              <ChevronUpIcon className="size-3.5 shrink-0 text-muted-foreground" />
            ) : (
              <ChevronDownIcon className="size-3.5 shrink-0 text-muted-foreground" />
            )}
          </button>

          {sidebarOpen && (
            <div className="min-w-0 space-y-3 border-t p-3">
              {/* Freeze new baseline for current target */}
              <div className="min-w-0 space-y-1.5">
                <Input
                  value={baselineLabel}
                  onChange={(e) => setBaselineLabel(e.target.value)}
                  placeholder={t("Baseline label (e.g. v1.2-pre-fix)")}
                  className="h-8 w-full min-w-0 text-xs"
                />
                <Button
                  size="sm"
                  variant="outline"
                  className="h-7 w-full text-xs"
                  disabled={freezingBaseline}
                  onClick={() => void handleFreezeBaseline()}
                >
                  {freezingBaseline ? <Loader2Icon className="size-3 animate-spin" /> : null}
                  {t("Freeze Baseline")}
                </Button>
              </div>

              {/* Cross-target baseline source selector (R2-P2-06) */}
              {targetOptions.length > 1 && (
                <div className="min-w-0 space-y-1 border-t pt-2.5">
                  <select
                    aria-label={t("Choose source sample…")}
                    value={baselineTargetId}
                    onChange={(e) => handleSelectBaselineTarget(e.target.value)}
                    className="h-8 w-full min-w-0 rounded-md border border-input bg-background px-2 text-xs"
                  >
                    {targetOptions.map((tgt) => (
                      <option key={tgt.id} value={tgt.id}>
                        {targetLabel(tgt)}
                      </option>
                    ))}
                  </select>
                </div>
              )}

              {baselinesError && (
                <div
                  role="alert"
                  className="flex min-w-0 items-center justify-between gap-2 rounded-md border border-red-500/40 bg-red-500/5 px-2.5 py-1.5 text-[11px] text-red-600 dark:text-red-400"
                >
                  <span className="min-w-0 flex-1 break-words">{baselinesError}</span>
                  <Button
                    size="sm"
                    variant="outline"
                    className="h-6 shrink-0 gap-1 px-2 text-[10px]"
                    disabled={loadingBaselines}
                    onClick={() =>
                      void loadBaselinesForTarget(baselineTargetId || project.id, undefined, {
                        preserveSelectionOnError: true,
                      })
                    }
                  >
                    <RefreshCwIcon className={cn("size-3", loadingBaselines && "animate-spin")} />
                    {t("Retry")}
                  </Button>
                </div>
              )}

              {/* Baseline snapshot selector & Regression Diff trigger */}
              {baselines.length > 0 && (
                <div className="min-w-0 space-y-2 border-t pt-2.5">
                  <select
                    aria-label={t("Baseline snapshot")}
                    value={selectedBaselineId}
                    onChange={(e) => handleSelectBaseline(e.target.value)}
                    className="h-8 w-full min-w-0 rounded-md border border-input bg-background px-2 text-xs"
                  >
                    {baselines.map((b) => (
                      <option key={b.id} value={b.id}>
                        {b.label} ({t("{count} nodes", { count: b.node_count })})
                      </option>
                    ))}
                  </select>
                  <Button
                    size="sm"
                    className="h-8 w-full gap-1.5 text-xs"
                    disabled={runningRegression || !selectedBaselineId}
                    onClick={() => void handleRunRegression()}
                  >
                    {runningRegression ? (
                      <Loader2Icon className="size-3.5 animate-spin" />
                    ) : (
                      <GitCompareIcon className="size-3.5" />
                    )}
                    {t("Run Regression Diff")}
                  </Button>
                </div>
              )}

              {/* Regression Diff Result */}
              {regression && (
                <div className="min-w-0 space-y-2 rounded-md border border-border/60 bg-muted/20 p-2.5">
                  <div className="min-w-0 space-y-1">
                    {resolvedRegressionLabel && (
                      <Badge variant="outline" className="max-w-full truncate font-mono text-[10px]">
                        {resolvedRegressionLabel}
                      </Badge>
                    )}
                    <div className="break-words font-medium text-foreground">
                      {localizeRegressionSummary(regression.diff)}
                    </div>
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    <Badge variant="secondary">
                      +{regression.diff.added_nodes?.length ?? 0} {t("added")}
                    </Badge>
                    <Badge variant="outline">
                      -{regression.diff.removed_nodes?.length ?? 0} {t("removed")}
                    </Badge>
                    <Badge variant="outline">
                      ~{regression.diff.changed_nodes?.length ?? 0} {t("changed")}
                    </Badge>
                    {(regression.diff.migrated_nodes?.length ?? 0) > 0 && (
                      <Badge variant="outline">
                        {regression.diff.migrated_nodes?.length ?? 0} {t("migrated")}
                      </Badge>
                    )}
                    <Badge variant={regression.stale_entries.length > 0 ? "destructive" : "secondary"}>
                      {regression.stale_entries.length} {t("stale evidence")}
                    </Badge>
                  </div>
                  {emitDiffOnGraph && (
                    <Button
                      size="sm"
                      variant="outline"
                      className="h-7 w-full px-2 text-[11px]"
                      onClick={() =>
                        emitDiffOnGraph({
                          added: regression.diff.added_nodes ?? [],
                          removed: regression.diff.removed_nodes ?? [],
                          changed: regression.diff.changed_nodes ?? [],
                          migrated: regression.diff.migrated_nodes ?? [],
                          label: resolvedRegressionLabel || regression.baseline_label || regression.baseline_id,
                        })
                      }
                    >
                      {t("Highlight Diff on Graph")}
                    </Button>
                  )}
                  {(regression.diff.migrated_nodes?.length ?? 0) > 0 && (
                    <div className="min-w-0 space-y-1.5 border-t border-border/50 pt-1.5">
                      <div className="text-[10px] font-medium text-muted-foreground">{t("Migrated nodes")}</div>
                      {(regression.diff.migrated_nodes ?? []).slice(0, 8).map((mn, idx) => {
                        const scorePct = formatMatchScorePct(mn.match_score ?? mn.confidence);
                        return (
                          <div
                            key={`${mn.old_node_id}-${idx}`}
                            className="min-w-0 space-y-1 rounded border border-border/50 bg-background/60 p-1.5 text-[10.5px] text-muted-foreground"
                          >
                            <div className="flex min-w-0 flex-wrap items-center gap-1 break-words">
                              <span className="font-mono text-foreground">{mn.old_node_id}</span>
                              <span>→</span>
                              <span className="font-mono text-foreground">{mn.new_node_id}</span>
                              {scorePct && (
                                <Badge variant="secondary" className="h-4 px-1 font-mono text-[9.5px]">
                                  {scorePct}
                                </Badge>
                              )}
                              {mn.needs_review && (
                                <Badge
                                  variant="outline"
                                  className="h-4 border-amber-500/50 bg-amber-500/15 px-1 text-[9.5px] text-amber-800 dark:text-amber-200"
                                >
                                  {t("Needs review")}
                                </Badge>
                              )}
                            </div>
                            {mn.reason && (
                              <div className="break-words text-[10px]">{localizeRegressionReason(mn.reason)}</div>
                            )}
                            {(mn.match_reasons?.length ?? 0) > 0 && (
                              <div className="flex flex-wrap gap-1">
                                {mn.match_reasons?.map((mr, rIdx) => (
                                  <Badge key={rIdx} variant="outline" className="h-4 px-1 text-[9.5px]">
                                    {localizeMatchReason(mr)}
                                  </Badge>
                                ))}
                              </div>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  )}
                  {regression.stale_entries.length > 0 && (
                    <div className="min-w-0 space-y-1 pt-1">
                      {regression.stale_entries.map((se) => (
                        <div
                          key={se.entry_id}
                          className="flex min-w-0 items-start gap-1.5 text-[11px] text-amber-700 dark:text-amber-300"
                        >
                          <AlertTriangleIcon className="mt-0.5 size-3 shrink-0" />
                          <div className="min-w-0 break-words">
                            <span className="font-medium">{se.title}</span>
                            <span className="text-muted-foreground"> — {localizeRegressionReason(se.reason)}</span>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </aside>
      </div>
    </div>
  );
}
