"use client";

import * as React from "react";

import {
  AlertTriangleIcon,
  CheckCircle2Icon,
  ChevronRightIcon,
  GitBranchIcon,
  Loader2Icon,
  LockIcon,
  PlayIcon,
  SendIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  SparklesIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";

import {
  type RevlabVerificationPlanMode,
  approveVerificationPlan,
  buildNodeAIContext,
  createResearchEntry,
  createResearchLine,
  createVerificationPlan,
  listVerificationPlans,
  runVerificationPlan,
  updateTargetPolicy,
  upsertSymbol,
} from "./api";
import type {
  CallGraphNode,
  RevlabAIContextResponse,
  RevlabEvidenceFlags,
  RevlabResearchLine,
  RevlabTarget,
  RevlabTargetPolicy,
  RevlabTopicLens,
  RevlabVerificationPlan,
} from "./types";

export interface NodeAIWorkbenchProps {
  target: RevlabTarget;
  node: CallGraphNode;
  evidence?: RevlabEvidenceFlags;
  lens: RevlabTopicLens;
  activeLine?: RevlabResearchLine;
  businessProjectId?: string;
  onSelectLine?: (lineId: string) => void;
  onResearchMutated?: () => void;
  onLaunchNodeAITask?: (prompt: string, title: string) => void;
}

interface NodeActionDef {
  id: string;
  label: string;
  recommended?: boolean;
}

function buildAdaptiveNodeActions(node: CallGraphNode, evidence?: RevlabEvidenceFlags, lens?: RevlabTopicLens): NodeActionDef[] {
  const actions: NodeActionDef[] = [];
  const lang = String(node.language ?? "").toLowerCase();
  const beh = String(node.behavior ?? "").toLowerCase();
  const isNative = lang === "native" || lang === "pe_native" || lang === "asm" || lang === "rust" || lang === "go";

  if (node.is_obfuscated) {
    actions.push({ id: "deobfuscate", label: "Deobfuscate & recover CFG", recommended: true });
  }
  if (beh === "crypto" || beh === "network") {
    actions.push({ id: "protocol", label: "Recover crypto / protocol schema", recommended: true });
  }
  if (isNative && (beh === "memory" || beh === "kernel_driver" || !beh)) {
    actions.push({ id: "native_struct", label: "Infer native structs & calling convention", recommended: isNative && beh === "memory" });
  }
  if (lens === "protection-map" || beh === "hook" || beh === "process") {
    actions.push({ id: "protection", label: "Protection audit", recommended: true });
  }

  const base: NodeActionDef[] = [
    { id: "explain", label: "Deep explain" },
    { id: "rename", label: "Propose rename" },
    { id: "expand", label: "Expand & resolve gap", recommended: Boolean(evidence?.inferred || evidence?.conflict) },
    { id: "protection", label: "Protection audit" },
    { id: "verify", label: "Verification matrix" },
  ];

  const seen = new Set(actions.map((a) => a.id));
  for (const item of base) {
    if (!seen.has(item.id)) {
      actions.push(item);
      seen.add(item.id);
    }
  }
  return actions;
}

function actionDisplayLabel(actionId: string): string {
  switch (actionId) {
    case "deobfuscate":
      return t("Deobfuscate & recover CFG");
    case "protocol":
      return t("Recover crypto / protocol schema");
    case "native_struct":
      return t("Infer native structs & calling convention");
    case "explain":
      return t("Deep explain");
    case "rename":
      return t("Propose rename");
    case "expand":
      return t("Expand & resolve gap");
    case "protection":
      return t("Protection audit");
    case "verify":
      return t("Verification matrix");
    default:
      return actionId;
  }
}

type VerificationModeGroup = "offline_boundary" | "differential_replay" | "controlled_probe";

function resolveVerificationGroup(mode?: string): VerificationModeGroup {
  const m = String(mode ?? "").toLowerCase();
  if (m === "emulate_boundary" || m === "offline_boundary") return "offline_boundary";
  if (m.startsWith("controlled_")) return "controlled_probe";
  return "differential_replay";
}

function egressModeLabel(mode?: string): string {
  switch (mode) {
    case "allow_external":
      return t("Allow External Models");
    case "local_only":
      return t("Local Models Only");
    case "redacted_only":
    default:
      return t("Redacted Only");
  }
}

function planStatusLabel(status: string): string {
  switch (status.toLowerCase()) {
    case "draft":
      return t("Draft");
    case "pending":
    case "pending_approval":
      return t("Pending Approval");
    case "approved":
      return t("Approved");
    case "rejected":
      return t("Rejected");
    case "running":
      return t("Running");
    case "completed":
    case "done":
      return t("Completed");
    case "failed":
    case "error":
      return t("Failed");
    default:
      return status;
  }
}

function verdictLabel(verdict: string): string {
  switch (verdict.toLowerCase()) {
    case "client-trust-flaw":
      return t("Client Trust Flaw");
    case "stability-logic-bug":
      return t("Stability / Logic Bug");
    case "server-enforced":
    case "server_authoritative":
    case "server-authoritative":
      return t("Server Enforced");
    case "protection-triggered":
    case "protection_triggered":
    case "protection-blocked":
      return t("Protection Triggered");
    case "inconclusive":
      return t("Inconclusive");
    case "pass":
    case "verified":
      return t("Verified");
    default:
      return verdict;
  }
}

function restoreStatusLabel(status: string): string {
  switch (status.toLowerCase()) {
    case "restored":
    case "ok":
    case "verified":
      return t("Restored");
    case "failed":
      return t("Restore Failed");
    case "pending":
    case "unverified":
      return t("Restore Pending");
    case "not_needed":
    case "not_applicable":
    case "n/a":
      return t("No restore needed");
    default:
      return t("Restore status: {status}", { status });
  }
}

export function NodeAIWorkbench({
  target,
  node,
  evidence,
  lens,
  activeLine,
  businessProjectId,
  onSelectLine,
  onResearchMutated,
  onLaunchNodeAITask,
}: NodeAIWorkbenchProps) {
  const nodeActions = React.useMemo(
    () => buildAdaptiveNodeActions(node, evidence, lens),
    [node, evidence, lens],
  );
  const [selectedAction, setSelectedAction] = React.useState<string>("explain");
  const [promptInput, setPromptInput] = React.useState("");
  const [renameDraft, setRenameDraft] = React.useState("");
  const [contextLoading, setContextLoading] = React.useState(false);
  const [aiContext, setAiContext] = React.useState<RevlabAIContextResponse | null>(null);
  const [showEnvelope, setShowEnvelope] = React.useState(false);

  const [policy, setPolicy] = React.useState<RevlabTargetPolicy | null>(null);
  const [plans, setPlans] = React.useState<RevlabVerificationPlan[]>([]);
  const [planLoading, setPlanLoading] = React.useState(false);
  const [planTitle, setPlanTitle] = React.useState("");
  const [planKind, setPlanKind] = React.useState<RevlabVerificationPlanMode>(() => {
    const lang = String(node.language ?? "").toLowerCase();
    return lang === "native" || lang === "pe_native" || lang === "asm" ? "emulate_boundary" : "differential_readonly";
  });
  const [approvalNote, setApprovalNote] = React.useState("");
  const [trialServerStatus, setTrialServerStatus] = React.useState("403");
  const [trialServerRejected, setTrialServerRejected] = React.useState(true);
  const [trialInputHex, setTrialInputHex] = React.useState("");
  const [trialArch, setTrialArch] = React.useState(target.arch || "arm64");
  const [trialExpectedOutput, setTrialExpectedOutput] = React.useState("");
  const [trialBaselineObs, setTrialBaselineObs] = React.useState("");
  const [trialMutatedObs, setTrialMutatedObs] = React.useState("");
  const [trialStackMatched, setTrialStackMatched] = React.useState(true);
  const [trialCrashDetected, setTrialCrashDetected] = React.useState(false);
  const [trialProtectionTriggered, setTrialProtectionTriggered] = React.useState(false);
  const [trialRestoredOk, setTrialRestoredOk] = React.useState(true);
  const [trialNotes, setTrialNotes] = React.useState("");
  const [busy, setBusy] = React.useState(false);

  const ctxReqSeqRef = React.useRef(0);
  const planReqSeqRef = React.useRef(0);
  const mountedRef = React.useRef(true);
  const selectedActionRef = React.useRef(selectedAction);
  selectedActionRef.current = selectedAction;
  const promptInputRef = React.useRef(promptInput);
  promptInputRef.current = promptInput;

  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      ctxReqSeqRef.current += 1;
      planReqSeqRef.current += 1;
    };
  }, []);

  const refreshContext = React.useCallback(
    async (action = selectedAction, userPrompt = promptInput) => {
      const seq = ++ctxReqSeqRef.current;
      const expectedTarget = target.id;
      const expectedNode = node.id;
      setContextLoading(true);
      try {
        const res = await buildNodeAIContext(
          expectedTarget,
          {
            node_id: expectedNode,
            line_id: activeLine?.id,
            lens,
            action,
            user_prompt: userPrompt || undefined,
          },
          businessProjectId,
        );
        if (!mountedRef.current || seq !== ctxReqSeqRef.current) return;
        if (res.target_id !== expectedTarget || (res.node_id && res.node_id !== expectedNode)) return;
        setAiContext(res);
        if (res.policy) setPolicy(res.policy);
      } catch (e) {
        if (!mountedRef.current || seq !== ctxReqSeqRef.current) return;
        toast.error(e instanceof Error ? e.message : t("Failed to build AI context"));
      } finally {
        if (mountedRef.current && seq === ctxReqSeqRef.current) {
          setContextLoading(false);
        }
      }
    },
    [target.id, node.id, activeLine?.id, lens, selectedAction, promptInput, businessProjectId],
  );

  const refreshPlans = React.useCallback(async () => {
    const seq = ++planReqSeqRef.current;
    const expectedTarget = target.id;
    const expectedNode = node.id;
    setPlanLoading(true);
    try {
      const res = await listVerificationPlans(expectedTarget);
      if (!mountedRef.current || seq !== planReqSeqRef.current) return;
      if (res.target_id && res.target_id !== expectedTarget) return;
      setPolicy(res.policy);
      setPlans((res.plans ?? []).filter((p) => !p.node_id || p.node_id === expectedNode));
    } catch {
      /* optional on older server */
    } finally {
      if (mountedRef.current && seq === planReqSeqRef.current) {
        setPlanLoading(false);
      }
    }
  }, [target.id, node.id]);

  const nodeDisplayName = node.semantic_name || node.label || node.symbol || node.id;

  // biome-ignore lint/correctness/useExhaustiveDependencies: reset plan drafts only when target or node changes.
  React.useEffect(() => {
    setPlans([]);
    setRenameDraft(node.semantic_name || "");
    setPlanTitle(`${node.semantic_name || node.label || node.id} ${t("verification")}`);
    void refreshPlans();
  }, [target.id, node.id]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: refresh AI context with latest action/prompt refs when node, line, lens or project changes.
  React.useEffect(() => {
    setAiContext(null);
    void refreshContext(selectedActionRef.current, promptInputRef.current);
  }, [target.id, node.id, activeLine?.id, lens, businessProjectId]);

  const handleSaveNoteToActiveLine = async () => {
    setBusy(true);
    try {
      let lineId = activeLine?.id;
      if (!lineId) {
        const created = await createResearchLine(target.id, { title: t("Main research line") }, businessProjectId);
        lineId = created.id;
        onSelectLine?.(created.id);
      }
      await createResearchEntry(
        target.id,
        lineId,
        {
          kind: evidence?.conflict ? "conflict" : "hypothesis",
          title: `[${nodeDisplayName}] ${actionDisplayLabel(selectedAction)}`,
          body:
            promptInput.trim() ||
            t("Anchored node investigation in {lens} lens.", { lens }),
          source: node.id,
        },
        businessProjectId,
      );
      toast.success(t("Saved anchored note to active research line"));
      onResearchMutated?.();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : t("Failed to save note"));
    } finally {
      setBusy(false);
    }
  };

  const handleUpgradeToBranch = async () => {
    setBusy(true);
    try {
      const branch = await createResearchLine(
        target.id,
        {
          title: `${t("Branch")}: ${nodeDisplayName}`,
          summary: t("Forked from node {node} ({lens})", { node: node.id, lens }),
        },
        businessProjectId,
      );
      await createResearchEntry(
        target.id,
        branch.id,
        {
          kind: "checkpoint",
          title: t("Branch anchor: {name}", { name: nodeDisplayName }),
          body: promptInput.trim() || t("Node-scoped investigation branch."),
          source: node.id,
        },
        businessProjectId,
      );
      onSelectLine?.(branch.id);
      onResearchMutated?.();
      toast.success(t("Created node research branch"));
    } catch (e) {
      toast.error(e instanceof Error ? e.message : t("Failed to create branch"));
    } finally {
      setBusy(false);
    }
  };

  const handleApplyRename = async () => {
    if (!renameDraft.trim()) return;
    setBusy(true);
    try {
      await upsertSymbol(target.id, {
        symbol_id: node.id,
        original_name: node.label || node.symbol || node.id,
        semantic_name: renameDraft.trim(),
        reviewed: true,
        source: "human",
      });
      toast.success(t("Saved human-reviewed symbol name"));
      onResearchMutated?.();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : t("Failed to save symbol rename"));
    } finally {
      setBusy(false);
    }
  };

  const handleDispatchAI = async () => {
    if (aiContext?.external_model_blocked) {
      toast.error(t("Target policy is local_only; switch model or update egress policy first"));
      return;
    }
    setBusy(true);
    try {
      const fresh = await buildNodeAIContext(
        target.id,
        {
          node_id: node.id,
          line_id: activeLine?.id,
          lens,
          action: selectedAction,
          user_prompt: promptInput.trim() || undefined,
        },
        businessProjectId,
      );
      setAiContext(fresh);
      if (onLaunchNodeAITask) {
        onLaunchNodeAITask(fresh.safe_prompt_envelope, `${nodeDisplayName} · ${actionDisplayLabel(selectedAction)}`);
      } else {
        toast.success(t("Prepared frozen AI context envelope"));
      }
    } catch (e) {
      toast.error(e instanceof Error ? e.message : t("Failed to build AI context"));
    } finally {
      setBusy(false);
    }
  };

  const handleToggleAuthMode = async () => {
    if (!policy) return;
    const nextMode = policy.auth_mode === "authorized_test" ? "read_only" : "authorized_test";
    setBusy(true);
    try {
      const updated = await updateTargetPolicy(target.id, {
        auth_mode: nextMode,
        egress_mode: policy.egress_mode,
        require_approval: true,
      });
      setPolicy(updated);
      toast.success(
        nextMode === "authorized_test"
          ? t("Enabled authorized self-owned test mode")
          : t("Switched target back to read-only mode"),
      );
    } catch (e) {
      toast.error(e instanceof Error ? e.message : t("Failed to update target policy"));
    } finally {
      setBusy(false);
    }
  };

  const handleCreatePlan = async () => {
    setBusy(true);
    try {
      const group = resolveVerificationGroup(planKind);
      const matrix =
        group === "offline_boundary"
          ? [
              { case_id: "normal_input", description: "Baseline valid input emulation", arch: trialArch || target.arch || "arm64" },
              { case_id: "boundary_input", description: "Boundary / malformed hex input emulation", input_hex: trialInputHex.trim() || undefined },
            ]
          : group === "differential_replay"
            ? [
                { case_id: "baseline", description: "Baseline read-only execution" },
                { case_id: "mutated_replay", description: "Mutated input differential replay comparison" },
              ]
            : [
                { case_id: "baseline", description: "Normal baseline observation" },
                { case_id: "boundary", description: "Controlled authority probe & rollback verification" },
              ];
      await createVerificationPlan(target.id, {
        line_id: activeLine?.id,
        node_id: node.id,
        title: planTitle.trim() || `${nodeDisplayName} ${t("verification")}`,
        mode: planKind,
        test_kind: planKind,
        test_matrix: matrix,
      });
      await refreshPlans();
      toast.success(t("Created verification plan"));
    } catch (e) {
      toast.error(e instanceof Error ? e.message : t("Failed to create verification plan"));
    } finally {
      setBusy(false);
    }
  };

  const handleApprovePlan = async (planId: string) => {
    setBusy(true);
    try {
      await approveVerificationPlan(target.id, planId, {
        approved_by: "operator",
        approval_note: approvalNote.trim() || "Approved in RevLab Node AI Workbench",
        decision: "approve",
      });
      await refreshPlans();
      toast.success(t("Verification plan approved"));
    } catch (e) {
      toast.error(e instanceof Error ? e.message : t("Failed to approve plan"));
    } finally {
      setBusy(false);
    }
  };

  const handleRejectPlan = async (planId: string) => {
    setBusy(true);
    try {
      await approveVerificationPlan(target.id, planId, {
        approved_by: "operator",
        approval_note: approvalNote.trim() || "Rejected in RevLab Node AI Workbench",
        decision: "reject",
      });
      await refreshPlans();
      toast.info(t("Verification plan rejected"));
    } catch (e) {
      toast.error(e instanceof Error ? e.message : t("Failed to reject plan"));
    } finally {
      setBusy(false);
    }
  };

  const handleRunCustomTrial = async (plan: RevlabVerificationPlan) => {
    setBusy(true);
    try {
      const group = resolveVerificationGroup(plan.mode);
      const parsedCode = Number.parseInt(trialServerStatus, 10);
      const code = Number.isFinite(parsedCode) ? parsedCode : 200;
      const trialInput: Record<string, unknown> | undefined =
        group === "offline_boundary"
          ? {
              arch: trialArch.trim() || target.arch || "arm64",
              ...(trialInputHex.trim() ? { input_hex: trialInputHex.trim() } : {}),
              ...(trialExpectedOutput.trim() ? { expected_output: trialExpectedOutput.trim() } : {}),
            }
          : group === "differential_replay"
            ? {
                ...(trialBaselineObs.trim() ? { baseline: trialBaselineObs.trim() } : {}),
                ...(trialMutatedObs.trim() ? { mutated: trialMutatedObs.trim() } : {}),
              }
            : undefined;
      const defaultNote =
        group === "offline_boundary"
          ? `Offline boundary emulation (${trialArch || "arm64"})${trialExpectedOutput.trim() ? ` -> ${trialExpectedOutput.trim()}` : ""}`
          : group === "differential_replay"
            ? `Differential replay: baseline=[${trialBaselineObs.trim() || "ok"}] vs mutated=[${trialMutatedObs.trim() || "observed"}]`
            : "Operator-recorded controlled authority probe trial";

      await runVerificationPlan(target.id, plan.id, {
        restore_verified: group === "controlled_probe" ? trialRestoredOk : true,
        trials: [
          {
            case_id: `obs-${Date.now().toString(36)}`,
            ...(trialInput ? { input: trialInput } : {}),
            client_outcome: trialCrashDetected
              ? "crash"
              : group === "controlled_probe"
                ? "mutated"
                : "allowed",
            ...(group === "controlled_probe"
              ? { server_status: code, server_rejected: trialServerRejected }
              : {}),
            stack_matched: trialStackMatched,
            call_stack: trialStackMatched ? [node.id] : [],
            crash_detected: trialCrashDetected,
            protection_triggered: trialProtectionTriggered,
            restored_ok: group === "controlled_probe" ? trialRestoredOk : true,
            notes: trialNotes.trim() || defaultNote,
          },
        ],
      });
      await refreshPlans();
      toast.success(t("Verification completed and verdict recorded"));
    } catch (e) {
      toast.error(e instanceof Error ? e.message : t("Failed to run verification"));
    } finally {
      setBusy(false);
    }
  };

  const handleRunPlan = async (plan: RevlabVerificationPlan, simulateServerReject: boolean) => {
    setBusy(true);
    try {
      const isControlled = (plan.mode || "").startsWith("controlled_");
      await runVerificationPlan(target.id, plan.id, {
        restore_verified: true,
        trials: [
          {
            case_id: "trial-1",
            client_outcome: isControlled ? "mutated" : "allowed",
            server_status: simulateServerReject ? 403 : 200,
            server_rejected: simulateServerReject,
            stack_matched: true,
            call_stack: [node.id],
            restored_ok: true,
            notes: simulateServerReject
              ? "Server rejected anomalous request on matched call stack"
              : "Server accepted request on matched call stack",
          },
        ],
      });
      await refreshPlans();
      toast.success(t("Verification completed and verdict recorded"));
    } catch (e) {
      toast.error(e instanceof Error ? e.message : t("Failed to run verification"));
    } finally {
      setBusy(false);
    }
  };

  const hasInjectionWarnings = (aiContext?.injection_warnings.length ?? 0) > 0;

  return (
    <div className="min-w-0 space-y-2.5 text-xs">
      {/* Compact Header & Evidence Badges */}
      <div className="flex items-start justify-between gap-2 border-b border-border/60 pb-2">
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-1.5 font-medium text-foreground">
            <SparklesIcon className="size-3.5 shrink-0 text-primary" />
            <span className="truncate">{t("Node AI & Verification Workbench")}</span>
          </div>
          <div className="mt-0.5 truncate font-mono text-[10.5px] text-muted-foreground">
            {activeLine ? `${t("Line")}: ${activeLine.title}` : t("No active line")}
          </div>
        </div>
        <div className="flex shrink-0 flex-wrap items-center justify-end gap-1">
          {evidence?.static_fact && (
            <Badge variant="outline" className="h-4 px-1 text-[10px]">
              S
            </Badge>
          )}
          {evidence?.dynamic_verified && (
            <Badge className="h-4 bg-emerald-500/15 px-1 text-[10px] text-emerald-700 dark:text-emerald-300" variant="outline">
              D ×{evidence.dynamic_hit_count ?? node.hit_count}
            </Badge>
          )}
          {evidence?.inferred && (
            <Badge variant="secondary" className="h-4 px-1 text-[10px]">
              ?
            </Badge>
          )}
          {evidence?.conflict && (
            <Badge variant="destructive" className="h-4 px-1 text-[10px]">
              !
            </Badge>
          )}
          {evidence?.human_reviewed && (
            <Badge variant="outline" className="h-4 px-1 text-[10px]">
              ✓
            </Badge>
          )}
        </div>
      </div>

      {/* Streamlined Action Selector + Prompt + ONE Primary Submit */}
      <div className="space-y-2">
        <Select
          value={selectedAction}
          onValueChange={(v) => {
            setSelectedAction(v);
            void refreshContext(v, promptInput);
          }}
        >
          <SelectTrigger className="h-7 w-full text-xs" aria-label={t("Actions")}>
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {nodeActions.map((a) => (
              <SelectItem key={a.id} value={a.id} className="text-xs">
                {t(a.label)}
                {a.recommended ? ` · ${t("Recommended")}` : ""}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>

        {/* Inline Human-Reviewed Rename */}
        {selectedAction === "rename" && (
          <div className="flex min-w-0 items-center gap-1.5 rounded-md border border-border/60 bg-muted/30 p-1.5">
            <Input
              value={renameDraft}
              onChange={(e) => setRenameDraft(e.target.value)}
              placeholder={t("Semantic symbol name...")}
              className="h-7 min-w-0 flex-1 text-xs"
            />
            <Button size="sm" type="button" variant="outline" className="h-7 shrink-0 px-2 text-[11px]" disabled={busy} onClick={handleApplyRename}>
              {t("Confirm rename")}
            </Button>
          </div>
        )}

        <Textarea
          rows={2}
          value={promptInput}
          onChange={(e) => setPromptInput(e.target.value)}
          placeholder={t("Ask AI about this node (e.g., fields read, cooldown check, protection triggers)...")}
          className="min-h-[56px] w-full resize-none text-xs"
        />

        <div className="flex flex-col gap-1.5">
          <Button size="sm" type="button" className="h-7 w-full gap-1.5 text-xs" disabled={busy} onClick={handleDispatchAI}>
            <SendIcon className="size-3" />
            {t("Run Node AI Task")}
          </Button>
          <div className="grid grid-cols-2 gap-1.5">
            <Button
              size="sm"
              type="button"
              variant="outline"
              className="h-6 truncate px-2 text-[10.5px]"
              disabled={busy}
              onClick={handleSaveNoteToActiveLine}
            >
              {t("Save to active line")}
            </Button>
            <Button
              size="sm"
              type="button"
              variant="outline"
              className="h-6 gap-1 truncate px-2 text-[10.5px]"
              disabled={busy}
              onClick={handleUpgradeToBranch}
            >
              <GitBranchIcon className="size-3 shrink-0" />
              <span className="truncate">{t("Upgrade to branch")}</span>
            </Button>
          </div>
        </div>
      </div>

      {/* Prompt-injection warning always surfaced immediately if triggered */}
      {hasInjectionWarnings && aiContext && (
        <div className="flex items-start gap-1.5 rounded-md border border-amber-500/40 bg-amber-500/10 p-2 text-amber-700 dark:text-amber-300">
          <AlertTriangleIcon className="mt-0.5 size-3.5 shrink-0" />
          <div className="min-w-0">
            <div className="font-medium text-[11px]">{t("Prompt-injection pattern quarantined as untrusted data")}</div>
            <div className="break-words text-[10px]">{aiContext.injection_warnings.join(" · ")}</div>
          </div>
        </div>
      )}

      {/* Collapsible AI Context Inspector */}
      <details open={hasInjectionWarnings} className="group rounded-md border border-border/60 bg-muted/20">
        <summary className="flex cursor-pointer list-none items-center gap-1.5 px-2.5 py-1.5 text-[11px] font-medium text-foreground hover:bg-muted/40 [&::-webkit-details-marker]:hidden">
          <ChevronRightIcon className="size-3 shrink-0 text-muted-foreground transition-transform group-open:rotate-90" />
          <span className="min-w-0 flex-1 truncate">{t("AI Context Inspector")}</span>
          {contextLoading && <Loader2Icon className="size-3 shrink-0 animate-spin text-muted-foreground" />}
          {aiContext && (
            <span className="shrink-0 font-mono text-[10px] text-muted-foreground tabular-nums">
              {aiContext.included_items.length}/{aiContext.redacted_count}
            </span>
          )}
        </summary>
        <div className="space-y-1.5 border-t border-border/60 p-2 text-[11px] text-muted-foreground">
          <div className="flex items-center justify-between gap-1.5">
            <Badge variant="outline" className="h-4 px-1.5 text-[10px]">
              {t("Data-only isolated")}
            </Badge>
            <Button
              size="sm"
              type="button"
              variant="ghost"
              className="h-5 px-1.5 text-[10px]"
              onClick={() => setShowEnvelope((v) => !v)}
            >
              {showEnvelope ? t("Hide envelope") : t("Inspect envelope")}
            </Button>
          </div>
          {aiContext && (
            <>
              <div className="grid grid-cols-2 gap-x-2 gap-y-1 text-[10.5px]">
                <span>
                  {t("Included")}: <strong className="text-foreground">{aiContext.included_items.length}</strong>
                </span>
                <span>
                  {t("Redacted")}: <strong className="text-foreground">{aiContext.redacted_count}</strong>
                </span>
                <span>
                  {t("Excluded")}: <strong className="text-foreground">{aiContext.excluded_items.length}</strong>
                </span>
                <span className="truncate">
                  {t("Egress")}:{" "}
                  <strong className="text-foreground">
                    {egressModeLabel(aiContext.policy?.egress_mode ?? aiContext.egress_mode ?? "redacted_only")}
                  </strong>
                </span>
              </div>
              {showEnvelope && (
                <pre className="max-h-36 overflow-auto rounded border bg-background p-2 font-mono text-[10px] whitespace-pre-wrap break-words">
                  {aiContext.safe_prompt_envelope}
                </pre>
              )}
            </>
          )}
        </div>
      </details>

      {/* Collapsible Controlled Verification & Dual-Side Verdict */}
      <details open={plans.length > 0} className="group rounded-md border border-border/60 bg-muted/20">
        <summary className="flex cursor-pointer list-none items-center gap-1.5 px-2.5 py-1.5 text-[11px] font-medium text-foreground hover:bg-muted/40 [&::-webkit-details-marker]:hidden">
          <ChevronRightIcon className="size-3 shrink-0 text-muted-foreground transition-transform group-open:rotate-90" />
          <ShieldCheckIcon className="size-3.5 shrink-0 text-primary" />
          <span className="min-w-0 flex-1 truncate">{t("Controlled Verification & Dual-Side Verdict")}</span>
          {plans.length > 0 && (
            <Badge variant="secondary" className="h-4 px-1 text-[10px] tabular-nums">
              {plans.length}
            </Badge>
          )}
        </summary>
        <div className="space-y-2 border-t border-border/60 p-2">
          <div className="flex items-center justify-between gap-1.5">
            <span className="text-[10.5px] text-muted-foreground">{t("Verification mode")}</span>
            <Button
              size="sm"
              type="button"
              variant="outline"
              className="h-6 gap-1 px-2 text-[10px]"
              disabled={busy}
              onClick={handleToggleAuthMode}
            >
              <LockIcon className="size-3" />
              {policy?.auth_mode === "authorized_test" ? t("Authorized Test") : t("Read-Only")}
            </Button>
          </div>

          <div className="space-y-1.5">
            <Input
              value={planTitle}
              onChange={(e) => setPlanTitle(e.target.value)}
              placeholder={t("Verification plan title...")}
              className="h-7 w-full text-xs"
            />
            <div className="flex min-w-0 gap-1">
              <select
                aria-label={t("Verification mode")}
                value={planKind}
                onChange={(e) => setPlanKind(e.target.value as RevlabVerificationPlanMode)}
                className="h-7 min-w-0 flex-1 rounded-md border border-input bg-background px-2 text-[11px]"
              >
                <option value="emulate_boundary">{t("Offline boundary emulation")}</option>
                <option value="differential_readonly">{t("Differential replay (read-only)")}</option>
                <option value="controlled_field_test">{t("Controlled probe (authorized)")}</option>
              </select>
              <Button size="sm" type="button" variant="outline" className="h-7 shrink-0 px-2 text-[11px]" disabled={busy} onClick={handleCreatePlan}>
                {t("Create plan")}
              </Button>
            </div>
          </div>

          {planLoading ? (
            <div className="text-[11px] text-muted-foreground">{t("Loading verification plans...")}</div>
          ) : plans.length > 0 ? (
            <div className="space-y-1.5">
              {plans.map((p) => {
                const isControlled = (p.mode || "").startsWith("controlled_");
                const isPendingApproval = p.status === "pending_approval";
                const isTerminal = p.status === "completed" || p.status === "done" || p.status === "rejected";
                const canExecute =
                  !isTerminal &&
                  (p.status === "approved" || (p.status === "draft" && (!isControlled || !policy?.require_approval)));
                const attributionReason = typeof p.attribution?.reason === "string" ? p.attribution.reason.trim() : "";
                const resultsSummary = typeof p.results?.summary === "string" ? p.results.summary.trim() : "";
                const resultsError = typeof p.results?.error === "string" ? p.results.error.trim() : "";
                const resultsMessage = typeof p.results?.message === "string" ? p.results.message.trim() : "";
                const verdictReasonText =
                  attributionReason || p.verdict_summary?.trim() || resultsSummary || resultsError || resultsMessage;
                const primaryReasonText =
                  verdictReasonText || (p.status === "rejected" ? p.approval_note?.trim() || "" : "");
                return (
                <div key={p.id} className="space-y-1.5 rounded border border-border/60 bg-background p-2">
                  <div className="flex flex-wrap items-center justify-between gap-1">
                    <span className="min-w-0 break-words font-medium text-foreground">{p.title}</span>
                    <div className="flex shrink-0 items-center gap-1">
                      <Badge variant="outline" className="h-4 px-1 text-[10px]">
                        {planStatusLabel(p.status)}
                      </Badge>
                      {p.verdict && (
                        <Badge
                          variant={
                            p.verdict === "client-trust-flaw" || p.verdict === "stability-logic-bug"
                              ? "destructive"
                              : "secondary"
                          }
                          className="h-4 px-1 text-[10px]"
                        >
                          {verdictLabel(p.verdict)}
                        </Badge>
                      )}
                    </div>
                  </div>
                  {(primaryReasonText || p.restore_status) && (
                    <div className="break-words text-[10.5px] text-muted-foreground">
                      {primaryReasonText}
                      {p.restore_status
                        ? `${primaryReasonText ? " · " : ""}${restoreStatusLabel(p.restore_status)}`
                        : ""}
                    </div>
                  )}
                  {(isPendingApproval || canExecute) && (
                    <div className="flex flex-wrap items-center gap-1.5 pt-0.5">
                      {isPendingApproval && (
                        <>
                          <Input
                            value={approvalNote}
                            onChange={(e) => setApprovalNote(e.target.value)}
                            placeholder={t("Approval note...")}
                            className="h-6 min-w-0 flex-1 text-[10px]"
                          />
                          <Button
                            size="sm"
                            type="button"
                            variant="outline"
                            className="h-6 shrink-0 gap-1 px-2 text-[10px]"
                            disabled={busy}
                            onClick={() => handleApprovePlan(p.id)}
                          >
                            <CheckCircle2Icon className="size-3" />
                            {t("Approve")}
                          </Button>
                          <Button
                            size="sm"
                            type="button"
                            variant="ghost"
                            className="h-6 shrink-0 px-2 text-[10px] text-destructive hover:bg-destructive/10 hover:text-destructive"
                            disabled={busy}
                            onClick={() => handleRejectPlan(p.id)}
                          >
                            {t("Reject")}
                          </Button>
                        </>
                      )}
                      {canExecute && (() => {
                        const group = resolveVerificationGroup(p.mode);
                        return (
                          <div className="w-full space-y-1.5 border-t border-border/50 pt-1.5">
                            {group === "offline_boundary" && (
                              <div className="grid grid-cols-2 gap-1.5 text-[10px]">
                                <Input
                                  value={trialInputHex}
                                  onChange={(e) => setTrialInputHex(e.target.value)}
                                  placeholder={t("Input hex (e.g. deadbeef00)")}
                                  className="h-6 font-mono text-[10px]"
                                />
                                <Input
                                  value={trialArch}
                                  onChange={(e) => setTrialArch(e.target.value)}
                                  placeholder={t("Arch (arm64 / x86_64)")}
                                  className="h-6 font-mono text-[10px]"
                                />
                                <Input
                                  value={trialExpectedOutput}
                                  onChange={(e) => setTrialExpectedOutput(e.target.value)}
                                  placeholder={t("Expected output / return value")}
                                  className="col-span-2 h-6 text-[10px]"
                                />
                              </div>
                            )}
                            {group === "differential_replay" && (
                              <div className="grid grid-cols-2 gap-1.5 text-[10px]">
                                <Input
                                  value={trialBaselineObs}
                                  onChange={(e) => setTrialBaselineObs(e.target.value)}
                                  placeholder={t("Baseline outcome...")}
                                  className="h-6 text-[10px]"
                                />
                                <Input
                                  value={trialMutatedObs}
                                  onChange={(e) => setTrialMutatedObs(e.target.value)}
                                  placeholder={t("Mutated outcome...")}
                                  className="h-6 text-[10px]"
                                />
                              </div>
                            )}
                            {group === "controlled_probe" && (
                              <div className="grid grid-cols-2 gap-1.5 text-[10px]">
                                <Input
                                  value={trialServerStatus}
                                  onChange={(e) => setTrialServerStatus(e.target.value)}
                                  placeholder={t("RPC / HTTP status (e.g. 403 / 200)")}
                                  className="h-6 text-[10px]"
                                />
                                <Input
                                  value={trialNotes}
                                  onChange={(e) => setTrialNotes(e.target.value)}
                                  placeholder={t("Observation notes...")}
                                  className="h-6 text-[10px]"
                                />
                              </div>
                            )}
                            {group !== "controlled_probe" && (
                              <Input
                                value={trialNotes}
                                onChange={(e) => setTrialNotes(e.target.value)}
                                placeholder={t("Observation notes...")}
                                className="h-6 text-[10px]"
                              />
                            )}
                            <div className="flex flex-wrap gap-x-2 gap-y-1 text-[10px] text-muted-foreground">
                              <label className="flex items-center gap-1">
                                <input
                                  type="checkbox"
                                  checked={trialStackMatched}
                                  onChange={(e) => setTrialStackMatched(e.target.checked)}
                                />
                                {t("Stack matched (R11)")}
                              </label>
                              {group === "controlled_probe" && (
                                <label className="flex items-center gap-1">
                                  <input
                                    type="checkbox"
                                    checked={trialServerRejected}
                                    onChange={(e) => setTrialServerRejected(e.target.checked)}
                                  />
                                  {t("Server rejected")}
                                </label>
                              )}
                              <label className="flex items-center gap-1">
                                <input
                                  type="checkbox"
                                  checked={trialCrashDetected}
                                  onChange={(e) => setTrialCrashDetected(e.target.checked)}
                                />
                                {t("Crash")}
                              </label>
                              <label className="flex items-center gap-1">
                                <input
                                  type="checkbox"
                                  checked={trialProtectionTriggered}
                                  onChange={(e) => setTrialProtectionTriggered(e.target.checked)}
                                />
                                {t("Protection")}
                              </label>
                              {group === "controlled_probe" && (
                                <label className="flex items-center gap-1">
                                  <input
                                    type="checkbox"
                                    checked={trialRestoredOk}
                                    onChange={(e) => setTrialRestoredOk(e.target.checked)}
                                  />
                                  {t("Restored OK")}
                                </label>
                              )}
                            </div>
                            <div className="flex flex-wrap gap-1">
                              <Button
                                size="sm"
                                type="button"
                                className="h-6 gap-1 px-2 text-[10px]"
                                disabled={busy}
                                onClick={() => handleRunCustomTrial(p)}
                              >
                                <PlayIcon className="size-3" />
                                {t("Record & Evaluate Trial")}
                              </Button>
                              {group === "controlled_probe" && (
                                <>
                                  <Button
                                    size="sm"
                                    type="button"
                                    variant="outline"
                                    className="h-6 px-2 text-[10px]"
                                    disabled={busy}
                                    onClick={() => handleRunPlan(p, true)}
                                  >
                                    {t("Eval: Server rejected")}
                                  </Button>
                                  <Button
                                    size="sm"
                                    type="button"
                                    variant="destructive"
                                    className="h-6 gap-1 px-2 text-[10px]"
                                    disabled={busy}
                                    onClick={() => handleRunPlan(p, false)}
                                  >
                                    <ShieldAlertIcon className="size-3" />
                                    {t("Eval: Server accepted")}
                                  </Button>
                                </>
                              )}
                            </div>
                          </div>
                        );
                      })()}
                    </div>
                  )}
                </div>
                );
              })}
            </div>
          ) : (
            <div className="text-[11px] text-muted-foreground">
              {t("No verification plans yet for this node.")}
            </div>
          )}
        </div>
      </details>
    </div>
  );
}
