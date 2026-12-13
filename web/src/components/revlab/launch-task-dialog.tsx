"use client";

import * as React from "react";

import Link from "next/link";
import { useRouter } from "next/navigation";

import {
  BinaryIcon,
  CheckCircle2Icon,
  ExternalLinkIcon,
  Loader2Icon,
  NetworkIcon,
  PencilLineIcon,
  ShieldAlertIcon,
  SmartphoneIcon,
  SparklesIcon,
  WaypointsIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import type { Task } from "@/lib/types";
import { cn } from "@/lib/utils";

import { launchProjectTask, sampleRelPath } from "./api";
import { adbSerial, deviceKey, kindMeta, present, targetLabel } from "./device-meta";
import type { CallGraphFeatureFlow, CallGraphNode, RevlabDevice, RevlabResearchLine, RevlabTarget } from "./types";

// One dialog to hand a sample to an AI agent as a normal ARTEX task. Reused by
// the call graph, the sample sheet, the device APK picker and the Device Center,
// so the five scenario templates and the context block stay identical everywhere.

export type LaunchTemplateId = "full_mapping" | "protocol_crypto" | "native_deep" | "security_audit" | "custom";

/** Everything a caller may know about what the operator wants analysed. */
export interface LaunchTaskRequest {
  target?: RevlabTarget | null;
  /** Used when only the id is known (e.g. a call graph fed by `data`). */
  targetId?: string;
  /** deviceKey() of the device to preselect. */
  deviceKey?: string;
  devices?: RevlabDevice[];
  focusNode?: CallGraphNode | null;
  focusFlow?: CallGraphFeatureFlow | null;
  researchGoal?: string;
  researchLine?: RevlabResearchLine | null;
  template?: LaunchTemplateId;
}

// Components that may unmount right after asking (the APK picker lives in a sheet
// that closes once the pull finishes) hand the request to the page through a
// window event. A page that renders its own dialog cancels the event; otherwise
// the caller falls back to a local dialog.
const LAUNCH_EVENT = "revlab:launch-task";

/** Returns true when a page-level LaunchTaskDialog took the request. */
export function requestLaunchTask(req: LaunchTaskRequest): boolean {
  if (typeof window === "undefined") return false;
  const ev = new CustomEvent<LaunchTaskRequest>(LAUNCH_EVENT, { detail: req, cancelable: true });
  return !window.dispatchEvent(ev);
}

/** Page-level receiver for requestLaunchTask(); the handler opens the page's dialog. */
export function useLaunchTaskRequests(handler: (req: LaunchTaskRequest) => void) {
  const ref = React.useRef(handler);
  ref.current = handler;
  React.useEffect(() => {
    const onRequest = (e: Event) => {
      e.preventDefault();
      ref.current((e as CustomEvent<LaunchTaskRequest>).detail ?? {});
    };
    window.addEventListener(LAUNCH_EVENT, onRequest);
    return () => window.removeEventListener(LAUNCH_EVENT, onRequest);
  }, []);
}

interface TemplateMeta {
  id: LaunchTemplateId;
  title: string;
  blurb: string;
  icon: React.ComponentType<{ className?: string }>;
  accent: string;
  /** Scenario-specific instructions; the shared context block is prepended. */
  description: string;
  goal: string;
}

function templates(): TemplateMeta[] {
  return [
    {
      id: "full_mapping",
      title: t("Full feature & behavior mapping"),
      blurb: t("Every core feature chain, cross-layer call and system behavior, written into the call graph."),
      icon: WaypointsIcon,
      accent: "text-indigo-600 dark:text-indigo-400 bg-indigo-500/10",
      description: t(
        "Map every core feature chain of this sample end to end: entry points (Activities, services, receivers, exported components, URL schemes), app business logic, JNI / reflection / IPC bridges, native cores and the system behaviors they reach (memory, process, hooks, network, crypto, storage, device privacy, rendering, kernel / driver). Keep writing nodes, edges and feature flows into the RevLab call graph with revlab_callgraph_upsert, filling semantic_name, summary, layer, behavior and static_evidence for each node.",
      ),
      goal: t(
        "The RevLab call graph holds one feature flow per core feature, each running from its entry to its system-behavior sink with ordered steps, and every sink node carries static or runtime evidence.",
      ),
    },
    {
      id: "protocol_crypto",
      title: t("Network protocol & crypto/signature recovery"),
      blurb: t(
        "Find where requests are built, recover signing / encryption and key sources, tie them to :8788 traffic.",
      ),
      icon: NetworkIcon,
      accent: "text-sky-600 dark:text-sky-400 bg-sky-500/10",
      description: t(
        "Locate where requests are assembled and sent, recover the signing and encryption algorithms (parameters, key and IV sources, nonce / timestamp rules) and correlate each one with requests captured by the :8788 proxy. Hook the functions with Frida / Unidbg to record plaintext inputs and outputs, and write the call chain from the UI action to the network sink into the call graph.",
      ),
      goal: t(
        "A runnable reimplementation (Python) of the signing / encryption that reproduces captured :8788 requests, plus a call-graph flow from the triggering action to the network sink.",
      ),
    },
    {
      id: "native_deep",
      title: t("Native binary / .so deep dive"),
      blurb: t("IDA / Ghidra + Unicorn emulation + deobfuscation to recover core algorithms and offsets."),
      icon: BinaryIcon,
      accent: "text-rose-600 dark:text-rose-400 bg-rose-500/10",
      description: t(
        "Deep-dive into the native binaries (.so / Mach-O / ELF / PE): load them in IDA Pro / Ghidra, find JNI_OnLoad and RegisterNatives, undo OLLVM / VMP style obfuscation, emulate key functions with Unicorn / Unidbg and annotate the core algorithms with their offsets.",
      ),
      goal: t(
        "Each core native function is listed with module!offset, recovered pseudocode or algorithm description and emulation-verified input / output, and recorded as a native-layer node with static_evidence in the call graph.",
      ),
    },
    {
      id: "security_audit",
      title: t("Security compliance & covert behavior audit"),
      blurb: t("OWASP MASTG / MASVS: risky permissions, privacy collection, injection / hooks, exfiltration."),
      icon: ShieldAlertIcon,
      accent: "text-amber-600 dark:text-amber-400 bg-amber-500/10",
      description: t(
        "Audit the sample against OWASP MASVS / MASTG: dangerous permissions, privacy data collection (device identifiers, location, contacts, clipboard), dynamic code loading, injection / hooking / anti-debugging, root or jailbreak detection, insecure storage and data exfiltration endpoints. Confirm suspicious behaviors on the device and correlate them with :8788 traffic.",
      ),
      goal: t(
        "Each risky behavior is reported with its MASVS control, severity, the entry-to-sink chain in the call graph and concrete evidence (code location, captured traffic or runtime trace).",
      ),
    },
    {
      id: "custom",
      title: t("Custom analysis goal"),
      blurb: t("Start from the sample context and write your own objective."),
      icon: PencilLineIcon,
      accent: "text-neutral-600 dark:text-neutral-300 bg-neutral-500/10",
      description: "",
      goal: "",
    },
  ];
}

interface LaunchTaskDialogProps extends LaunchTaskRequest {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** Only explicit project launches are linked. */
  onCreated?: (task: Task, info: { bound: boolean; targetId?: string }) => void;
}

function targetKindLabel(kind: RevlabTarget["kind"] | string): string {
  switch (String(kind ?? "").toLowerCase()) {
    case "apk":
      return t("Android APK");
    case "aab":
      return t("Android App Bundle (AAB)");
    case "dex":
      return t("DEX Bytecode");
    case "ipa":
      return t("iOS IPA");
    case "macho":
      return t("Mach-O Binary");
    case "dylib":
      return t("Dynamic Library (dylib)");
    case "elf":
    case "so":
    case "shared_object":
      return t("Native SO / ELF");
    case "pe":
      return t("Windows PE Executable");
    case "dll":
      return t("Windows DLL Library");
    case "unity_il2cpp":
      return t("Unity IL2CPP Binary");
    case "flutter_aot":
      return t("Flutter AOT Snapshot");
    default:
      return String(kind ?? "?").toUpperCase();
  }
}

function contextBlock(opts: {
  target?: RevlabTarget | null;
  targetId?: string;
  device?: RevlabDevice;
  focusNode?: CallGraphNode | null;
  focusFlow?: CallGraphFeatureFlow | null;
  researchGoal?: string;
  researchLine?: RevlabResearchLine | null;
}): string {
  const { target, device, focusNode, focusFlow, researchGoal, researchLine } = opts;
  const id = target?.id ?? opts.targetId;
  const lines: string[] = [t("[RevLab sample]")];
  if (target) {
    lines.push(
      t("Sample: {name} ({kind} / {platform})", {
        name: targetLabel(target),
        kind: targetKindLabel(target.kind),
        platform: target.platform,
      }),
    );
  }
  if (id) lines.push(`target_id: ${id}`);
  const rel = target ? sampleRelPath(target) : undefined;
  if (rel) lines.push(t("Workspace path: {path}", { path: rel }));
  if (target?.sha256) lines.push(`SHA-256: ${target.sha256}`);
  if (target?.is_packed) lines.push(t("Packer: {packer}", { packer: target.packer || t("unknown") }));
  if (device) {
    lines.push(
      t("Device: {name} ({kind}, host {host}, serial {serial})", {
        name: device.name,
        kind: kindMeta(device.kind).label,
        host: present(device.host_name) ?? device.host_id ?? "?",
        serial: adbSerial(device),
      }),
    );
  }
  if (focusFlow)
    lines.push(t("Focus feature flow: {title} (flow_id {id})", { title: focusFlow.title, id: focusFlow.id }));
  if (focusNode) {
    lines.push(
      t("Focus method: {name} ({symbol}, node_id {id})", {
        name: focusNode.semantic_name || focusNode.label,
        symbol: focusNode.symbol || focusNode.label,
        id: focusNode.id,
      }),
    );
  }
  const goalText = (researchGoal ?? target?.research_goal ?? "").trim();
  if (goalText) {
    lines.push(`研究目标: ${goalText}`);
  }
  if (researchLine) {
    lines.push(`研究线: ${researchLine.title}${researchLine.summary ? ` (${researchLine.summary})` : ""}`);
    const recent = researchLine.entries.slice(-8);
    if (recent.length > 0) {
      lines.push("已有研究记录与证据:");
      for (const item of recent) {
        const head = item.title || item.body.slice(0, 80);
        const src = item.source ? ` [证据: ${item.source.replace(/\s+/g, ", ")}]` : "";
        lines.push(`- [${item.kind}] ${head}${src}`);
      }
    }
  }
  return lines.join("\n");
}

export function LaunchTaskDialog({
  open,
  onOpenChange,
  target,
  targetId,
  deviceKey: initialDeviceKey,
  devices = [],
  focusNode,
  focusFlow,
  researchGoal,
  researchLine,
  template: initialTemplate,
  onCreated,
}: LaunchTaskDialogProps) {
  const router = useRouter();
  const tpls = React.useMemo(templates, []);
  const onlineDevices = React.useMemo(() => devices.filter((d) => d.online), [devices]);
  const [templateId, setTemplateId] = React.useState<LaunchTemplateId>(initialTemplate ?? "full_mapping");
  const [selectedDeviceKey, setSelectedDeviceKey] = React.useState<string>("none");
  const [name, setName] = React.useState("");
  const [description, setDescription] = React.useState("");
  const [goal, setGoal] = React.useState("");
  const [submitting, setSubmitting] = React.useState(false);
  const [created, setCreated] = React.useState<Task | null>(null);
  const uid = React.useId();

  const device = onlineDevices.find((d) => deviceKey(d) === selectedDeviceKey);
  const sampleName = target ? targetLabel(target) : (targetId ?? t("unbound sample"));

  const fill = React.useCallback(
    (id: LaunchTemplateId, dev: RevlabDevice | undefined) => {
      const tpl = tpls.find((x) => x.id === id) ?? tpls[0];
      const ctx = contextBlock({ target, targetId, device: dev, focusNode, focusFlow, researchGoal, researchLine });
      setTemplateId(tpl.id);
      const scenarioLabel = researchLine ? researchLine.title : tpl.title;
      setName(t("RevLab · {scenario} · {sample}", { scenario: scenarioLabel, sample: sampleName }));
      setDescription(tpl.description ? `${ctx}\n\n${tpl.description}` : `${ctx}\n\n`);
      const targetRef = target ? (sampleRelPath(target) ?? target.id) : targetId;
      const goalPrefix = targetRef ? `[targetless] (${targetRef}) ` : "[targetless] ";
      const customGoal = (researchGoal ?? target?.research_goal ?? "").trim();
      const bodyGoal = tpl.goal || customGoal;
      setGoal(bodyGoal ? `${goalPrefix}${bodyGoal}` : goalPrefix);
    },
    [tpls, target, targetId, focusNode, focusFlow, researchGoal, researchLine, sampleName],
  );

  // Every open starts from a fresh template fill; edits from a previous open are stale context.
  // biome-ignore lint/correctness/useExhaustiveDependencies: only (re)opening resets the form
  React.useEffect(() => {
    if (!open) return;
    const preferred =
      onlineDevices.find((d) => deviceKey(d) === initialDeviceKey) ??
      onlineDevices.find((d) => d.platform === target?.platform) ??
      onlineDevices[0];
    const key = preferred ? deviceKey(preferred) : "none";
    setSelectedDeviceKey(key);
    setCreated(null);
    setSubmitting(false);
    fill(initialTemplate ?? "full_mapping", preferred);
  }, [open]);

  // Switching device rewrites the context block only if the operator has not edited it.
  const changeDevice = (key: string) => {
    setSelectedDeviceKey(key);
    const next = onlineDevices.find((d) => deviceKey(d) === key);
    const oldCtx = contextBlock({ target, targetId, device, focusNode, focusFlow, researchGoal, researchLine });
    if (description.startsWith(oldCtx)) {
      const newCtx = contextBlock({ target, targetId, device: next, focusNode, focusFlow, researchGoal, researchLine });
      setDescription(newCtx + description.slice(oldCtx.length));
    }
  };

  const detailHref = (task: Task) => `/function/tasks/detail?id=${encodeURIComponent(task.id)}`;

  const submit = async () => {
    if (!description.trim() || !goal.trim()) {
      toast.error(t("Please fill in the description and goal"));
      return;
    }
    setSubmitting(true);
    try {
      const trimmedGoal = goal.trim();
      // ARTEX's goal gate requires either a URL/host/IP/abs-path or [targetless]
      // for local binary/mobile reverse-engineering tasks.
      const finalGoal = /\[targetless\]/i.test(trimmedGoal) ? trimmedGoal : `[targetless] ${trimmedGoal}`;
      const projectId = target?.id ?? targetId;
      // A linked request must never produce an unbound fallback task.
      const res = await launchProjectTask(projectId, {
        name,
        description,
        goal: finalGoal,
        device_id: device?.id,
        host_id: device?.host_id,
      });
      const task = res.task;
      setCreated(task);
      onCreated?.(task, { bound: res.bound, targetId: projectId });
      toast.success(t("AI reverse-engineering task created"), {
        description: res.workspace_rel_path
          ? t("{name} · sample copied to {path}", { name, path: res.workspace_rel_path })
          : name,
        action: { label: t("Open task"), onClick: () => router.push(detailHref(task)) },
      });
    } catch (e) {
      toast.error(t("Create failed: {error}", { error: e instanceof Error ? e.message : String(e) }));
    } finally {
      setSubmitting(false);
    }
  };

  const rel = target ? sampleRelPath(target) : undefined;

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="flex max-h-[90dvh] flex-col overflow-hidden sm:max-w-3xl">
        <DialogHeader className="shrink-0">
          <DialogTitle className="flex items-center gap-2">
            <SparklesIcon className="size-4 text-indigo-500" />
            {t("Launch AI reverse-engineering task")}
          </DialogTitle>
          <DialogDescription>
            {t(
              "Pick a scenario, adjust the wording, and an ARTEX agent will run it with the RevLab toolchain, writing results back into the call graph.",
            )}
          </DialogDescription>
        </DialogHeader>

        {created ? (
          <div className="flex flex-col items-center gap-3 py-8 text-center">
            <CheckCircle2Icon className="size-10 text-emerald-500" />
            <div className="font-semibold text-base">{t("Task created")}</div>
            <p className="max-w-md text-muted-foreground text-sm">
              {t("The agent is picking it up. Progress, findings and call-graph updates show up on the task page.")}
            </p>
            <code className="rounded bg-muted px-2 py-0.5 font-mono text-xs">#{created.id}</code>
            <div className="flex gap-2">
              <Button variant="outline" onClick={() => onOpenChange(false)}>
                {t("Stay here")}
              </Button>
              <Button asChild>
                <Link href={detailHref(created)}>
                  <ExternalLinkIcon />
                  {t("Open task details")}
                </Link>
              </Button>
            </div>
          </div>
        ) : (
          <div className="flex min-h-0 min-w-0 flex-1 flex-col gap-4 overflow-y-auto pr-1">
            {/* Context */}
            <div className="grid gap-x-4 gap-y-1.5 rounded-xl border bg-muted/30 p-3 text-xs sm:grid-cols-[auto_minmax(0,1fr)]">
              <span className="text-muted-foreground">{t("Sample")}</span>
              <span className="flex min-w-0 flex-wrap items-center gap-1.5">
                <span className="truncate font-medium">{sampleName}</span>
                {target && (
                  <>
                    <Badge variant="outline" className="h-4 px-1.5 text-[10px]">
                      {targetKindLabel(target.kind)}
                    </Badge>
                    <Badge variant="secondary" className="h-4 px-1 font-mono text-[10px]">
                      {target.platform}
                    </Badge>
                  </>
                )}
              </span>
              <span className="text-muted-foreground">target_id</span>
              <span className="truncate font-mono">{target?.id ?? targetId ?? "—"}</span>
              <span className="text-muted-foreground">rel_path</span>
              <span className="truncate font-mono">{rel ?? "—"}</span>
              {(focusFlow || focusNode) && (
                <>
                  <span className="text-muted-foreground">{t("Focus")}</span>
                  <span className="truncate">
                    {focusFlow ? focusFlow.title : (focusNode?.semantic_name ?? focusNode?.label)}
                  </span>
                </>
              )}
              <span className="self-center text-muted-foreground">{t("Device")}</span>
              <Select value={selectedDeviceKey} onValueChange={(v) => v && changeDevice(v)}>
                <SelectTrigger className="h-7 w-full text-xs sm:w-72">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="none" className="text-xs">
                    {t("No device (static analysis only)")}
                  </SelectItem>
                  {onlineDevices.map((d) => (
                    <SelectItem key={deviceKey(d)} value={deviceKey(d)} className="text-xs">
                      <SmartphoneIcon className="size-3" />
                      <span className="truncate">{d.name}</span>
                      <span className="ml-1 text-muted-foreground">
                        {kindMeta(d.kind).label} · {present(d.host_name) ?? d.host_id}
                      </span>
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>

            {/* Templates */}
            <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
              {tpls.map((tpl) => {
                const Icon = tpl.icon;
                const active = tpl.id === templateId;
                return (
                  <button
                    key={tpl.id}
                    type="button"
                    aria-pressed={active}
                    onClick={() => fill(tpl.id, device)}
                    className={cn(
                      "flex items-start gap-2.5 rounded-xl border p-2.5 text-left transition-all",
                      active
                        ? "border-indigo-500/60 bg-indigo-500/5 ring-2 ring-indigo-500/20"
                        : "hover:border-foreground/20 hover:bg-muted/40",
                    )}
                  >
                    <span className={cn("mt-0.5 rounded-lg p-1.5", tpl.accent)}>
                      <Icon className="size-4" />
                    </span>
                    <span className="min-w-0">
                      <span className="block font-semibold text-[13px] leading-tight">{tpl.title}</span>
                      <span className="mt-0.5 line-clamp-2 block text-[11px] text-muted-foreground leading-snug">
                        {tpl.blurb}
                      </span>
                    </span>
                  </button>
                );
              })}
            </div>

            {/* Editable task */}
            <div className="flex flex-col gap-2.5">
              <label htmlFor={`${uid}-name`} className="flex flex-col gap-1 font-medium text-xs">
                {t("Task name")}
                <Input
                  id={`${uid}-name`}
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  className="h-8 text-xs"
                />
              </label>
              <label htmlFor={`${uid}-desc`} className="flex flex-col gap-1 font-medium text-xs">
                {t("Description")}
                <Textarea
                  id={`${uid}-desc`}
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                  rows={7}
                  className="font-mono text-[11.5px] leading-relaxed"
                  placeholder={t("What should the agent analyse, and how?")}
                />
              </label>
              <label htmlFor={`${uid}-goal`} className="flex flex-col gap-1 font-medium text-xs">
                {t("Goal")}
                <Textarea
                  id={`${uid}-goal`}
                  value={goal}
                  onChange={(e) => setGoal(e.target.value)}
                  rows={3}
                  className="text-xs leading-relaxed"
                  placeholder={t("What counts as done? e.g. a runnable signing script plus the call chain.")}
                />
              </label>
            </div>
          </div>
        )}

        {!created && (
          <DialogFooter className="shrink-0 border-t pt-3">
            <Button variant="outline" onClick={() => onOpenChange(false)} disabled={submitting}>
              {t("Cancel")}
            </Button>
            <Button onClick={() => void submit()} disabled={submitting || !description.trim() || !goal.trim()}>
              {submitting ? <Loader2Icon className="animate-spin" /> : <SparklesIcon />}
              {t("Create AI task")}
            </Button>
          </DialogFooter>
        )}
      </DialogContent>
    </Dialog>
  );
}
