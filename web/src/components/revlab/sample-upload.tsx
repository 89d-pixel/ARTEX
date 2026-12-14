"use client";

import * as React from "react";

import {
  CheckCircle2Icon,
  CpuIcon,
  FileArchiveIcon,
  FileCode2Icon,
  Loader2Icon,
  ShieldAlertIcon,
  SmartphoneIcon,
  UploadCloudIcon,
  XIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { t } from "@/i18n";
import { cn } from "@/lib/utils";

import { uploadSample } from "./api";
import type { RevlabPlatform, RevlabTarget, RevlabTargetKind } from "./types";

interface SampleUploadProps {
  taskId?: string;
  onUploaded?: (target: RevlabTarget) => void;
  compact?: boolean;
  className?: string;
}

interface DetectedFormat {
  ext: string;
  kind: RevlabTargetKind;
  platform: RevlabPlatform;
  label: string;
  hostHint: string;
  badgeClass: string;
}

const SUPPORTED_EXTENSIONS = [
  ".apk",
  ".aab",
  ".dex",
  ".ipa",
  ".so",
  ".dylib",
  ".exe",
  ".dll",
  ".sys",
  ".elf",
  ".macho",
];

function detectFormat(filename: string): DetectedFormat | null {
  const lower = filename.trim().toLowerCase();
  if (lower.endsWith(".apk")) {
    return {
      ext: ".apk",
      kind: "apk",
      platform: "android",
      label: "Android APK",
      hostHint: "macOS MuMu / Windows LDPlayer / revlab-static",
      badgeClass: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300",
    };
  }
  if (lower.endsWith(".aab")) {
    return {
      ext: ".aab",
      kind: "aab",
      platform: "android",
      label: "Android App Bundle",
      hostHint: "revlab-static + JADX / Apktool",
      badgeClass: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-300",
    };
  }
  if (lower.endsWith(".dex")) {
    return {
      ext: ".dex",
      kind: "dex",
      platform: "android",
      label: "Dalvik DEX",
      hostHint: "JADX / Androguard / Simplify",
      badgeClass: "bg-lime-500/15 text-lime-700 dark:text-lime-300",
    };
  }
  if (lower.endsWith(".ipa")) {
    return {
      ext: ".ipa",
      kind: "ipa",
      platform: "ios",
      label: "iOS IPA",
      hostHint: "macOS hostd (IDA Pro / LLDB / ipsw / dsdump)",
      badgeClass: "bg-cyan-500/15 text-cyan-700 dark:text-cyan-300",
    };
  }
  if (lower.endsWith(".so")) {
    return {
      ext: ".so",
      kind: "shared_object",
      platform: "native",
      label: "ELF Shared Object (.so)",
      hostHint: "IDA Pro / Ghidra / Unidbg / Unicorn",
      badgeClass: "bg-indigo-500/15 text-indigo-700 dark:text-indigo-300",
    };
  }
  if (lower.endsWith(".dylib") || lower.endsWith(".macho")) {
    return {
      ext: lower.endsWith(".dylib") ? ".dylib" : ".macho",
      kind: lower.endsWith(".dylib") ? "dylib" : "macho",
      platform: "macos",
      label: "Apple Mach-O / Dylib",
      hostHint: "macOS hostd (IDA Pro / Hopper / otool / LLDB)",
      badgeClass: "bg-slate-500/15 text-slate-700 dark:text-slate-300",
    };
  }
  if (lower.endsWith(".exe") || lower.endsWith(".sys")) {
    return {
      ext: lower.endsWith(".sys") ? ".sys" : ".exe",
      kind: "pe",
      platform: "windows",
      label: lower.endsWith(".sys") ? "Windows Driver (.sys)" : "Windows PE (.exe)",
      hostHint: "Windows hostd (IDA Pro / x64dbg / WinDbg / NoVmp)",
      badgeClass: "bg-sky-500/15 text-sky-700 dark:text-sky-300",
    };
  }
  if (lower.endsWith(".dll")) {
    return {
      ext: ".dll",
      kind: "dll",
      platform: "windows",
      label: "Windows DLL",
      hostHint: "Windows hostd (IDA Pro / x64dbg / de4dot)",
      badgeClass: "bg-sky-500/15 text-sky-700 dark:text-sky-300",
    };
  }
  if (lower.endsWith(".elf")) {
    return {
      ext: ".elf",
      kind: "elf",
      platform: "linux",
      label: "Linux ELF Binary",
      hostHint: "IDA Pro / Ghidra / radare2 / Qiling",
      badgeClass: "bg-amber-500/15 text-amber-700 dark:text-amber-300",
    };
  }
  return null;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function SampleUpload({ taskId, onUploaded, compact = false, className }: SampleUploadProps) {
  const inputRef = React.useRef<HTMLInputElement>(null);
  const [dragging, setDragging] = React.useState(false);
  const [file, setFile] = React.useState<File | null>(null);
  const [label, setLabel] = React.useState("");
  const [notes, setNotes] = React.useState("");
  const [uploading, setUploading] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [lastTarget, setLastTarget] = React.useState<RevlabTarget | null>(null);

  const detected = file ? detectFormat(file.name) : null;

  const pickFile = (next: File | null) => {
    setError(null);
    setLastTarget(null);
    setFile(next);
    if (next) {
      setLabel(next.name.replace(/\.[^.]+$/, ""));
    } else {
      setLabel("");
      setNotes("");
    }
  };

  const onDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setDragging(false);
    const dropped = e.dataTransfer.files?.[0];
    if (dropped) pickFile(dropped);
  };

  const handleUpload = async () => {
    if (!file) return;
    setUploading(true);
    setError(null);
    try {
      const target = await uploadSample(file, taskId, {
        label: label.trim() || file.name,
        notes: notes.trim() || undefined,
      });
      setLastTarget(target);
      setFile(null);
      setLabel("");
      setNotes("");
      onUploaded?.(target);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setUploading(false);
    }
  };

  return (
    <div className={cn("flex flex-col gap-2.5", className)}>
      <input
        ref={inputRef}
        type="file"
        accept={SUPPORTED_EXTENSIONS.join(",")}
        className="hidden"
        onChange={(e) => {
          const picked = e.target.files?.[0] ?? null;
          pickFile(picked);
          e.target.value = "";
        }}
      />

      {!file ? (
        // biome-ignore lint/a11y/useSemanticElements: the drop zone lays out block children, which a <button> may not contain
        <div
          role="button"
          tabIndex={0}
          onClick={() => inputRef.current?.click()}
          onKeyDown={(e) => {
            if (e.key === "Enter" || e.key === " ") {
              e.preventDefault();
              inputRef.current?.click();
            }
          }}
          onDragOver={(e) => {
            e.preventDefault();
            setDragging(true);
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={onDrop}
          className={cn(
            "group flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed transition-colors",
            compact ? "gap-1.5 px-4 py-4" : "gap-2.5 px-6 py-7",
            dragging
              ? "border-primary bg-primary/5"
              : "border-border bg-muted/20 hover:border-primary/50 hover:bg-muted/40",
          )}
        >
          <div className="flex items-center gap-2 text-muted-foreground group-hover:text-foreground">
            <UploadCloudIcon className={cn(compact ? "size-5" : "size-7")} />
            <span className={cn("font-medium", compact ? "text-xs" : "text-sm")}>
              {taskId
                ? t("Drop binary sample to attach to Task #{id}", { id: taskId })
                : t("Drop binary sample to start a RevLab analysis target")}
            </span>
          </div>
          <div className="flex flex-wrap items-center justify-center gap-1">
            {[".apk", ".aab", ".dex", ".ipa", ".so", ".dylib", ".exe", ".dll", ".sys"].map((ext) => (
              <span
                key={ext}
                className="rounded border bg-background/80 px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground"
              >
                {ext}
              </span>
            ))}
          </div>
          {!compact && (
            <p className="text-[11px] text-muted-foreground">
              {t(
                "Tentatively identifies format from file features; full static triage verification and SHA-256 indexing run after intake.",
              )}
            </p>
          )}
        </div>
      ) : (
        <div className="rounded-xl border bg-card p-3.5 shadow-xs">
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div className="flex min-w-0 items-center gap-2.5">
              <div className="flex size-9 shrink-0 items-center justify-center rounded-lg bg-muted">
                {detected?.platform === "android" || detected?.platform === "ios" ? (
                  <SmartphoneIcon className="size-4 text-foreground" />
                ) : detected ? (
                  <CpuIcon className="size-4 text-foreground" />
                ) : (
                  <FileArchiveIcon className="size-4 text-muted-foreground" />
                )}
              </div>
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="truncate font-mono text-xs font-semibold">{file.name}</span>
                  <span className="font-mono text-[11px] text-muted-foreground">{formatBytes(file.size)}</span>
                  {detected ? (
                    <Badge className={cn("h-5 text-[10px]", detected.badgeClass)}>
                      {t("Tentative: {format}", { format: detected.label })}
                    </Badge>
                  ) : (
                    <Badge variant="outline" className="h-5 gap-1 text-[10px] text-amber-600 dark:text-amber-400">
                      <ShieldAlertIcon className="size-2.5" />
                      {t("Unknown extension — static triage will verify magic bytes after intake")}
                    </Badge>
                  )}
                </div>
                {detected && (
                  <p className="mt-0.5 text-[11px] text-muted-foreground">
                    {t("Tentatively identified from file features; static triage will verify after intake")} ·{" "}
                    <span className="font-mono text-foreground">{detected.hostHint}</span>
                  </p>
                )}
              </div>
            </div>
            <Button
              size="icon-xs"
              variant="ghost"
              disabled={uploading}
              onClick={() => pickFile(null)}
              title={t("Cancel")}
            >
              <XIcon className="size-3.5" />
            </Button>
          </div>

          <div className="mt-3 grid grid-cols-1 gap-2 sm:grid-cols-2">
            <Input
              className="h-8 text-xs"
              value={label}
              disabled={uploading}
              placeholder={t("Target label (package name / bundle id / filename)")}
              onChange={(e) => setLabel(e.target.value)}
            />
            <Input
              className="h-8 text-xs"
              value={notes}
              disabled={uploading}
              placeholder={t("Optional analysis notes (e.g. bypass VIP check, trace signing)")}
              onChange={(e) => setNotes(e.target.value)}
            />
          </div>

          <div className="mt-3 flex items-center justify-between gap-2">
            <span className="inline-flex items-center gap-1 text-[11px] text-muted-foreground">
              <FileCode2Icon className="size-3" />
              {taskId
                ? t("Will bind to Task #{id} & native assets(type='app')", { id: taskId })
                : t("Creates standalone RevLab analysis target")}
            </span>
            <Button size="sm" disabled={uploading} onClick={() => void handleUpload()}>
              {uploading ? <Loader2Icon className="size-3.5 animate-spin" /> : <UploadCloudIcon className="size-3.5" />}
              {uploading ? t("Uploading…") : t("Upload & Triage")}
            </Button>
          </div>
        </div>
      )}

      {error && (
        <div className="rounded-lg border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive">
          {error}
        </div>
      )}

      {lastTarget && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-700 dark:text-emerald-300">
          <div className="flex items-center gap-2">
            <CheckCircle2Icon className="size-4 shrink-0" />
            <span>{t("Uploaded {label}", { label: lastTarget.label || lastTarget.filename || lastTarget.id })}</span>
            <Badge variant="outline" className="h-4 border-emerald-500/40 font-mono text-[10px]">
              {lastTarget.platform} / {lastTarget.kind}
            </Badge>
            {lastTarget.sha256 && (
              <span className="font-mono text-[10px] opacity-80">sha256:{lastTarget.sha256.slice(0, 12)}</span>
            )}
          </div>
          <Button size="xs" variant="ghost" onClick={() => setLastTarget(null)}>
            {t("Dismiss")}
          </Button>
        </div>
      )}
    </div>
  );
}
