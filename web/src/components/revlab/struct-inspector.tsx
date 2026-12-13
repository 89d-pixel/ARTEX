"use client";

import * as React from "react";

import {
  AlertTriangleIcon,
  BinaryIcon,
  CopyIcon,
  PlusIcon,
  RefreshCwIcon,
  SaveIcon,
  SparklesIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { copyText } from "@/lib/utils";

import { decodeTargetStruct, deleteTargetStruct, listTargetStructs, upsertTargetStruct } from "./api";
import type { RevlabStructDecodeResult, RevlabStructField, RevlabStructRecord, RevlabTarget } from "./types";

const FIELD_TYPES: RevlabStructField["type"][] = [
  "int8",
  "uint8",
  "int16",
  "uint16",
  "int32",
  "uint32",
  "int64",
  "uint64",
  "float32",
  "float64",
  "bool",
  "ptr",
  "cstring",
  "bytes",
  "protobuf",
  "tlv",
];

function defaultSizeForType(ty: RevlabStructField["type"]): number {
  switch (ty) {
    case "int8":
    case "uint8":
    case "bool":
      return 1;
    case "int16":
    case "uint16":
      return 2;
    case "int32":
    case "uint32":
    case "float32":
      return 4;
    case "int64":
    case "uint64":
    case "float64":
    case "ptr":
      return 8;
    default:
      return 16;
  }
}

export interface StructInspectorPanelProps {
  target: RevlabTarget;
  compact?: boolean;
  focusRequest?: { structId?: string; fieldOffset?: number; seq: number } | null;
  refreshVersion?: number;
}

const DEFAULT_FIELDS: RevlabStructField[] = [
  { offset: 0, name: "skill_id", type: "uint32", size: 4, endian: "little", verified: false },
  { offset: 4, name: "cooldown_sec", type: "float32", size: 4, endian: "little", verified: false },
];

function computeDecodeSnapshotKey(opts: {
  activeId: string;
  name: string;
  baseAddr: string;
  protocolHint: string;
  fields: RevlabStructField[];
  hexInput: string;
}): string {
  return JSON.stringify(opts);
}

export function StructInspectorPanel({
  target,
  compact = false,
  focusRequest = null,
  refreshVersion = 0,
}: StructInspectorPanelProps) {
  const [structs, setStructs] = React.useState<RevlabStructRecord[]>([]);
  const [activeId, setActiveId] = React.useState<string>("");
  const [name, setName] = React.useState("SkillRuntimeState");
  const [baseAddr, setBaseAddr] = React.useState("0x0");
  const [protocolHint, setProtocolHint] = React.useState("binary");
  const [fields, setFields] = React.useState<RevlabStructField[]>(DEFAULT_FIELDS);
  const [hexInput, setHexInput] = React.useState("64000000 0000a040");
  const [decoded, setDecoded] = React.useState<RevlabStructDecodeResult | null>(null);
  const [decodedSnapshotKey, setDecodedSnapshotKey] = React.useState<string>("");
  const [busy, setBusy] = React.useState(false);
  const [loadingList, setLoadingList] = React.useState(false);
  const [loadError, setLoadError] = React.useState<string | null>(null);
  const [highlightedFieldOffset, setHighlightedFieldOffset] = React.useState<number | null>(null);

  const loadSeqRef = React.useRef(0);
  const activeTargetIdRef = React.useRef(target.id);
  activeTargetIdRef.current = target.id;
  const activeIdRef = React.useRef(activeId);
  activeIdRef.current = activeId;
  const fieldsContainerRef = React.useRef<HTMLDivElement>(null);
  const handledFocusSeqRef = React.useRef<number>(0);
  const refetchedForFocusSeqRef = React.useRef<number>(0);
  const highlightTimerRef = React.useRef<ReturnType<typeof setTimeout> | null>(null);

  const currentSnapshotKey = React.useMemo(
    () => computeDecodeSnapshotKey({ activeId, name, baseAddr, protocolHint, fields, hexInput }),
    [activeId, name, baseAddr, protocolHint, fields, hexInput],
  );
  const isDecodeStale = Boolean(decoded) && decodedSnapshotKey !== currentSnapshotKey;

  const selectStruct = React.useCallback((s: RevlabStructRecord) => {
    setActiveId(s.id);
    setName(s.name);
    setBaseAddr(s.base_addr || "0x0");
    setProtocolHint(s.protocol_hint || "binary");
    setFields(s.fields.length ? s.fields : []);
    setDecoded(null);
    setDecodedSnapshotKey("");
  }, []);

  const triggerFieldHighlight = React.useCallback((offset: number) => {
    setHighlightedFieldOffset(offset);
    if (highlightTimerRef.current) clearTimeout(highlightTimerRef.current);
    highlightTimerRef.current = setTimeout(() => {
      setHighlightedFieldOffset(null);
    }, 3000);
    requestAnimationFrame(() => {
      const container = fieldsContainerRef.current;
      if (!container) return;
      const el = container.querySelector<HTMLElement>(`[data-struct-field-offset="${offset}"]`);
      el?.scrollIntoView({ behavior: "smooth", block: "center" });
    });
  }, []);

  React.useEffect(
    () => () => {
      if (highlightTimerRef.current) clearTimeout(highlightTimerRef.current);
    },
    [],
  );

  const load = React.useCallback(
    async (opts?: { selectFirstIfUnset?: boolean }) => {
      const reqSeq = ++loadSeqRef.current;
      const reqTargetId = target.id;
      setLoadingList(true);
      try {
        const list = await listTargetStructs(reqTargetId);
        if (loadSeqRef.current !== reqSeq || activeTargetIdRef.current !== reqTargetId) return;
        setStructs(list);
        setLoadError(null);
        const shouldAutoSelect = opts?.selectFirstIfUnset ?? true;
        if (shouldAutoSelect && list.length > 0 && !activeIdRef.current) {
          selectStruct(list[0]);
        }
      } catch (e) {
        if (loadSeqRef.current !== reqSeq || activeTargetIdRef.current !== reqTargetId) return;
        setLoadError(e instanceof Error ? e.message : t("Failed to load structs"));
      } finally {
        if (loadSeqRef.current === reqSeq && activeTargetIdRef.current === reqTargetId) {
          setLoadingList(false);
        }
      }
    },
    [target.id, selectStruct],
  );

  // Reset target-scoped editor state when switching target
  React.useEffect(() => {
    setStructs([]);
    setActiveId("");
    setName("SkillRuntimeState");
    setBaseAddr("0x0");
    setProtocolHint("binary");
    setFields(DEFAULT_FIELDS);
    setHexInput("64000000 0000a040");
    setDecoded(null);
    setDecodedSnapshotKey("");
    setLoadError(null);
    setHighlightedFieldOffset(null);
    void load({ selectFirstIfUnset: true });
  }, [target.id, load]);

  // Re-fetch structs when parent bumps refreshVersion (preserving editor state & last-known structs on error)
  const prevRefreshVersionRef = React.useRef(refreshVersion);
  React.useEffect(() => {
    if (prevRefreshVersionRef.current === refreshVersion) return;
    prevRefreshVersionRef.current = refreshVersion;
    void load({ selectFirstIfUnset: !activeIdRef.current });
  }, [refreshVersion, load]);

  // P0-04: Handle cross-panel focusRequest (select matching structId & highlight/scroll fieldOffset)
  React.useEffect(() => {
    if (!focusRequest || focusRequest.seq === handledFocusSeqRef.current) return;

    if (focusRequest.structId) {
      const matched = structs.find((s) => s.id === focusRequest.structId);
      if (!matched) {
        if (!loadingList && refetchedForFocusSeqRef.current !== focusRequest.seq) {
          refetchedForFocusSeqRef.current = focusRequest.seq;
          void load({ selectFirstIfUnset: false });
        }
        return;
      }
      selectStruct(matched);
      handledFocusSeqRef.current = focusRequest.seq;
      if (focusRequest.fieldOffset !== undefined) {
        triggerFieldHighlight(focusRequest.fieldOffset);
      }
      return;
    }

    handledFocusSeqRef.current = focusRequest.seq;
    if (focusRequest.fieldOffset !== undefined) {
      triggerFieldHighlight(focusRequest.fieldOffset);
    }
  }, [focusRequest, structs, loadingList, load, selectStruct, triggerFieldHighlight]);

  const handleNewStruct = () => {
    setActiveId("");
    setName("NewStruct");
    setBaseAddr("0x0");
    setProtocolHint("binary");
    setFields([{ offset: 0, name: "magic", type: "uint32", size: 4, endian: "little", verified: false }]);
    setHexInput("");
    setDecoded(null);
    setDecodedSnapshotKey("");
    setHighlightedFieldOffset(null);
  };

  const handleSave = async () => {
    if (!name.trim()) return;
    setBusy(true);
    try {
      const saved = await upsertTargetStruct(target.id, {
        id: activeId || undefined,
        name: name.trim(),
        base_addr: baseAddr.trim(),
        protocol_hint: protocolHint.trim(),
        fields,
      });
      setActiveId(saved.id);
      await load({ selectFirstIfUnset: false });
      toast.success(t("Saved struct schema"));
    } catch (e) {
      toast.error(e instanceof Error ? e.message : t("Failed to save struct"));
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async (id: string) => {
    setBusy(true);
    try {
      await deleteTargetStruct(target.id, id);
      if (activeId === id) {
        setActiveId("");
        setDecoded(null);
        setDecodedSnapshotKey("");
      }
      await load({ selectFirstIfUnset: true });
      toast.success(t("Deleted struct schema"));
    } catch (e) {
      toast.error(e instanceof Error ? e.message : t("Failed to delete struct"));
    } finally {
      setBusy(false);
    }
  };

  const handleDecode = async (autoInfer = false) => {
    setBusy(true);
    try {
      const res = await decodeTargetStruct(target.id, {
        struct_def: { id: activeId || "draft", name: name || "DraftStruct", base_addr: baseAddr, fields },
        hex: hexInput,
        auto_infer: autoInfer,
      });
      const nextFields = autoInfer && res.struct_def?.fields?.length ? res.struct_def.fields : fields;
      if (autoInfer && res.struct_def?.fields?.length) {
        setFields(res.struct_def.fields);
        toast.success(t("Auto-inferred {count} fields from hex", { count: res.struct_def.fields.length }));
      }
      setDecoded(res);
      setDecodedSnapshotKey(
        computeDecodeSnapshotKey({
          activeId,
          name,
          baseAddr,
          protocolHint,
          fields: nextFields,
          hexInput,
        }),
      );
    } catch (e) {
      toast.error(e instanceof Error ? e.message : t("Failed to decode bytes"));
    } finally {
      setBusy(false);
    }
  };

  const addField = () => {
    const nextOffset = fields.reduce((max, f) => Math.max(max, f.offset + f.size), 0);
    setFields((prev) => [
      ...prev,
      { offset: nextOffset, name: `field_${nextOffset.toString(16)}`, type: "uint32", size: 4, endian: "little" },
    ]);
  };

  return (
    <div className={compact ? "grid min-w-0 grid-cols-1 gap-3" : "grid min-w-0 grid-cols-1 gap-4 lg:grid-cols-12"}>
      {/* Saved Structs List */}
      <div
        className={
          compact
            ? "min-w-0 space-y-2 rounded-lg border border-border/70 bg-card p-3"
            : "min-w-0 space-y-2 rounded-lg border border-border/70 bg-card p-3 lg:col-span-3"
        }
      >
        <div className="flex items-center justify-between gap-2">
          <span className="flex min-w-0 items-center gap-1.5 text-sm font-medium">
            <BinaryIcon className="size-4 shrink-0 text-primary" />
            <span className="truncate">{t("Memory & Protocol Structs")}</span>
          </span>
          <Button
            size="sm"
            variant="outline"
            className="h-7 shrink-0 px-2 text-xs"
            title={t("New struct")}
            aria-label={t("New struct")}
            onClick={handleNewStruct}
          >
            <PlusIcon className="size-3.5" />
          </Button>
        </div>

        {loadError && (
          <div
            role="alert"
            className="flex min-w-0 items-center justify-between gap-2 rounded-md border border-red-500/40 bg-red-500/5 px-2.5 py-1.5 text-xs text-red-600 dark:text-red-400"
          >
            <span className="min-w-0 flex-1 break-words">{loadError}</span>
            <Button
              size="sm"
              variant="outline"
              className="h-6 shrink-0 gap-1 px-2 text-[11px]"
              disabled={loadingList}
              onClick={() => void load({ selectFirstIfUnset: !activeId })}
            >
              <RefreshCwIcon className={loadingList ? "size-3 animate-spin" : "size-3"} />
              {t("Retry")}
            </Button>
          </div>
        )}

        <div className="space-y-1">
          {structs.length === 0 ? (
            !loadError && (
              <div className="py-4 text-center text-xs text-muted-foreground">
                {loadingList ? t("Loading structs…") : t("No saved structs yet")}
              </div>
            )
          ) : (
            structs.map((s) => (
              <div
                key={s.id}
                className={`flex items-center justify-between rounded-md border px-2.5 py-1.5 text-xs ${
                  activeId === s.id ? "border-primary bg-primary/5" : "border-border/60 hover:bg-muted/40"
                }`}
              >
                <button type="button" className="min-w-0 flex-1 text-left" onClick={() => selectStruct(s)}>
                  <div className="truncate font-medium">{s.name}</div>
                  <div className="font-mono text-[10px] text-muted-foreground">
                    {s.fields.length} {t("fields")} · {s.base_addr || "0x0"}
                  </div>
                </button>
                <Button size="icon" variant="ghost" className="size-6 shrink-0" onClick={() => handleDelete(s.id)}>
                  <Trash2Icon className="size-3 text-muted-foreground" />
                </Button>
              </div>
            ))
          )}
        </div>
      </div>

      {/* Schema Editor */}
      <div
        className={
          compact
            ? "min-w-0 space-y-3 rounded-lg border border-border/70 bg-card p-3"
            : "min-w-0 space-y-3 rounded-lg border border-border/70 bg-card p-3 lg:col-span-5"
        }
      >
        <div className="grid min-w-0 grid-cols-1 gap-2 sm:grid-cols-2">
          <Input
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder={t("Struct name")}
            className="h-8 w-full min-w-0 text-xs sm:col-span-2"
          />
          <Input
            value={baseAddr}
            onChange={(e) => setBaseAddr(e.target.value)}
            placeholder="0x0"
            className="h-8 w-full min-w-0 font-mono text-xs"
          />
          <Input
            value={protocolHint}
            onChange={(e) => setProtocolHint(e.target.value)}
            placeholder="binary / protobuf / tlv"
            className="h-8 w-full min-w-0 text-xs"
          />
        </div>

        <div ref={fieldsContainerRef} className="min-w-0 space-y-2">
          {fields.map((f, idx) => {
            const isHighlighted = highlightedFieldOffset !== null && f.offset === highlightedFieldOffset;
            return (
              <div
                key={idx}
                data-struct-field-offset={f.offset}
                className={`grid min-w-0 grid-cols-12 items-center gap-1.5 rounded border p-2 text-xs transition-all ${
                  isHighlighted
                    ? "border-primary bg-primary/10 ring-2 ring-primary/50"
                    : "border-border/50 bg-muted/20"
                }`}
              >
                <Input
                  value={f.name}
                  onChange={(e) =>
                    setFields((prev) => prev.map((it, i) => (i === idx ? { ...it, name: e.target.value } : it)))
                  }
                  className={
                    compact
                      ? "col-span-6 h-7 w-full min-w-0 text-[11px]"
                      : "col-span-7 h-7 w-full min-w-0 text-[11px] 2xl:col-span-4"
                  }
                  placeholder={t("Field name")}
                />
                <select
                  value={f.type}
                  onChange={(e) => {
                    const ty = e.target.value as RevlabStructField["type"];
                    setFields((prev) =>
                      prev.map((it, i) => (i === idx ? { ...it, type: ty, size: defaultSizeForType(ty) } : it)),
                    );
                  }}
                  className={
                    compact
                      ? "col-span-4 h-7 w-full min-w-0 rounded-md border border-input bg-background px-1.5 text-[11px]"
                      : "col-span-4 h-7 w-full min-w-0 rounded-md border border-input bg-background px-1.5 text-[11px] 2xl:col-span-3"
                  }
                >
                  {FIELD_TYPES.map((ty) => (
                    <option key={ty} value={ty}>
                      {ty}
                    </option>
                  ))}
                </select>
                <Button
                  size="icon"
                  variant="ghost"
                  className={
                    compact ? "col-span-2 size-7 justify-self-end" : "col-span-1 size-7 justify-self-end 2xl:order-last"
                  }
                  onClick={() => setFields((prev) => prev.filter((_, i) => i !== idx))}
                >
                  <Trash2Icon className="size-3" />
                </Button>
                <div
                  className={
                    compact
                      ? "col-span-6 flex min-w-0 items-center gap-1"
                      : "col-span-6 flex min-w-0 items-center gap-1 2xl:col-span-2"
                  }
                >
                  <span className="shrink-0 font-mono text-[10px] text-muted-foreground">{t("Offset")}</span>
                  <Input
                    type="number"
                    value={f.offset}
                    onChange={(e) =>
                      setFields((prev) =>
                        prev.map((it, i) => (i === idx ? { ...it, offset: Number(e.target.value) || 0 } : it)),
                      )
                    }
                    className="h-7 w-full min-w-0 font-mono text-[11px]"
                    title={t("Offset")}
                  />
                </div>
                <div
                  className={
                    compact
                      ? "col-span-6 flex min-w-0 items-center gap-1"
                      : "col-span-6 flex min-w-0 items-center gap-1 2xl:col-span-2"
                  }
                >
                  <span className="shrink-0 font-mono text-[10px] text-muted-foreground">{t("Size")}</span>
                  <Input
                    type="number"
                    value={f.size}
                    onChange={(e) =>
                      setFields((prev) =>
                        prev.map((it, i) => (i === idx ? { ...it, size: Number(e.target.value) || 1 } : it)),
                      )
                    }
                    className="h-7 w-full min-w-0 font-mono text-[11px]"
                    title={t("Size")}
                  />
                </div>
              </div>
            );
          })}
        </div>

        <div className="flex flex-wrap gap-2">
          <Button size="sm" variant="outline" className="h-7 gap-1 text-xs" onClick={addField}>
            <PlusIcon className="size-3.5" />
            {t("Add field")}
          </Button>
          <Button size="sm" className="h-7 gap-1 text-xs" disabled={busy} onClick={handleSave}>
            <SaveIcon className="size-3.5" />
            {t("Save schema")}
          </Button>
        </div>
      </div>

      {/* Live Hex Decoder & C/Python Exporter */}
      <div
        className={
          compact
            ? "min-w-0 space-y-3 rounded-lg border border-border/70 bg-card p-3"
            : "min-w-0 space-y-3 rounded-lg border border-border/70 bg-card p-3 lg:col-span-4"
        }
      >
        <div className="text-xs font-medium">{t("Live Hex Decoder & Code Export")}</div>
        <Textarea
          rows={3}
          value={hexInput}
          onChange={(e) => setHexInput(e.target.value)}
          placeholder="64000000 0000a040 ..."
          className="w-full min-w-0 font-mono text-xs"
        />
        <div className="flex flex-wrap gap-2">
          <Button size="sm" className="h-7 text-xs" disabled={busy} onClick={() => handleDecode(false)}>
            {t("Decode bytes")}
          </Button>
          <Button size="sm" variant="outline" className="h-7 gap-1 text-xs" disabled={busy} onClick={() => handleDecode(true)}>
            <SparklesIcon className="size-3.5" />
            {t("Auto-infer fields")}
          </Button>
        </div>

        {decoded && (
          <div className="min-w-0 space-y-2 text-xs">
            {isDecodeStale && (
              <div className="flex min-w-0 items-center justify-between gap-2 rounded-md border border-amber-500/40 bg-amber-500/10 px-2.5 py-1.5 text-[11px] text-amber-700 dark:text-amber-300">
                <span className="flex min-w-0 items-center gap-1.5">
                  <AlertTriangleIcon className="size-3.5 shrink-0" />
                  <span className="min-w-0 break-words">
                    {t("Modified since last decode — please re-decode or export again")}
                  </span>
                </span>
                <Button
                  size="sm"
                  variant="outline"
                  className="h-6 shrink-0 px-2 text-[10px]"
                  disabled={busy}
                  onClick={() => void handleDecode(false)}
                >
                  {t("Re-decode")}
                </Button>
              </div>
            )}
            <div className={isDecodeStale ? "space-y-1 opacity-60" : "space-y-1"}>
              {decoded.fields.map((df, i) => (
                <div
                  key={i}
                  className="flex min-w-0 items-center justify-between gap-2 rounded border border-border/50 bg-muted/20 px-2 py-1"
                >
                  <span className="min-w-0 truncate font-mono text-[11px]">
                    +0x{df.offset.toString(16)} <strong>{df.name}</strong> ({df.type})
                  </span>
                  <Badge variant="secondary" className="shrink-0 font-mono text-[11px]">
                    {df.value}
                  </Badge>
                </div>
              ))}
            </div>
            <div className="flex flex-wrap gap-1.5">
              <Button
                size="sm"
                variant="outline"
                className="h-7 gap-1 text-[11px]"
                disabled={isDecodeStale}
                onClick={async () => {
                  const ok = await copyText(decoded.c_header);
                  if (ok) toast.success(t("Copied C header"));
                  else toast.error(t("Clipboard access was blocked"));
                }}
              >
                <CopyIcon className="size-3" />
                {t("Copy C header")}
              </Button>
              <Button
                size="sm"
                variant="outline"
                className="h-7 gap-1 text-[11px]"
                disabled={isDecodeStale}
                onClick={async () => {
                  const ok = await copyText(decoded.python_struct);
                  if (ok) toast.success(t("Copied Python ctypes"));
                  else toast.error(t("Clipboard access was blocked"));
                }}
              >
                <CopyIcon className="size-3" />
                {t("Copy Python ctypes")}
              </Button>
            </div>
            <pre
              className={`max-h-40 max-w-full overflow-auto rounded bg-muted/40 p-2 font-mono text-[10px] ${
                isDecodeStale ? "opacity-60" : ""
              }`}
            >
              {decoded.c_header}
            </pre>
          </div>
        )}
      </div>
    </div>
  );
}
