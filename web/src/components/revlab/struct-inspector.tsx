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

const FIELD_TYPE_ALIASES: Record<string, string> = {
  i8: "int8",
  s8: "int8",
  char: "int8",
  u8: "uint8",
  byte: "uint8",
  uchar: "uint8",
  i16: "int16",
  s16: "int16",
  short: "int16",
  u16: "uint16",
  ushort: "uint16",
  word: "uint16",
  i32: "int32",
  s32: "int32",
  int: "int32",
  u32: "uint32",
  uint: "uint32",
  dword: "uint32",
  i64: "int64",
  s64: "int64",
  long: "int64",
  u64: "uint64",
  ulong: "uint64",
  qword: "uint64",
  f32: "float32",
  float: "float32",
  f64: "float64",
  double: "float64",
  boolean: "bool",
  pointer: "ptr",
  "void*": "ptr",
  uintptr: "ptr",
  cstr: "cstring",
  str: "cstring",
  string: "cstring",
  "char*": "cstring",
  "byte[]": "bytes",
  buf: "bytes",
  buffer: "bytes",
  pb: "protobuf",
};

function normalizeFieldType(raw: string | undefined): RevlabStructField["type"] {
  const trimmed = (raw ?? "").trim();
  if (!trimmed) return "uint32";
  const lower = trimmed.toLowerCase();
  if (FIELD_TYPE_ALIASES[lower]) return FIELD_TYPE_ALIASES[lower];
  if (FIELD_TYPES.includes(lower as RevlabStructField["type"])) return lower;
  return trimmed;
}

function defaultArchDefaults(target: RevlabTarget): { endian: "little" | "big"; pointerSize: 4 | 8 } {
  const arch = String(target.arch ?? "").toLowerCase();
  const isBig =
    arch.includes("be") || arch.includes("big") || arch.includes("ppc") || arch.includes("powerpc") || arch.includes("sparc");
  const is32 =
    arch === "x86" ||
    arch === "i386" ||
    arch === "i686" ||
    arch === "arm" ||
    arch === "armv7" ||
    arch === "armeabi-v7a" ||
    arch === "mips" ||
    arch === "mips32" ||
    arch === "riscv32";
  return {
    endian: isBig ? "big" : "little",
    pointerSize: is32 ? 4 : 8,
  };
}

function defaultSizeForType(ty: RevlabStructField["type"], pointerSize: 4 | 8 = 8): number {
  switch (normalizeFieldType(ty)) {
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
    case "ptr":
      return pointerSize;
    case "int64":
    case "uint64":
    case "float64":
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

function templatePresetLabel(id: string): string {
  switch (id) {
    case "packet_header":
      return t("Packet Header (magic / version / length)");
    case "tlv_frame":
      return t("TLV Frame (tag / length / value)");
    case "runtime_state":
      return t("Runtime State (id / float32)");
    default:
      return id;
  }
}

interface ProtocolTemplatePreset {
  id: string;
  name: string;
  baseAddr: string;
  protocolHint: string;
  fields: RevlabStructField[];
  hexSample: string;
}

const PROTOCOL_TEMPLATES: ProtocolTemplatePreset[] = [
  {
    id: "packet_header",
    name: "PacketHeader",
    baseAddr: "0x0",
    protocolHint: "binary",
    fields: [
      { offset: 0, name: "magic", type: "uint32", size: 4, endian: "little", verified: false },
      { offset: 4, name: "version", type: "uint16", size: 2, endian: "little", verified: false },
      { offset: 6, name: "flags", type: "uint16", size: 2, endian: "little", verified: false },
      { offset: 8, name: "payload_len", type: "uint32", size: 4, endian: "little", verified: false },
    ],
    hexSample: "504b5431 0100 0000 10000000",
  },
  {
    id: "tlv_frame",
    name: "TlvFrame",
    baseAddr: "0x0",
    protocolHint: "tlv",
    fields: [
      { offset: 0, name: "tag", type: "uint16", size: 2, endian: "little", verified: false },
      { offset: 2, name: "length", type: "uint16", size: 2, endian: "little", verified: false },
      { offset: 4, name: "value", type: "bytes", size: 8, endian: "little", verified: false },
    ],
    hexSample: "0100 0800 4152544558000000",
  },
  {
    id: "runtime_state",
    name: "RuntimeStateSample",
    baseAddr: "0x0",
    protocolHint: "binary",
    fields: [
      { offset: 0, name: "entry_id", type: "uint32", size: 4, endian: "little", verified: false },
      { offset: 4, name: "metric_val", type: "float32", size: 4, endian: "little", verified: false },
    ],
    hexSample: "64000000 0000a040",
  },
];

function computeDecodeSnapshotKey(opts: {
  activeId: string;
  name: string;
  baseAddr: string;
  protocolHint: string;
  endian: "little" | "big";
  pointerSize: 4 | 8;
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
  const archDefaults = React.useMemo(() => defaultArchDefaults(target), [target.arch]);
  const [structs, setStructs] = React.useState<RevlabStructRecord[]>([]);
  const [activeId, setActiveId] = React.useState<string>("");
  const [name, setName] = React.useState("");
  const [baseAddr, setBaseAddr] = React.useState("");
  const [protocolHint, setProtocolHint] = React.useState("");
  const [endian, setEndian] = React.useState<"little" | "big">(archDefaults.endian);
  const [pointerSize, setPointerSize] = React.useState<4 | 8>(archDefaults.pointerSize);
  const [fields, setFields] = React.useState<RevlabStructField[]>([]);
  const [hexInput, setHexInput] = React.useState("");
  const [isTemplateCopy, setIsTemplateCopy] = React.useState(false);
  const [decoded, setDecoded] = React.useState<RevlabStructDecodeResult | null>(null);
  const [decodedSnapshotKey, setDecodedSnapshotKey] = React.useState<string>("");
  const [busy, setBusy] = React.useState(false);
  const [loadingList, setLoadingList] = React.useState(false);
  const [loadError, setLoadError] = React.useState<string | null>(null);
  const [highlightedFieldOffset, setHighlightedFieldOffset] = React.useState<number | null>(null);

  const loadSeqRef = React.useRef(0);
  const draftSessionSeqRef = React.useRef(0);
  const activeTargetIdRef = React.useRef(target.id);
  activeTargetIdRef.current = target.id;
  const activeIdRef = React.useRef(activeId);
  activeIdRef.current = activeId;
  const hasDraftInputRef = React.useRef(false);
  hasDraftInputRef.current = Boolean(
    name.trim() || baseAddr.trim() || protocolHint.trim() || fields.length > 0 || hexInput.trim(),
  );
  const fieldsContainerRef = React.useRef<HTMLDivElement>(null);
  const handledFocusSeqRef = React.useRef<number>(0);
  const refetchedForFocusSeqRef = React.useRef<number>(0);
  const highlightTimerRef = React.useRef<ReturnType<typeof setTimeout> | null>(null);

  const currentSnapshotKey = React.useMemo(
    () => computeDecodeSnapshotKey({ activeId, name, baseAddr, protocolHint, endian, pointerSize, fields, hexInput }),
    [activeId, name, baseAddr, protocolHint, endian, pointerSize, fields, hexInput],
  );
  const isDecodeStale = Boolean(decoded) && decodedSnapshotKey !== currentSnapshotKey;

  const resetBlankEditor = React.useCallback(() => {
    draftSessionSeqRef.current += 1;
    activeIdRef.current = "";
    setActiveId("");
    setName("");
    setBaseAddr("");
    setProtocolHint("");
    setEndian(archDefaults.endian);
    setPointerSize(archDefaults.pointerSize);
    setFields([]);
    setHexInput("");
    setIsTemplateCopy(false);
    setDecoded(null);
    setDecodedSnapshotKey("");
    setHighlightedFieldOffset(null);
  }, [archDefaults.endian, archDefaults.pointerSize]);

  const selectStruct = React.useCallback(
    (s: RevlabStructRecord) => {
      draftSessionSeqRef.current += 1;
      activeIdRef.current = s.id;
      setActiveId(s.id);
      setName(s.name);
      setBaseAddr(s.base_addr || "0x0");
      setProtocolHint(s.protocol_hint || "binary");
      const structEndian = s.endian ?? s.fields.find((f) => f.endian)?.endian ?? archDefaults.endian;
      const structPtrSize: 4 | 8 = s.pointer_size === 4 ? 4 : s.pointer_size === 8 ? 8 : archDefaults.pointerSize;
      setEndian(structEndian);
      setPointerSize(structPtrSize);
      setFields(
        s.fields.length
          ? s.fields.map((f) => ({
              ...f,
              type: normalizeFieldType(f.type),
            }))
          : [],
      );
      setIsTemplateCopy(false);
      setDecoded(null);
      setDecodedSnapshotKey("");
      setHighlightedFieldOffset(null);
    },
    [archDefaults.endian, archDefaults.pointerSize],
  );

  const applyTemplate = React.useCallback((presetId: string) => {
    const tpl = PROTOCOL_TEMPLATES.find((item) => item.id === presetId);
    if (!tpl) return;
    draftSessionSeqRef.current += 1;
    activeIdRef.current = "";
    setActiveId("");
    setName(tpl.name);
    setBaseAddr(tpl.baseAddr);
    setProtocolHint(tpl.protocolHint);
    setFields(tpl.fields.map((f) => ({ ...f })));
    setHexInput(tpl.hexSample);
    setIsTemplateCopy(true);
    setDecoded(null);
    setDecodedSnapshotKey("");
    setHighlightedFieldOffset(null);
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
      const reqSessionSeq = draftSessionSeqRef.current;
      setLoadingList(true);
      try {
        const list = await listTargetStructs(reqTargetId);
        if (loadSeqRef.current !== reqSeq || activeTargetIdRef.current !== reqTargetId) return;
        setStructs(list);
        setLoadError(null);
        const currentActiveId = activeIdRef.current;
        // If active struct was deleted (or list became empty), clear ghost editor fields cleanly.
        if (currentActiveId && !list.some((item) => item.id === currentActiveId)) {
          resetBlankEditor();
          return;
        }
        const shouldAutoSelect = opts?.selectFirstIfUnset ?? true;
        if (
          shouldAutoSelect &&
          list.length > 0 &&
          !currentActiveId &&
          reqSessionSeq === draftSessionSeqRef.current &&
          !hasDraftInputRef.current
        ) {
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
    [target.id, selectStruct, resetBlankEditor],
  );

  // Reset target-scoped editor state cleanly to blank when switching target
  React.useEffect(() => {
    setStructs([]);
    setLoadError(null);
    resetBlankEditor();
    void load({ selectFirstIfUnset: true });
  }, [target.id, load, resetBlankEditor]);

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
    resetBlankEditor();
  };

  const handleSave = async () => {
    const trimmedName = name.trim();
    if (!trimmedName) return;
    const reqSessionSeq = draftSessionSeqRef.current;
    const reqTargetId = target.id;
    const reqActiveId = activeId;
    setBusy(true);
    try {
      const normalizedFields = fields.map((f) => ({
        ...f,
        type: normalizeFieldType(f.type),
        endian: f.endian ?? endian,
      }));
      const saved = await upsertTargetStruct(reqTargetId, {
        id: reqActiveId || undefined,
        name: trimmedName,
        base_addr: baseAddr.trim(),
        protocol_hint: protocolHint.trim(),
        endian,
        pointer_size: pointerSize,
        fields: normalizedFields,
      });
      if (reqTargetId === activeTargetIdRef.current) {
        setStructs((prev) => {
          const exists = prev.some((item) => item.id === saved.id);
          return exists ? prev.map((item) => (item.id === saved.id ? saved : item)) : [saved, ...prev];
        });
        if (reqSessionSeq === draftSessionSeqRef.current) {
          activeIdRef.current = saved.id;
          setActiveId(saved.id);
          setIsTemplateCopy(false);
        }
        void load({ selectFirstIfUnset: false });
      }
      toast.success(t("Saved struct schema"));
    } catch (e) {
      toast.error(e instanceof Error ? e.message : t("Failed to save struct"));
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async (id: string) => {
    const reqTargetId = target.id;
    setBusy(true);
    try {
      await deleteTargetStruct(reqTargetId, id);
      if (reqTargetId !== activeTargetIdRef.current) return;
      setStructs((prev) => prev.filter((item) => item.id !== id));
      if (activeIdRef.current === id) {
        resetBlankEditor();
      }
      await load({ selectFirstIfUnset: false });
      toast.success(t("Deleted struct schema"));
    } catch (e) {
      toast.error(e instanceof Error ? e.message : t("Failed to delete struct"));
    } finally {
      setBusy(false);
    }
  };

  const handleDecode = async (autoInfer = false) => {
    const reqSessionSeq = draftSessionSeqRef.current;
    const reqTargetId = target.id;
    const reqActiveId = activeId;
    const reqName = name;
    const reqBaseAddr = baseAddr;
    const reqProtocolHint = protocolHint;
    const reqEndian = endian;
    const reqPointerSize = pointerSize;
    const reqFields = fields.map((f) => ({
      ...f,
      type: normalizeFieldType(f.type),
      endian: f.endian ?? reqEndian,
    }));
    const reqHexInput = hexInput;
    setBusy(true);
    try {
      const res = await decodeTargetStruct(reqTargetId, {
        struct_def: {
          id: reqActiveId || "draft",
          name: reqName || "DraftStruct",
          base_addr: reqBaseAddr,
          endian: reqEndian,
          pointer_size: reqPointerSize,
          fields: reqFields,
        },
        hex: reqHexInput,
        endian: reqEndian,
        pointer_size: reqPointerSize,
        auto_infer: autoInfer,
      });
      if (reqTargetId !== activeTargetIdRef.current || reqSessionSeq !== draftSessionSeqRef.current) return;
      const inferredFields =
        autoInfer && res.struct_def?.fields?.length
          ? res.struct_def.fields.map((f) => ({ ...f, type: normalizeFieldType(f.type) }))
          : reqFields;
      if (autoInfer && res.struct_def?.fields?.length) {
        setFields(inferredFields);
        toast.success(t("Auto-inferred {count} fields from hex", { count: inferredFields.length }));
      }
      setDecoded(res);
      setDecodedSnapshotKey(
        computeDecodeSnapshotKey({
          activeId: reqActiveId,
          name: reqName,
          baseAddr: reqBaseAddr,
          protocolHint: reqProtocolHint,
          endian: reqEndian,
          pointerSize: reqPointerSize,
          fields: inferredFields,
          hexInput: reqHexInput,
        }),
      );
    } catch (e) {
      if (reqTargetId === activeTargetIdRef.current && reqSessionSeq === draftSessionSeqRef.current) {
        toast.error(e instanceof Error ? e.message : t("Failed to decode bytes"));
      }
    } finally {
      setBusy(false);
    }
  };

  const addField = () => {
    const nextOffset = fields.reduce((max, f) => {
      const off = Number.isFinite(f.offset) ? f.offset : 0;
      const sz = Number.isFinite(f.size) ? f.size : 0;
      return Math.max(max, off + sz);
    }, 0);
    setFields((prev) => [
      ...prev,
      { offset: nextOffset, name: `field_${nextOffset.toString(16)}`, type: "uint32", size: 4, endian },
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
                <Button size="icon" variant="ghost" className="size-6 shrink-0" disabled={busy} onClick={() => handleDelete(s.id)}>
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
        <div className="flex min-w-0 flex-wrap items-center justify-between gap-2">
          {isTemplateCopy ? (
            <Badge
              variant="outline"
              className="border-amber-500/40 bg-amber-500/10 text-[10.5px] text-amber-700 dark:text-amber-300"
            >
              {t("Template copy · Unsaved")}
            </Badge>
          ) : (
            <span className="text-[11px] text-muted-foreground">
              {activeId ? name || activeId : t("New struct")}
            </span>
          )}
          <select
            aria-label={t("Insert protocol template")}
            value=""
            onChange={(e) => {
              if (e.target.value) applyTemplate(e.target.value);
            }}
            className="h-7 max-w-full rounded-md border border-input bg-background px-2 text-[11px] text-muted-foreground"
          >
            <option value="">{t("Insert protocol template")}</option>
            {PROTOCOL_TEMPLATES.map((tpl) => (
              <option key={tpl.id} value={tpl.id}>
                {templatePresetLabel(tpl.id)}
              </option>
            ))}
          </select>
        </div>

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
          <select
            aria-label={t("Byte order")}
            value={endian}
            onChange={(e) => {
              const next = e.target.value as "little" | "big";
              setEndian(next);
              setFields((prev) => prev.map((it) => ({ ...it, endian: next })));
            }}
            className="h-8 w-full min-w-0 rounded-md border border-input bg-background px-2 text-xs"
          >
            <option value="little">{t("Endian: Little (LE)")}</option>
            <option value="big">{t("Endian: Big (BE)")}</option>
          </select>
          <select
            aria-label={t("Pointer width")}
            value={String(pointerSize)}
            onChange={(e) => {
              const next: 4 | 8 = e.target.value === "4" ? 4 : 8;
              setPointerSize(next);
              setFields((prev) => prev.map((it) => (it.type === "ptr" ? { ...it, size: next } : it)));
            }}
            className="h-8 w-full min-w-0 rounded-md border border-input bg-background px-2 text-xs"
          >
            <option value="8">{t("Pointer: 64-bit (8B)")}</option>
            <option value="4">{t("Pointer: 32-bit (4B)")}</option>
          </select>
        </div>

        <div ref={fieldsContainerRef} className="min-w-0 space-y-2">
          {fields.length === 0 && (
            <div className="rounded-md border border-dashed border-border/70 px-3 py-5 text-center text-xs text-muted-foreground">
              {t("No fields yet. Click Add field or Insert protocol template to start defining a struct.")}
            </div>
          )}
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
                  value={normalizeFieldType(f.type)}
                  onChange={(e) => {
                    const ty = e.target.value as RevlabStructField["type"];
                    setFields((prev) =>
                      prev.map((it, i) => (i === idx ? { ...it, type: ty, size: defaultSizeForType(ty, pointerSize) } : it)),
                    );
                  }}
                  className={
                    compact
                      ? "col-span-4 h-7 w-full min-w-0 rounded-md border border-input bg-background px-1.5 text-[11px]"
                      : "col-span-4 h-7 w-full min-w-0 rounded-md border border-input bg-background px-1.5 text-[11px] 2xl:col-span-3"
                  }
                >
                  {!FIELD_TYPES.includes(normalizeFieldType(f.type)) && (
                    <option value={normalizeFieldType(f.type)}>{normalizeFieldType(f.type)}</option>
                  )}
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
          <Button size="sm" className="h-7 gap-1 text-xs" disabled={busy || !name.trim()} onClick={handleSave}>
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
