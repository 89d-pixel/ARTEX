"use client";

import * as React from "react";

import {
  AlertTriangleIcon,
  ArrowLeftIcon,
  ArrowUpRightIcon,
  BinaryIcon,
  ChevronDownIcon,
  ChevronUpIcon,
  CopyIcon,
  CpuIcon,
  Loader2Icon,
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
import { intlLocale, t } from "@/i18n";
import { cn, copyText } from "@/lib/utils";

import {
  decodeTargetStruct,
  deleteTargetStruct,
  listTargetStructs,
  readRevlabLiveMemory,
  upsertTargetStruct,
} from "./api";
import type {
  RevlabDecodedField,
  RevlabDevice,
  RevlabHost,
  RevlabLiveMemoryReadResult,
  RevlabPointerPreview,
  RevlabStructDecodeResult,
  RevlabStructField,
  RevlabStructRecord,
  RevlabTarget,
} from "./types";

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

const LIVE_READ_SIZES = [32, 64, 128, 256, 512] as const;

function parseHexBytes(hex: string): string[] {
  const cleaned = hex.replace(/[^0-9a-fA-F]/g, "").toLowerCase();
  const bytes: string[] = [];
  for (let i = 0; i + 1 < cleaned.length; i += 2) {
    bytes.push(cleaned.slice(i, i + 2));
  }
  return bytes;
}

function diffHexByteIndices(prevHex: string, nextHex: string): Set<number> {
  const changed = new Set<number>();
  if (!prevHex.trim() || !nextHex.trim()) return changed;
  const a = parseHexBytes(prevHex);
  const b = parseHexBytes(nextHex);
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    if (a[i] !== b[i]) changed.add(i);
  }
  return changed;
}

function isNonZeroHexAddress(addr: string | undefined): boolean {
  if (!addr) return false;
  const trimmed = addr.trim();
  if (!trimmed) return false;
  if (/^0x[0]+$/i.test(trimmed) || /^0+$/.test(trimmed)) return false;
  return /^0x[0-9a-f]+$/i.test(trimmed) || /^[a-zA-Z0-9_.\-]+\+0x[0-9a-f]+$/i.test(trimmed);
}

function findPointerPreview(
  field: RevlabDecodedField,
  previews: RevlabLiveMemoryReadResult["pointer_previews"],
): RevlabPointerPreview | undefined {
  if (field.pointer_preview) return field.pointer_preview;
  if (!previews) return undefined;
  if (Array.isArray(previews)) {
    return previews.find(
      (p) =>
        (typeof p.field_offset === "number" && p.field_offset === field.offset) ||
        (typeof p.offset === "number" && p.offset === field.offset) ||
        (p.field_name && p.field_name === field.name),
    );
  }
  return (
    previews[field.name] ??
    previews[String(field.offset)] ??
    previews[`0x${field.offset.toString(16)}`] ??
    previews[`+0x${field.offset.toString(16)}`]
  );
}

function resolvePointerTargetAddress(
  field: RevlabDecodedField,
  preview: RevlabPointerPreview | undefined,
): string | null {
  const candidates = [field.target_address, field.pointer_target, preview?.target_addr, preview?.address];
  if (normalizeFieldType(field.type) === "ptr") {
    const val = (field.value ?? "").trim();
    const hexMatch = val.match(/0x[0-9a-fA-F]+/);
    if (hexMatch) candidates.push(hexMatch[0]);
  }
  for (const c of candidates) {
    if (c && isNonZeroHexAddress(c)) return c.trim();
  }
  return null;
}

function formatLiveTimestamp(ts: string | number | undefined): string {
  if (!ts) return new Date().toLocaleTimeString(intlLocale);
  const ms = typeof ts === "number" ? (ts < 1e12 ? ts * 1000 : ts) : Date.parse(ts);
  if (!Number.isFinite(ms)) return String(ts);
  return new Date(ms).toLocaleTimeString(intlLocale);
}

export interface StructInspectorPanelProps {
  target: RevlabTarget;
  boundDevice?: RevlabDevice;
  hosts?: RevlabHost[];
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
  boundDevice,
  hosts,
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

  // V2.2 Live ReClass memory reader state
  const [livePanelOpen, setLivePanelOpen] = React.useState(true);
  const [liveAddr, setLiveAddr] = React.useState("");
  const [liveSize, setLiveSize] = React.useState<number>(128);
  const [liveBusy, setLiveBusy] = React.useState(false);
  const [liveError, setLiveError] = React.useState<string | null>(null);
  const [liveMeta, setLiveMeta] = React.useState<{
    address: string;
    resolvedLabel: string;
    resolvedPid?: number;
    resolvedProcess?: string;
    timestamp: string;
    pointerPreviews?: RevlabLiveMemoryReadResult["pointer_previews"];
  } | null>(null);
  const [previousHex, setPreviousHex] = React.useState("");
  const [previousHexAddr, setPreviousHexAddr] = React.useState("");
  const [previousFieldValues, setPreviousFieldValues] = React.useState<Record<string, string>>({});
  const [addrStack, setAddrStack] = React.useState<Array<{ addr: string; label?: string }>>([]);

  const onlineHost = React.useMemo(() => {
    if (!hosts?.length) return undefined;
    const preferredHostId = boundDevice?.host_id || target.host_id;
    if (preferredHostId) {
      const exact = hosts.find((h) => h.id === preferredHostId && h.online);
      if (exact) return exact;
    }
    return hosts.find((h) => h.online);
  }, [hosts, boundDevice?.host_id, target.host_id]);

  const liveConnectionKnown = hosts !== undefined || boundDevice !== undefined;
  const hasLiveConnection = Boolean(boundDevice?.online || onlineHost);
  const liveDisabledReason =
    liveConnectionKnown && !hasLiveConnection
      ? t("Bind an online device or connect a host daemon to read live process memory")
      : !liveAddr.trim()
        ? t("Enter a base address (e.g. module+0x100 or 0x7ff...)")
        : undefined;

  const changedByteIndices = React.useMemo(() => {
    if (!liveMeta || !previousHex || previousHexAddr !== liveMeta.address) return new Set<number>();
    return diffHexByteIndices(previousHex, hexInput);
  }, [liveMeta, previousHex, previousHexAddr, hexInput]);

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
    setLiveAddr("");
    setLiveMeta(null);
    setLiveError(null);
    setPreviousHex("");
    setPreviousHexAddr("");
    setPreviousFieldValues({});
    setAddrStack([]);
  }, [archDefaults.endian, archDefaults.pointerSize]);

  const selectStruct = React.useCallback(
    (s: RevlabStructRecord) => {
      draftSessionSeqRef.current += 1;
      activeIdRef.current = s.id;
      setActiveId(s.id);
      setName(s.name);
      const nextBase = s.base_addr || "0x0";
      setBaseAddr(nextBase);
      if (nextBase && nextBase !== "0x0") setLiveAddr(nextBase);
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
      setPreviousHex("");
      setPreviousHexAddr("");
      setPreviousFieldValues({});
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

  const handleReadLiveMemory = async (overrideAddr?: string, opts?: { pushCurrentToStack?: boolean }) => {
    const queryAddr = (overrideAddr ?? liveAddr).trim();
    if (!queryAddr) {
      toast.error(t("Enter a base address (e.g. module+0x100 or 0x7ff...)"));
      return;
    }
    if (liveConnectionKnown && !hasLiveConnection) {
      toast.error(t("Bind an online device or connect a host daemon to read live process memory"));
      return;
    }
    const reqSessionSeq = draftSessionSeqRef.current;
    const reqTargetId = target.id;
    const reqActiveId = activeId;
    const reqName = name;
    const reqProtocolHint = protocolHint;
    const reqEndian = endian;
    const reqPointerSize = pointerSize;
    const reqFields = fields.map((f) => ({
      ...f,
      type: normalizeFieldType(f.type),
      endian: f.endian ?? reqEndian,
    }));

    if (opts?.pushCurrentToStack && liveAddr.trim() && liveAddr.trim() !== queryAddr) {
      setAddrStack((prev) => [...prev, { addr: liveAddr.trim(), label: liveMeta?.resolvedLabel }]);
    }
    if (overrideAddr !== undefined) {
      setLiveAddr(queryAddr);
      setBaseAddr(queryAddr);
    }

    const isSameAddrReread = Boolean(liveMeta && liveMeta.address === queryAddr && hexInput.trim());
    const prevHexSnapshot = isSameAddrReread ? hexInput : "";
    const prevFieldMap: Record<string, string> = {};
    if (isSameAddrReread && decoded?.fields?.length) {
      for (const df of decoded.fields) {
        prevFieldMap[`${df.offset}:${df.name}`] = df.raw_hex || df.value;
      }
    }

    setLiveBusy(true);
    setLiveError(null);
    try {
      const derefOffsets = reqFields
        .filter((f) => normalizeFieldType(f.type) === "ptr" && Number.isFinite(f.offset) && f.offset >= 0)
        .map((f) => f.offset);
      const res = await readRevlabLiveMemory(reqTargetId, {
        address: queryAddr,
        size: liveSize,
        host_id: boundDevice?.host_id || onlineHost?.id || target.host_id || undefined,
        device_id: boundDevice?.id || target.device_id || undefined,
        package: target.package_name || undefined,
        package_name: target.package_name || undefined,
        endian: reqEndian,
        pointer_size: reqPointerSize,
        ptr_size: reqPointerSize,
        deref_offsets: derefOffsets.length > 0 ? derefOffsets : undefined,
        struct_id: reqActiveId || undefined,
        struct_def: reqFields.length
          ? {
              id: reqActiveId || "draft",
              name: reqName || "LiveStruct",
              base_addr: queryAddr,
              endian: reqEndian,
              pointer_size: reqPointerSize,
              fields: reqFields,
            }
          : undefined,
      });
      if (reqTargetId !== activeTargetIdRef.current || reqSessionSeq !== draftSessionSeqRef.current) return;
      const freshHex = (res.hex ?? "").trim();
      setPreviousHex(prevHexSnapshot);
      setPreviousHexAddr(isSameAddrReread ? queryAddr : "");
      setPreviousFieldValues(prevFieldMap);
      setHexInput(freshHex);
      setBaseAddr(queryAddr);
      const modName = res.module || res.module_name;
      const formattedOffset =
        typeof res.offset === "number"
          ? `0x${res.offset.toString(16)}`
          : typeof res.offset === "string" && res.offset.trim()
            ? res.offset.trim()
            : "";
      const resolvedLabel =
        res.module_offset ||
        (modName && formattedOffset ? `${modName}+${formattedOffset}` : res.resolved_address || res.address || queryAddr);
      const resolvedPid =
        typeof res.resolved_pid === "number" && res.resolved_pid > 0
          ? res.resolved_pid
          : typeof res.pid === "number" && res.pid > 0
            ? res.pid
            : undefined;
      const resolvedProcess = (res.resolved_process || res.process || "").trim() || undefined;
      setLiveMeta({
        address: queryAddr,
        resolvedLabel,
        resolvedPid,
        resolvedProcess,
        timestamp: formatLiveTimestamp(res.timestamp ?? res.read_at),
        pointerPreviews: res.pointer_previews,
      });

      const snapshotPayload = {
        activeId: reqActiveId,
        name: reqName,
        baseAddr: queryAddr,
        protocolHint: reqProtocolHint,
        endian: reqEndian,
        pointerSize: reqPointerSize,
        fields: reqFields,
        hexInput: freshHex,
      };
      if (res.decode_error) {
        setLiveError(res.decode_error);
        toast.warning(res.decode_error);
      } else if (Array.isArray(res.decoded_fields)) {
        const resolvedStructDef: RevlabStructRecord = res.struct_def ?? {
          id: res.struct_id || reqActiveId || "draft",
          target_id: reqTargetId,
          name: reqName || "LiveStruct",
          base_addr: queryAddr,
          protocol_hint: reqProtocolHint || undefined,
          endian: reqEndian,
          pointer_size: reqPointerSize,
          fields: reqFields,
        };
        setDecoded({
          struct_def: resolvedStructDef,
          fields: res.decoded_fields,
          c_header: res.decoded?.c_header ?? "",
          python_struct: res.decoded?.python_struct ?? "",
        });
        setDecodedSnapshotKey(computeDecodeSnapshotKey(snapshotPayload));
      } else if (res.decoded) {
        setDecoded(res.decoded);
        setDecodedSnapshotKey(computeDecodeSnapshotKey(snapshotPayload));
      } else if (!reqActiveId && freshHex) {
        try {
          const dec = await decodeTargetStruct(reqTargetId, {
            struct_def: {
              id: "draft",
              name: reqName || "LiveStruct",
              base_addr: queryAddr,
              endian: reqEndian,
              pointer_size: reqPointerSize,
              fields: reqFields,
            },
            hex: freshHex,
            endian: reqEndian,
            pointer_size: reqPointerSize,
            auto_infer: reqFields.length === 0,
          });
          if (reqTargetId !== activeTargetIdRef.current || reqSessionSeq !== draftSessionSeqRef.current) return;
          const nextFields =
            reqFields.length === 0 && dec.struct_def?.fields?.length
              ? dec.struct_def.fields.map((f) => ({ ...f, type: normalizeFieldType(f.type) }))
              : reqFields;
          if (reqFields.length === 0 && dec.struct_def?.fields?.length) {
            setFields(nextFields);
          }
          setDecoded(dec);
          setDecodedSnapshotKey(
            computeDecodeSnapshotKey({
              ...snapshotPayload,
              fields: nextFields,
            }),
          );
        } catch {
          // Keep live hex buffer even if decode fails
        }
      }
      toast.success(t("Live memory read ({size}B)", { size: res.size || parseHexBytes(freshHex).length }));
    } catch (e) {
      if (reqTargetId === activeTargetIdRef.current && reqSessionSeq === draftSessionSeqRef.current) {
        const msg = e instanceof Error ? e.message : t("Failed to read live memory");
        setLiveError(msg);
        toast.error(msg);
      }
    } finally {
      if (reqTargetId === activeTargetIdRef.current) {
        setLiveBusy(false);
      }
    }
  };

  const handleFollowPointer = (targetAddr: string) => {
    void handleReadLiveMemory(targetAddr, { pushCurrentToStack: true });
  };

  const handleStepBackPointer = () => {
    if (addrStack.length === 0) return;
    const prev = addrStack[addrStack.length - 1];
    setAddrStack((stack) => stack.slice(0, -1));
    void handleReadLiveMemory(prev.addr, { pushCurrentToStack: false });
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
        {/* V2.2 Collapsible Live ReClass Memory Toolbar */}
        <div
          data-testid="live-memory-toolbar"
          className="min-w-0 rounded-md border border-border/70 bg-muted/20 text-xs"
        >
          <button
            type="button"
            onClick={() => setLivePanelOpen((v) => !v)}
            aria-expanded={livePanelOpen}
            className="flex w-full min-w-0 items-center justify-between gap-2 px-2.5 py-1.5 text-left font-medium hover:bg-muted/40"
          >
            <span className="flex min-w-0 items-center gap-1.5">
              <CpuIcon className="size-3.5 shrink-0 text-primary" />
              <span className="truncate">{t("Live Memory (ReClass)")}</span>
              <span
                className={cn(
                  "size-1.5 shrink-0 rounded-full",
                  !liveConnectionKnown || hasLiveConnection ? "bg-emerald-500" : "bg-muted-foreground/40",
                )}
              />
            </span>
            {livePanelOpen ? (
              <ChevronUpIcon className="size-3.5 shrink-0 text-muted-foreground" />
            ) : (
              <ChevronDownIcon className="size-3.5 shrink-0 text-muted-foreground" />
            )}
          </button>

          {livePanelOpen && (
            <div className="min-w-0 space-y-2 border-t border-border/60 p-2.5">
              <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                <Input
                  value={liveAddr}
                  onChange={(e) => setLiveAddr(e.target.value)}
                  placeholder="module+0x100 / 0x7ff..."
                  aria-label={t("Live memory base address")}
                  className="h-7 min-w-[120px] flex-1 font-mono text-[11px]"
                />
                <select
                  aria-label={t("Live memory read size")}
                  value={String(liveSize)}
                  onChange={(e) => setLiveSize(Number(e.target.value) || 128)}
                  className="h-7 shrink-0 rounded-md border border-input bg-background px-1.5 font-mono text-[11px]"
                >
                  {LIVE_READ_SIZES.map((sz) => (
                    <option key={sz} value={sz}>
                      {sz}B
                    </option>
                  ))}
                </select>
                <span title={liveDisabledReason} className="inline-flex shrink-0">
                  <Button
                    size="sm"
                    variant="secondary"
                    className="h-7 gap-1 px-2 text-[11px]"
                    disabled={liveBusy || Boolean(liveDisabledReason)}
                    onClick={() => void handleReadLiveMemory()}
                  >
                    {liveBusy ? (
                      <Loader2Icon className="size-3 animate-spin" />
                    ) : (
                      <RefreshCwIcon className="size-3" />
                    )}
                    {t("Read live memory")}
                  </Button>
                </span>
              </div>

              {liveConnectionKnown && !hasLiveConnection && (
                <div className="flex min-w-0 items-center gap-1.5 text-[10.5px] text-muted-foreground">
                  <AlertTriangleIcon className="size-3 shrink-0 text-amber-500" />
                  <span className="min-w-0 break-words">
                    {t("Bind an online device or connect a host daemon to read live process memory")}
                  </span>
                </div>
              )}

              {addrStack.length > 0 && (
                <div className="flex min-w-0 flex-wrap items-center gap-1 rounded border border-indigo-500/30 bg-indigo-500/5 px-2 py-1 text-[10.5px]">
                  <Button
                    size="sm"
                    variant="ghost"
                    className="h-5 gap-1 px-1.5 text-[10.5px] text-indigo-700 hover:bg-indigo-500/10 dark:text-indigo-300"
                    disabled={liveBusy}
                    onClick={handleStepBackPointer}
                  >
                    <ArrowLeftIcon className="size-3" />
                    {t("Back")}
                  </Button>
                  <span className="min-w-0 truncate font-mono text-muted-foreground">
                    {addrStack.map((item) => item.addr).join(" → ")} →{" "}
                    <strong className="text-foreground">{liveAddr}</strong>
                  </span>
                </div>
              )}

              {liveError && (
                <div
                  role="alert"
                  className="rounded border border-red-500/40 bg-red-500/5 px-2 py-1 text-[10.5px] break-words text-red-600 dark:text-red-400"
                >
                  {liveError}
                </div>
              )}

              {liveMeta && (
                <div className="min-w-0 space-y-1 rounded border border-border/50 bg-background/70 px-2 py-1.5 text-[10.5px]">
                  <div className="flex min-w-0 flex-wrap items-center justify-between gap-1.5">
                    <span className="min-w-0 truncate font-mono font-medium text-foreground" title={liveMeta.resolvedLabel}>
                      {liveMeta.resolvedLabel}
                    </span>
                    <span className="shrink-0 font-mono text-[10px] text-muted-foreground">
                      {liveMeta.timestamp}
                    </span>
                  </div>
                  {(liveMeta.resolvedProcess || liveMeta.resolvedPid) && (
                    <div className="flex min-w-0 flex-wrap items-center gap-1.5 font-mono text-[10px] text-muted-foreground">
                      {liveMeta.resolvedProcess && <span className="truncate">{liveMeta.resolvedProcess}</span>}
                      {liveMeta.resolvedPid && (
                        <Badge variant="outline" className="h-4 px-1 text-[9.5px]">
                          PID {liveMeta.resolvedPid}
                        </Badge>
                      )}
                    </div>
                  )}
                  {changedByteIndices.size > 0 && (
                    <div className="flex min-w-0 flex-wrap items-center gap-1.5">
                      <Badge
                        variant="outline"
                        className="h-4 border-amber-500/50 bg-amber-500/15 px-1.5 text-[10px] text-amber-800 dark:text-amber-300"
                      >
                        {t("Diff vs previous read")}: {t("{n} bytes changed", { n: changedByteIndices.size })}
                      </Badge>
                      <div className="flex max-h-14 w-full flex-wrap gap-0.5 overflow-y-auto rounded bg-muted/40 p-1 font-mono text-[10px]">
                        {parseHexBytes(hexInput)
                          .slice(0, 64)
                          .map((byte, idx) => (
                            <span
                              key={idx}
                              className={cn(
                                "rounded px-0.5",
                                changedByteIndices.has(idx)
                                  ? "bg-amber-500/30 font-semibold text-amber-900 dark:text-amber-200"
                                  : "text-muted-foreground",
                              )}
                            >
                              {byte}
                            </span>
                          ))}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </div>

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
              {decoded.fields.map((df, i) => {
                const fieldKey = `${df.offset}:${df.name}`;
                const matchingDef = fields.find((f) => f.offset === df.offset && f.name === df.name);
                const byteSpan = matchingDef?.size ?? Math.max(1, parseHexBytes(df.raw_hex || "").length);
                let byteChanged = false;
                for (let b = df.offset; b < df.offset + byteSpan; b++) {
                  if (changedByteIndices.has(b)) {
                    byteChanged = true;
                    break;
                  }
                }
                const prevVal = previousFieldValues[fieldKey];
                const fieldChanged = byteChanged || (prevVal !== undefined && prevVal !== (df.raw_hex || df.value));
                const ptrPreview = findPointerPreview(df, liveMeta?.pointerPreviews);
                const ptrTarget = resolvePointerTargetAddress(df, ptrPreview);
                return (
                  <div
                    key={i}
                    className={cn(
                      "flex min-w-0 flex-wrap items-center justify-between gap-1.5 rounded border px-2 py-1 transition-colors",
                      fieldChanged
                        ? "border-amber-500/60 bg-amber-500/10"
                        : "border-border/50 bg-muted/20",
                    )}
                  >
                    <span className="min-w-0 truncate font-mono text-[11px]">
                      +0x{df.offset.toString(16)} <strong>{df.name}</strong> ({df.type})
                      {fieldChanged && (
                        <span
                          className="ml-1 inline-block rounded bg-amber-500/25 px-1 text-[9.5px] font-semibold text-amber-800 dark:text-amber-200"
                          title={t("Changed vs previous read")}
                        >
                          Δ
                        </span>
                      )}
                    </span>
                    <div className="flex shrink-0 items-center gap-1">
                      <Badge
                        variant="secondary"
                        className={cn(
                          "shrink-0 font-mono text-[11px]",
                          fieldChanged && "bg-amber-500/20 text-amber-900 dark:text-amber-200",
                        )}
                      >
                        {df.value}
                      </Badge>
                      {ptrTarget && (
                        <Button
                          size="sm"
                          variant="outline"
                          className="h-5 gap-0.5 px-1.5 text-[10px]"
                          disabled={liveBusy || (liveConnectionKnown && !hasLiveConnection)}
                          title={
                            ptrPreview?.symbol || ptrPreview?.module_offset || ptrPreview?.ascii_preview
                              ? `${ptrTarget}${ptrPreview.symbol || ptrPreview.module_offset ? ` (${ptrPreview.symbol || ptrPreview.module_offset})` : ""}${ptrPreview.ascii_preview ? ` · ${ptrPreview.ascii_preview}` : ""}`
                              : t("Follow pointer to {addr}", { addr: ptrTarget })
                          }
                          onClick={() => handleFollowPointer(ptrTarget)}
                        >
                          <ArrowUpRightIcon className="size-2.5" />
                          {t("Follow pointer")}
                        </Button>
                      )}
                    </div>
                  </div>
                );
              })}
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
