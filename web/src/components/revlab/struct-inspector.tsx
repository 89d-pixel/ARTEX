"use client";

import * as React from "react";

import { BinaryIcon, CopyIcon, PlusIcon, SaveIcon, SparklesIcon, Trash2Icon } from "lucide-react";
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

export function StructInspectorPanel({ target, compact = false }: { target: RevlabTarget; compact?: boolean }) {
  const [structs, setStructs] = React.useState<RevlabStructRecord[]>([]);
  const [activeId, setActiveId] = React.useState<string>("");
  const [name, setName] = React.useState("SkillRuntimeState");
  const [baseAddr, setBaseAddr] = React.useState("0x0");
  const [protocolHint, setProtocolHint] = React.useState("binary");
  const [fields, setFields] = React.useState<RevlabStructField[]>([
    { offset: 0, name: "skill_id", type: "uint32", size: 4, endian: "little", verified: false },
    { offset: 4, name: "cooldown_sec", type: "float32", size: 4, endian: "little", verified: false },
  ]);
  const [hexInput, setHexInput] = React.useState("64000000 0000a040");
  const [decoded, setDecoded] = React.useState<RevlabStructDecodeResult | null>(null);
  const [busy, setBusy] = React.useState(false);

  const load = React.useCallback(async () => {
    try {
      const list = await listTargetStructs(target.id);
      setStructs(list);
      if (list.length > 0 && !activeId) {
        const first = list[0];
        setActiveId(first.id);
        setName(first.name);
        setBaseAddr(first.base_addr || "0x0");
        setProtocolHint(first.protocol_hint || "binary");
        setFields(first.fields.length ? first.fields : []);
      }
    } catch {
      /* ignore */
    }
  }, [target.id, activeId]);

  React.useEffect(() => {
    setActiveId("");
    setName("SkillRuntimeState");
    setBaseAddr("0x0");
    setProtocolHint("binary");
    setFields([
      { offset: 0, name: "skill_id", type: "uint32", size: 4, endian: "little", verified: false },
      { offset: 4, name: "cooldown_sec", type: "float32", size: 4, endian: "little", verified: false },
    ]);
    setDecoded(null);
    let cancelled = false;
    void listTargetStructs(target.id)
      .then((list) => {
        if (cancelled) return;
        setStructs(list);
        if (list.length > 0) {
          const first = list[0];
          setActiveId(first.id);
          setName(first.name);
          setBaseAddr(first.base_addr || "0x0");
          setProtocolHint(first.protocol_hint || "binary");
          setFields(first.fields.length ? first.fields : []);
        }
      })
      .catch(() => {
        if (!cancelled) setStructs([]);
      });
    return () => {
      cancelled = true;
    };
  }, [target.id]);

  const selectStruct = (s: RevlabStructRecord) => {
    setActiveId(s.id);
    setName(s.name);
    setBaseAddr(s.base_addr || "0x0");
    setProtocolHint(s.protocol_hint || "binary");
    setFields(s.fields);
    setDecoded(null);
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
      await load();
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
      if (activeId === id) setActiveId("");
      await load();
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
      setDecoded(res);
      if (autoInfer && res.struct_def?.fields?.length) {
        setFields(res.struct_def.fields);
        toast.success(t("Auto-inferred {count} fields from hex", { count: res.struct_def.fields.length }));
      }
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
        <div className="flex items-center justify-between">
          <span className="flex items-center gap-1.5 text-sm font-medium">
            <BinaryIcon className="size-4 text-primary" />
            {t("Memory & Protocol Structs")}
          </span>
          <Button
            size="sm"
            variant="outline"
            className="h-7 px-2 text-xs"
            onClick={() => {
              setActiveId("");
              setName("NewStruct");
              setFields([{ offset: 0, name: "magic", type: "uint32", size: 4, endian: "little" }]);
              setDecoded(null);
            }}
          >
            <PlusIcon className="size-3.5" />
          </Button>
        </div>
        <div className="space-y-1">
          {structs.length === 0 ? (
            <div className="py-4 text-center text-xs text-muted-foreground">{t("No saved structs yet")}</div>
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
                <Button size="icon" variant="ghost" className="size-6" onClick={() => handleDelete(s.id)}>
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

        <div className="min-w-0 space-y-2">
          {fields.map((f, idx) => (
            <div
              key={idx}
              className="grid min-w-0 grid-cols-12 items-center gap-1.5 rounded border border-border/50 bg-muted/20 p-2 text-xs"
            >
              <Input
                value={f.name}
                onChange={(e) =>
                  setFields((prev) => prev.map((it, i) => (i === idx ? { ...it, name: e.target.value } : it)))
                }
                className={compact ? "col-span-6 h-7 w-full min-w-0 text-[11px]" : "col-span-7 h-7 w-full min-w-0 text-[11px] 2xl:col-span-4"}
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
                className={compact ? "col-span-2 size-7 justify-self-end" : "col-span-1 size-7 justify-self-end 2xl:order-last"}
                onClick={() => setFields((prev) => prev.filter((_, i) => i !== idx))}
              >
                <Trash2Icon className="size-3" />
              </Button>
              <div className={compact ? "col-span-6 flex min-w-0 items-center gap-1" : "col-span-6 flex min-w-0 items-center gap-1 2xl:col-span-2"}>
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
              <div className={compact ? "col-span-6 flex min-w-0 items-center gap-1" : "col-span-6 flex min-w-0 items-center gap-1 2xl:col-span-2"}>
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
          ))}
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
          <div className="space-y-2 text-xs">
            <div className="space-y-1">
              {decoded.fields.map((df, i) => (
                <div key={i} className="flex items-center justify-between rounded border border-border/50 bg-muted/20 px-2 py-1">
                  <span className="font-mono text-[11px]">
                    +0x{df.offset.toString(16)} <strong>{df.name}</strong> ({df.type})
                  </span>
                  <Badge variant="secondary" className="font-mono text-[11px]">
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
                onClick={async () => {
                  await copyText(decoded.c_header);
                  toast.success(t("Copied C header"));
                }}
              >
                <CopyIcon className="size-3" />
                {t("Copy C header")}
              </Button>
              <Button
                size="sm"
                variant="outline"
                className="h-7 gap-1 text-[11px]"
                onClick={async () => {
                  await copyText(decoded.python_struct);
                  toast.success(t("Copied Python ctypes"));
                }}
              >
                <CopyIcon className="size-3" />
                {t("Copy Python ctypes")}
              </Button>
            </div>
            <pre className="max-h-40 max-w-full overflow-auto rounded bg-muted/40 p-2 font-mono text-[10px]">
              {decoded.c_header}
            </pre>
          </div>
        )}
      </div>
    </div>
  );
}
