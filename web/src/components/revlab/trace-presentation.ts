import type { CallGraphTraceSample } from "./types";
export type TracePresentation = CallGraphTraceSample & { raw?: string };
const text = (v: unknown) =>
  typeof v === "string" ? v : typeof v === "number" || typeof v === "boolean" ? String(v) : undefined;
const strings = (v: unknown) =>
  Array.isArray(v) ? v.map(text).filter((s): s is string => s !== undefined) : undefined;
export function presentTrace(value: unknown): TracePresentation {
  if (value == null) return {};
  if (typeof value !== "object") return { raw: text(value) };
  if (Array.isArray(value)) return { raw: JSON.stringify(value) };
  const row = value as Record<string, unknown>;
  const sample: TracePresentation = {
    id: text(row.id),
    timestamp: typeof row.timestamp === "number" || typeof row.timestamp === "string" ? row.timestamp : undefined,
    thread: text(row.thread),
    hook_engine: text(row.hook_engine),
    args: strings(row.args),
    ret: text(row.ret),
    stack: strings(row.stack),
  };
  // Preserve older or tool-specific observations without inventing argument meanings.
  const known = new Set(["id", "timestamp", "thread", "hook_engine", "args", "ret", "stack"]);
  const other = Object.fromEntries(Object.entries(row).filter(([k, v]) => !known.has(k) && v != null));
  if (Object.keys(other).length) sample.raw = JSON.stringify(other, null, 2);
  if (Array.isArray(row.stack) && row.stack.some((x) => x && typeof x === "object"))
    sample.raw = JSON.stringify({ observations: other, stack: row.stack }, null, 2);
  if (Array.isArray(row.args) && row.args.some((x) => x && typeof x === "object"))
    sample.raw = JSON.stringify({ observations: other, args: row.args, stack: row.stack }, null, 2);
  return sample;
}
export function traceHasBody(s: TracePresentation) {
  return Boolean(s.raw?.trim() || s.ret !== undefined || s.args?.length || s.stack?.length);
}
export function rawNodeIdentity(n: {
  module_name?: string;
  symbol?: string;
  address?: string;
  class_name?: string;
  label: string;
}) {
  const value = n.symbol || n.address;
  if (n.module_name && value) return value.includes(n.module_name + "!") ? value : n.module_name + "!" + value;
  return n.symbol || (n.class_name ? n.class_name + "." + n.label : n.address || n.label);
}
