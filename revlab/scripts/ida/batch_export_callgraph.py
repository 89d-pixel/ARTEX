#!/usr/bin/env python3
"""Read-only IDA Pro 9.5 batch / idalib export script for ARTEX RevLab.

Exports functions, exports/JNI entry points, strings, and static call-graph
edges as JSON compatible with revlab/callgraph. Never modifies the binary.

Usage (headless idat):
    idat -A -S"batch_export_callgraph.py /path/to/out.json" /path/to/lib.so

Usage (idalib Python):
    python3 batch_export_callgraph.py /path/to/lib.so /path/to/out.json
"""

import json
import os
import sys


def _export_from_ida(output_path: str, max_funcs: int = 2000, max_strings: int = 1000) -> dict:
    import ida_auto
    import ida_funcs
    import ida_hexrays
    import ida_nalt
    import ida_name
    import idautils
    import idc

    ida_auto.auto_wait()

    nodes = []
    edges = []
    jni_entries = []
    func_map = {}

    for idx, ea in enumerate(idautils.Functions()):
        if idx >= max_funcs:
            break
        name = ida_name.get_ea_name(ea) or f"sub_{ea:x}"
        node_id = f"native:0x{ea:x}"
        func_map[ea] = node_id
        nodes.append(
            {
                "id": node_id,
                "name": name,
                "lang": "native",
                "pkg": os.path.basename(ida_nalt.get_input_file_path() or "binary"),
                "addr": f"0x{ea:x}",
            }
        )
        if name.startswith("Java_") or name == "JNI_OnLoad":
            jni_entries.append({"name": name, "addr": f"0x{ea:x}"})

    # Collect static call edges between indexed functions.
    seen_edges = set()
    for ea, src_id in func_map.items():
        f = ida_funcs.get_func(ea)
        if f is None:
            continue
        for head in idautils.Heads(f.start_ea, f.end_ea):
            for xref in idautils.CodeRefsFrom(head, False):
                dst_func = ida_funcs.get_func(xref)
                if dst_func is None:
                    continue
                dst_id = func_map.get(dst_func.start_ea)
                if not dst_id or dst_id == src_id:
                    continue
                key = (src_id, dst_id)
                if key not in seen_edges:
                    seen_edges.add(key)
                    edges.append({"src_id": src_id, "dst_id": dst_id, "kind": "static"})

    strings_out = []
    for idx, s in enumerate(idautils.Strings()):
        if idx >= max_strings:
            break
        val = str(s)
        if len(val) >= 4:
            strings_out.append({"addr": f"0x{s.ea:x}", "value": val[:256]})

    # Decompile JNI entry points when Hex-Rays is available (goomba runs automatically in IDA 9.5).
    decompiled = {}
    if ida_hexrays.init_hexrays_plugin():
        for entry in jni_entries[:20]:
            ea = int(entry["addr"], 16)
            try:
                cfunc = ida_hexrays.decompile(ea)
                if cfunc is not None:
                    decompiled[entry["name"]] = str(cfunc)[:8192]
            except Exception:
                continue

    payload = {
        "input_file": ida_nalt.get_input_file_path(),
        "processor": idc.get_inf_attr(idc.INF_PROCNAME),
        "function_count": len(nodes),
        "edge_count": len(edges),
        "jni_entries": jni_entries,
        "nodes": nodes,
        "edges": edges,
        "strings": strings_out,
        "decompiled_jni": decompiled,
    }
    with open(output_path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2)
    return payload


def _main() -> int:
    # Running inside idat -S"script.py out.json"
    try:
        import idc  # type: ignore

        out = idc.ARGV[1] if len(idc.ARGV) > 1 else "ida_callgraph.json"
        _export_from_ida(out)
        idc.qexit(0)
        return 0
    except ImportError:
        pass

    # Standalone idalib mode
    if len(sys.argv) < 3:
        sys.stderr.write("usage: batch_export_callgraph.py <binary> <output.json>\n")
        return 2
    binary_path, out_path = sys.argv[1], sys.argv[2]
    import idapro  # type: ignore

    idapro.open_database(binary_path, run_auto_analysis=True)
    try:
        _export_from_ida(out_path)
    finally:
        idapro.close_database(save=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
