#!/usr/bin/env python3
"""Read-only IDA Pro 9.x batch / idalib export script for ARTEX RevLab.

Exports functions, exports/JNI entry points, strings, and static call-graph
edges as JSON compatible with revlab/callgraph. Never modifies the binary.

Usage (headless idat, space-safe via REVLAB_IDA_OUT):
    TVHEADLESS=1 REVLAB_IDA_OUT=/path/to/out.json idat -A -o/tmp/analysis.i64 -Sbatch_export_callgraph.py /path/to/lib.so

Usage (headless idat with argv):
    idat -A -S"batch_export_callgraph.py /path/to/out.json" /path/to/lib.so

Usage (idalib Python):
    python3 batch_export_callgraph.py /path/to/lib.so /path/to/out.json
"""

import json
import os
import sys


def _get_processor_name() -> str:
    try:
        import ida_ida  # type: ignore

        if hasattr(ida_ida, "inf_get_procname"):
            name = ida_ida.inf_get_procname()
            if name:
                return str(name)
    except Exception:
        pass
    try:
        import idc  # type: ignore

        if hasattr(idc, "INF_PROCNAME"):
            name = idc.get_inf_attr(idc.INF_PROCNAME)
            if name:
                return str(name)
    except Exception:
        pass
    return "unknown"


def _export_from_ida(output_path: str, max_funcs: int = 2000, max_strings: int = 1000) -> dict:
    import ida_auto  # type: ignore
    import ida_funcs  # type: ignore
    import ida_nalt  # type: ignore
    import ida_name  # type: ignore
    import idautils  # type: ignore

    try:
        import ida_hexrays  # type: ignore
    except ImportError:
        ida_hexrays = None

    ida_auto.auto_wait()

    input_path = ida_nalt.get_input_file_path() or "binary"
    input_base = os.path.basename(input_path)

    nodes = []
    edges = []
    jni_entries = []
    func_map = {}

    for idx, ea in enumerate(idautils.Functions()):
        if idx >= max_funcs:
            break
        name = ida_name.get_ea_name(ea) or f"sub_{ea:x}"
        node_id = f"native:{input_base}!0x{ea:x}"
        func_map[ea] = node_id
        nodes.append(
            {
                "id": node_id,
                "name": name,
                "lang": "native",
                "pkg": input_base,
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

    # Decompile JNI entry points when Hex-Rays is available.
    decompiled = {}
    if ida_hexrays is not None:
        try:
            if ida_hexrays.init_hexrays_plugin():
                for entry in jni_entries[:20]:
                    ea = int(entry["addr"], 16)
                    try:
                        cfunc = ida_hexrays.decompile(ea)
                        if cfunc is not None:
                            decompiled[entry["name"]] = str(cfunc)[:8192]
                    except Exception:
                        continue
        except Exception:
            pass

    payload = {
        "input_file": input_path,
        "processor": _get_processor_name(),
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
    # Running inside idat -S...
    try:
        import idc  # type: ignore
    except ImportError:
        idc = None

    if idc is not None:
        out = os.environ.get("REVLAB_IDA_OUT", "").strip()
        if not out:
            argv = getattr(idc, "ARGV", [])
            out = argv[1] if len(argv) > 1 else "ida_callgraph.json"
        exit_code = 0
        try:
            _export_from_ida(out)
        except Exception as exc:
            exit_code = 1
            try:
                with open(out, "w", encoding="utf-8") as fh:
                    json.dump({"error": str(exc)}, fh, ensure_ascii=False)
            except Exception:
                pass
        finally:
            idc.qexit(exit_code)
        return exit_code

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
