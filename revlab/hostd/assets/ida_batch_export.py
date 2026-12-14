#!/usr/bin/env python3
"""Read-only IDA Pro batch / idalib export script for ARTEX RevLab.

Exports prioritized functions (with FUNC_LIB/FUNC_THUNK/segment/origin tags and
bounded FlowChart CFG metrics), exports/JNI entry points, strings + DataRefsTo
string xrefs, static call-graph edges, and on-demand Hex-Rays decompilation
as JSON compatible with revlab/callgraph. Never modifies the input binary.

Usage (headless idat, space-safe via REVLAB_IDA_OUT):
    TVHEADLESS=1 REVLAB_IDA_OUT=/path/to/out.json idat -A -o/path/analysis.i64 -Sbatch_export_callgraph.py /path/to/lib.so
"""

import json
import os
import sys


_STUB_SEGMENTS = frozenset(
    {
        ".plt",
        ".plt.got",
        ".plt.sec",
        "plt",
        "__stubs",
        "__la_symbol_ptr",
        "__auth_stubs",
        "__got",
        ".got",
        ".got.plt",
        ".idata",
        "extern",
        "abs",
        "UNDEF",
    }
)

_STUB_PREFIXES = (
    "j_",
    "__imp_",
    "_start",
    "__libc_csu_",
    "deregister_tm_clones",
    "register_tm_clones",
    "__do_global_dtors_aux",
    "frame_dummy",
    "_init",
    "_fini",
    "__security_check_cookie",
    "__GSHandlerCheck",
)

_SYSLIB_PREFIXES = (
    "std::",
    "_ZSt",
    "_ZNSt",
    "objc_msgSend",
    "__cxa_",
    "__gxx_",
    "__aeabi_",
    "__gnu_",
    "__android_log_",
)

_ENTRY_NAMES = frozenset(
    {
        "main",
        "_main",
        "wmain",
        "WinMain",
        "wWinMain",
        "DllMain",
        "JNI_OnLoad",
        "JNI_OnUnload",
    }
)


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


def _classify_origin(name: str, segment_name: str, is_lib: bool, is_thunk: bool) -> str:
    seg_lower = (segment_name or "").strip().lower()
    if is_thunk or seg_lower in _STUB_SEGMENTS or any(name.startswith(p) for p in _STUB_PREFIXES):
        return "compiler_stub"
    if is_lib or any(name.startswith(p) for p in _SYSLIB_PREFIXES):
        return "system_lib"
    return "app_code"


def _parse_target_specs(raw: str) -> list[str]:
    if not raw:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for part in raw.split(","):
        tok = part.strip()
        if tok and tok not in seen:
            seen.add(tok)
            out.append(tok)
    return out[:64]


def _compute_cfg_metrics(f, max_blocks: int = 500, max_span: int = 2 * 1024 * 1024) -> dict:
    """Compute lightweight CFG metrics via idaapi.FlowChart safely bounded."""
    try:
        import idaapi  # type: ignore
    except Exception:
        return {"bb_count": 0, "edge_count": 0, "max_in_degree": 0}
    if f is None:
        return {"bb_count": 0, "edge_count": 0, "max_in_degree": 0}
    try:
        span = int(f.end_ea) - int(f.start_ea)
        if span <= 0 or span > max_span:
            return {"bb_count": 0, "edge_count": 0, "max_in_degree": 0}
        fc = idaapi.FlowChart(f)
        bb_count = 0
        edge_count = 0
        in_degree: dict[int, int] = {}
        for blk in fc:
            bb_count += 1
            if bb_count > max_blocks:
                break
            for succ in blk.succs():
                edge_count += 1
                sid = int(succ.id)
                in_degree[sid] = in_degree.get(sid, 0) + 1
        max_in = max(in_degree.values()) if in_degree else 0
        return {
            "bb_count": bb_count,
            "edge_count": edge_count,
            "max_in_degree": max_in,
        }
    except Exception:
        return {"bb_count": 0, "edge_count": 0, "max_in_degree": 0}


def _export_from_ida(
    output_path: str,
    max_funcs: int = 2000,
    max_strings: int = 1000,
    max_edges: int = 6000,
) -> dict:
    import ida_auto  # type: ignore
    import ida_funcs  # type: ignore
    import ida_nalt  # type: ignore
    import ida_name  # type: ignore
    import ida_segment  # type: ignore
    import idautils  # type: ignore

    try:
        import ida_hexrays  # type: ignore
    except ImportError:
        ida_hexrays = None

    ida_auto.auto_wait()

    input_path = ida_nalt.get_input_file_path() or "binary"
    input_base = os.path.basename(input_path)

    # 1. Collect exported entry points
    export_eas: set[int] = set()
    exports_out: list[dict] = []
    try:
        for _idx, _ord, ea, ename in idautils.Entries():
            if ea is None:
                continue
            f = ida_funcs.get_func(ea)
            start_ea = int(f.start_ea) if f is not None else int(ea)
            export_eas.add(start_ea)
            if len(exports_out) < 500:
                exports_out.append(
                    {
                        "name": str(ename or ida_name.get_ea_name(start_ea) or f"sub_{start_ea:x}"),
                        "addr": f"0x{start_ea:x}",
                    }
                )
    except Exception:
        pass

    # 2. Collect strings and DataRefsTo string xrefs -> referencing functions
    strings_out: list[dict] = []
    string_xrefs: list[dict] = []
    string_ref_eas: set[int] = set()
    try:
        for s in idautils.Strings():
            if len(strings_out) >= max_strings:
                break
            val = str(s)
            if len(val) < 4:
                continue
            s_ea = int(s.ea)
            refs_for_str: list[dict] = []
            seen_ref_funcs: set[int] = set()
            try:
                ref_eas = list(idautils.DataRefsTo(s_ea))
                if not ref_eas:
                    ref_eas = [x.frm for x in idautils.XrefsTo(s_ea, 0)]
                for ref_ea in ref_eas:
                    ref_fn = ida_funcs.get_func(ref_ea)
                    if ref_fn is None:
                        continue
                    fn_start = int(ref_fn.start_ea)
                    string_ref_eas.add(fn_start)
                    if fn_start in seen_ref_funcs:
                        continue
                    seen_ref_funcs.add(fn_start)
                    fn_name = ida_name.get_ea_name(fn_start) or f"sub_{fn_start:x}"
                    refs_for_str.append(
                        {
                            "func_addr": f"0x{fn_start:x}",
                            "func_name": fn_name,
                            "ref_addr": f"0x{int(ref_ea):x}",
                        }
                    )
                    if len(refs_for_str) >= 16:
                        break
            except Exception:
                pass
            val_trimmed = val[:256]
            strings_out.append(
                {
                    "addr": f"0x{s_ea:x}",
                    "value": val_trimmed,
                    "ref_count": len(refs_for_str),
                }
            )
            if refs_for_str:
                string_xrefs.append(
                    {
                        "addr": f"0x{s_ea:x}",
                        "value": val_trimmed,
                        "refs": refs_for_str,
                    }
                )
    except Exception:
        pass

    # 3. Resolve optional on-demand decompile targets (REVLAB_IDA_DECOMPILE_ADDRS)
    requested_specs = _parse_target_specs(os.environ.get("REVLAB_IDA_DECOMPILE_ADDRS", ""))
    requested_eas: list[int] = []
    requested_ea_set: set[int] = set()
    requested_names_lower: set[str] = set()
    for spec in requested_specs:
        resolved_ea = None
        try:
            if spec.lower().startswith("0x") or spec.isdigit():
                raw_ea = int(spec, 0)
                fn = ida_funcs.get_func(raw_ea)
                resolved_ea = int(fn.start_ea) if fn is not None else raw_ea
        except ValueError:
            resolved_ea = None
        if resolved_ea is None:
            try:
                ea_by_name = ida_name.get_name_ea_simple(spec)
                badaddr = getattr(ida_nalt, "BADADDR", None)
                if badaddr is None:
                    import idaapi  # type: ignore

                    badaddr = idaapi.BADADDR
                if ea_by_name != badaddr:
                    fn = ida_funcs.get_func(ea_by_name)
                    resolved_ea = int(fn.start_ea) if fn is not None else int(ea_by_name)
            except Exception:
                resolved_ea = None
        if resolved_ea is not None:
            if resolved_ea not in requested_ea_set:
                requested_ea_set.add(resolved_ea)
                requested_eas.append(resolved_ea)
        else:
            requested_names_lower.add(spec.lower())

    # 4. Enumerate all functions, tag noise/origin, and prioritize instead of blind linear slicing
    func_lib_flag = getattr(ida_funcs, "FUNC_LIB", 0x4)
    func_thunk_flag = getattr(ida_funcs, "FUNC_THUNK", 0x80)

    candidates: list[tuple[int, int, dict]] = []
    jni_entries: list[dict] = []
    all_func_count = 0

    for ea in idautils.Functions():
        all_func_count += 1
        ea_int = int(ea)
        f = ida_funcs.get_func(ea_int)
        name = ida_name.get_ea_name(ea_int) or f"sub_{ea_int:x}"
        flags = int(getattr(f, "flags", 0)) if f is not None else 0
        is_lib = bool(flags & func_lib_flag)
        is_thunk = bool(flags & func_thunk_flag)

        seg_name = ""
        try:
            seg = ida_segment.getseg(ea_int)
            if seg is not None:
                seg_name = ida_segment.get_segm_name(seg) or ""
        except Exception:
            seg_name = ""

        origin = _classify_origin(name, seg_name, is_lib, is_thunk)
        is_jni = name.startswith("Java_") or name == "JNI_OnLoad"
        if is_jni:
            jni_entries.append({"name": name, "addr": f"0x{ea_int:x}"})

        if name.lower() in requested_names_lower and ea_int not in requested_ea_set:
            requested_ea_set.add(ea_int)
            requested_eas.append(ea_int)

        is_priority_entry = (
            ea_int in requested_ea_set
            or ea_int in export_eas
            or is_jni
            or name in _ENTRY_NAMES
        )
        has_str_ref = ea_int in string_ref_eas

        if is_priority_entry:
            tier = 0
        elif origin == "app_code" and has_str_ref:
            tier = 1
        elif origin == "app_code":
            tier = 2
        elif origin == "system_lib":
            tier = 3
        else:
            tier = 4

        meta = {
            "ea": ea_int,
            "name": name,
            "is_lib": is_lib,
            "is_thunk": is_thunk,
            "segment_name": seg_name,
            "origin": origin,
            "has_string_xref": has_str_ref,
            "size": (int(f.end_ea) - int(f.start_ea)) if f is not None else 0,
        }
        candidates.append((tier, ea_int, meta))

    candidates.sort(key=lambda item: (item[0], item[1]))
    selected = candidates[:max_funcs]

    nodes: list[dict] = []
    func_map: dict[int, str] = {}
    for _tier, ea_int, meta in selected:
        node_id = f"native:{input_base}!0x{ea_int:x}"
        func_map[ea_int] = node_id
        f = ida_funcs.get_func(ea_int)
        cfg = _compute_cfg_metrics(f)
        nodes.append(
            {
                "id": node_id,
                "name": meta["name"],
                "lang": "native",
                "pkg": input_base,
                "addr": f"0x{ea_int:x}",
                "size": meta["size"],
                "is_lib": meta["is_lib"],
                "is_thunk": meta["is_thunk"],
                "segment_name": meta["segment_name"],
                "origin": meta["origin"],
                "bb_count": cfg["bb_count"],
                "edge_count": cfg["edge_count"],
                "max_in_degree": cfg["max_in_degree"],
            }
        )

    # 5. Static call edges between selected functions
    edges: list[dict] = []
    seen_edges: set[tuple[str, str]] = set()
    for ea_int, src_id in func_map.items():
        if len(edges) >= max_edges:
            break
        f = ida_funcs.get_func(ea_int)
        if f is None:
            continue
        for head in idautils.Heads(f.start_ea, f.end_ea):
            for xref in idautils.CodeRefsFrom(head, False):
                dst_func = ida_funcs.get_func(xref)
                if dst_func is None:
                    continue
                dst_id = func_map.get(int(dst_func.start_ea))
                if not dst_id or dst_id == src_id:
                    continue
                key = (src_id, dst_id)
                if key not in seen_edges:
                    seen_edges.add(key)
                    edges.append({"src_id": src_id, "dst_id": dst_id, "kind": "static"})
                    if len(edges) >= max_edges:
                        break
            if len(edges) >= max_edges:
                break

    # 6. On-demand + JNI Hex-Rays decompilation
    decompiled: dict[str, str] = {}
    decompiled_jni: dict[str, str] = {}
    if ida_hexrays is not None:
        try:
            if ida_hexrays.init_hexrays_plugin():
                # Build ordered decompile target list: explicit requests first, then JNI entries
                targets_to_decompile: list[tuple[int, str, bool]] = []
                seen_dec: set[int] = set()
                for req_ea in requested_eas[:40]:
                    if req_ea not in seen_dec:
                        seen_dec.add(req_ea)
                        nm = ida_name.get_ea_name(req_ea) or f"sub_{req_ea:x}"
                        is_j = nm.startswith("Java_") or nm == "JNI_OnLoad"
                        targets_to_decompile.append((req_ea, nm, is_j))
                for entry in jni_entries[:20]:
                    ea_j = int(entry["addr"], 16)
                    if ea_j not in seen_dec:
                        seen_dec.add(ea_j)
                        targets_to_decompile.append((ea_j, entry["name"], True))
                # If neither requested targets nor JNI entries exist (e.g. PE/Mach-O/stripped ELF),
                # decompile top non-lib exported/app_code entry functions for immediate context.
                if not targets_to_decompile:
                    for _tier, ea_int, meta in selected[:10]:
                        if meta["origin"] == "app_code" and ea_int not in seen_dec:
                            seen_dec.add(ea_int)
                            targets_to_decompile.append((ea_int, meta["name"], False))

                for ea_t, nm_t, is_j in targets_to_decompile:
                    try:
                        cfunc = ida_hexrays.decompile(ea_t)
                        if cfunc is not None:
                            code_str = str(cfunc)[:16384]
                            key = nm_t if nm_t not in decompiled else f"{nm_t}@0x{ea_t:x}"
                            decompiled[key] = code_str
                            if is_j:
                                decompiled_jni[nm_t] = code_str[:8192]
                    except Exception:
                        continue
        except Exception:
            pass

    payload = {
        "input_file": input_path,
        "processor": _get_processor_name(),
        "total_function_count": all_func_count,
        "function_count": len(nodes),
        "edge_count": len(edges),
        "jni_entries": jni_entries,
        "exports": exports_out,
        "nodes": nodes,
        "edges": edges,
        "strings": strings_out,
        "string_xrefs": string_xrefs,
        "requested_decompile_targets": requested_specs,
        "decompiled": decompiled,
        "decompiled_jni": decompiled_jni,
    }
    with open(output_path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2)
    return payload


def _save_idb_if_requested() -> None:
    if os.environ.get("REVLAB_IDA_SAVE_IDB", "").strip() != "1":
        return
    try:
        import ida_loader  # type: ignore

        idb_path = ida_loader.get_path(ida_loader.PATH_TYPE_IDB)
        if idb_path:
            ida_loader.save_database(idb_path, 0)
    except Exception:
        pass


def _main() -> int:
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
            _save_idb_if_requested()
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

    if len(sys.argv) < 3:
        sys.stderr.write("usage: batch_export_callgraph.py <binary> <output.json>\n")
        return 2
    binary_path, out_path = sys.argv[1], sys.argv[2]
    import idapro  # type: ignore

    idapro.open_database(binary_path, run_auto_analysis=True)
    try:
        _export_from_ida(out_path)
    finally:
        save_flag = os.environ.get("REVLAB_IDA_SAVE_IDB", "").strip() == "1"
        idapro.close_database(save=save_flag)
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
