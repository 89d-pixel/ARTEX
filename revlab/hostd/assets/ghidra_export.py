# Read-only Ghidra analyzeHeadless postScript for ARTEX RevLab.
# Exports prioritized functions (with thunk/external/segment/origin tags and
# bounded CFG metrics), imports/exports/JNI entries, defined strings + string
# xrefs, static call edges, and optional on-demand decompilation as JSON to
# REVLAB_GHIDRA_OUT.
# Compatible with Ghidra's Jython (Python 2.7) and PyGhidra (Python 3).

import json
import os


_STUB_SEGMENTS = set([
    ".plt", ".plt.got", ".plt.sec", "plt", "__stubs", "__la_symbol_ptr",
    "__auth_stubs", "__got", ".got", ".got.plt", ".idata", "external", "extern",
])

_STUB_PREFIXES = (
    "j_", "__imp_", "_start", "__libc_csu_", "deregister_tm_clones",
    "register_tm_clones", "__do_global_dtors_aux", "frame_dummy", "_init", "_fini",
)

_SYSLIB_PREFIXES = (
    "std::", "_ZSt", "_ZNSt", "objc_msgSend", "__cxa_", "__gxx_", "__aeabi_",
)

_ENTRY_NAMES = set([
    "main", "_main", "wmain", "WinMain", "wWinMain", "DllMain",
    "JNI_OnLoad", "JNI_OnUnload",
])


def _classify_origin(name, seg_name, is_thunk, is_external):
    seg_lower = (seg_name or "").strip().lower()
    if is_thunk or seg_lower in _STUB_SEGMENTS or any(name.startswith(p) for p in _STUB_PREFIXES):
        return "compiler_stub"
    if is_external or any(name.startswith(p) for p in _SYSLIB_PREFIXES):
        return "system_lib"
    return "app_code"


def _parse_target_specs(raw):
    if not raw:
        return []
    out = []
    seen = set()
    for part in raw.split(","):
        tok = part.strip()
        if tok and tok not in seen:
            seen.add(tok)
            out.append(tok)
    return out[:64]


def _normalize_hex_addr(addr_str):
    s = str(addr_str).strip()
    if s.startswith("0x") or s.startswith("0X"):
        return s.lower()
    # Strip Ghidra address space prefix like "ram:00101234"
    if ":" in s:
        s = s.split(":", 1)[1]
    try:
        return "0x%x" % int(s, 16)
    except Exception:
        return "0x" + s


def _compute_cfg_metrics(prog, fn, bb_model, mon):
    if bb_model is None or fn is None:
        return {"bb_count": 0, "edge_count": 0, "max_in_degree": 0}
    try:
        body = fn.getBody()
        if body is None or body.getNumAddresses() > (2 * 1024 * 1024):
            return {"bb_count": 0, "edge_count": 0, "max_in_degree": 0}
        it = bb_model.getCodeBlocksContaining(body, mon)
        bb_count = 0
        edge_count = 0
        in_degree = {}
        while it.hasNext() and bb_count < 500:
            blk = it.next()
            bb_count += 1
            dest_it = blk.getDestinations(mon)
            while dest_it.hasNext():
                dest = dest_it.next()
                d_addr = str(dest.getDestinationAddress())
                edge_count += 1
                in_degree[d_addr] = in_degree.get(d_addr, 0) + 1
        max_in = max(in_degree.values()) if in_degree else 0
        return {"bb_count": bb_count, "edge_count": edge_count, "max_in_degree": max_in}
    except Exception:
        return {"bb_count": 0, "edge_count": 0, "max_in_degree": 0}


def _run():
    out_path = os.environ.get("REVLAB_GHIDRA_OUT", "").strip()
    if not out_path:
        try:
            args = getScriptArgs()
            if args and len(args) > 0:
                out_path = str(args[0])
        except Exception:
            pass
    if not out_path:
        out_path = "ghidra_export.json"

    prog = currentProgram
    if prog is None:
        with open(out_path, "w") as fh:
            json.dump({"error": "no currentProgram loaded"}, fh)
        return

    prog_name = str(prog.getName())
    lang_id = str(prog.getLanguageID())
    fm = prog.getFunctionManager()
    symtab = prog.getSymbolTable()
    listing = prog.getListing()
    ref_mgr = prog.getReferenceManager()
    memory = prog.getMemory()

    max_funcs = 2000
    max_edges = 6000
    max_strings = 1000

    # 1. Exports and external imports
    exports = []
    export_addrs = set()
    imports = []
    try:
        ext_iter = symtab.getExternalSymbols()
        while ext_iter.hasNext() and len(imports) < 500:
            sym = ext_iter.next()
            imports.append(str(sym.getName()))
    except Exception:
        pass

    try:
        ep_iter = symtab.getExternalEntryPointIterator()
        while ep_iter.hasNext() and len(exports) < 500:
            ep = ep_iter.next()
            ep_hex = _normalize_hex_addr(ep)
            export_addrs.add(ep_hex)
            sym = symtab.getPrimarySymbol(ep)
            if sym is not None:
                exports.append({"name": str(sym.getName()), "addr": ep_hex})
    except Exception:
        pass

    # 2. Defined strings and string_xrefs -> referencing functions
    strings_out = []
    string_xrefs = []
    string_ref_func_addrs = set()
    try:
        data_iter = listing.getDefinedData(True)
        while data_iter.hasNext() and len(strings_out) < max_strings:
            d = data_iter.next()
            if not d.hasStringValue():
                continue
            val = d.getDefaultValueRepresentation()
            if val is None:
                continue
            s = str(val).strip('"')
            if len(s) < 4:
                continue
            d_addr = d.getAddress()
            d_hex = _normalize_hex_addr(d_addr)
            refs_for_str = []
            seen_ref_funcs = set()
            try:
                ref_iter = ref_mgr.getReferencesTo(d_addr)
                while ref_iter.hasNext() and len(refs_for_str) < 16:
                    ref = ref_iter.next()
                    from_addr = ref.getFromAddress()
                    ref_fn = fm.getFunctionContaining(from_addr)
                    if ref_fn is None:
                        continue
                    fn_hex = _normalize_hex_addr(ref_fn.getEntryPoint())
                    string_ref_func_addrs.add(fn_hex)
                    if fn_hex in seen_ref_funcs:
                        continue
                    seen_ref_funcs.add(fn_hex)
                    refs_for_str.append({
                        "func_addr": fn_hex,
                        "func_name": str(ref_fn.getName()),
                        "ref_addr": _normalize_hex_addr(from_addr),
                    })
            except Exception:
                pass
            s_trimmed = s[:256]
            strings_out.append({
                "addr": d_hex,
                "value": s_trimmed,
                "ref_count": len(refs_for_str),
            })
            if refs_for_str:
                string_xrefs.append({
                    "addr": d_hex,
                    "value": s_trimmed,
                    "refs": refs_for_str,
                })
    except Exception:
        pass

    # 3. Parse optional on-demand decompile targets (REVLAB_GHIDRA_DECOMPILE_ADDRS)
    requested_specs = _parse_target_specs(os.environ.get("REVLAB_GHIDRA_DECOMPILE_ADDRS", ""))
    requested_addr_set = set()
    requested_name_set = set()
    for spec in requested_specs:
        if spec.lower().startswith("0x") or spec.isdigit():
            try:
                requested_addr_set.add("0x%x" % int(spec, 0))
                continue
            except Exception:
                pass
        requested_name_set.add(spec.lower())

    # 4. Enumerate all functions, tag metadata, and prioritize over blind address slicing
    candidates = []
    jni_entries = []
    all_func_count = 0
    fn_iter = fm.getFunctions(True)
    while fn_iter.hasNext():
        fn = fn_iter.next()
        all_func_count += 1
        entry = fn.getEntryPoint()
        addr_hex = _normalize_hex_addr(entry)
        name = str(fn.getName())
        is_thunk = bool(fn.isThunk())
        is_external = False
        try:
            is_external = bool(fn.isExternal())
        except Exception:
            is_external = False

        seg_name = ""
        try:
            blk = memory.getBlock(entry)
            if blk is not None:
                seg_name = str(blk.getName())
        except Exception:
            seg_name = ""

        origin = _classify_origin(name, seg_name, is_thunk, is_external)
        is_jni = name.startswith("Java_") or name == "JNI_OnLoad"
        if is_jni:
            jni_entries.append({"name": name, "addr": addr_hex})

        is_requested = (addr_hex in requested_addr_set) or (name.lower() in requested_name_set)
        is_priority = is_requested or (addr_hex in export_addrs) or is_jni or (name in _ENTRY_NAMES)
        has_str_ref = addr_hex in string_ref_func_addrs

        if is_priority:
            tier = 0
        elif origin == "app_code" and has_str_ref:
            tier = 1
        elif origin == "app_code":
            tier = 2
        elif origin == "system_lib":
            tier = 3
        else:
            tier = 4

        try:
            sort_key = int(entry.getOffset())
        except Exception:
            sort_key = all_func_count

        candidates.append((tier, sort_key, {
            "fn": fn,
            "entry_key": str(entry),
            "addr_hex": addr_hex,
            "name": name,
            "is_thunk": is_thunk,
            "is_external": is_external,
            "segment_name": seg_name,
            "origin": origin,
            "is_requested": is_requested,
            "is_jni": is_jni,
        }))

    candidates.sort(key=lambda item: (item[0], item[1]))
    selected = candidates[:max_funcs]

    bb_model = None
    try:
        from ghidra.program.model.block import BasicBlockModel  # type: ignore

        bb_model = BasicBlockModel(prog)
    except Exception:
        bb_model = None

    nodes = []
    func_map = {}
    selected_fns = []
    for _tier, _sk, meta in selected:
        fn = meta["fn"]
        addr_hex = meta["addr_hex"]
        node_id = "native:%s!%s" % (prog_name, addr_hex)
        func_map[meta["entry_key"]] = node_id
        selected_fns.append((node_id, meta))
        cfg = _compute_cfg_metrics(prog, fn, bb_model, monitor)
        nodes.append({
            "id": node_id,
            "name": meta["name"],
            "lang": "native",
            "pkg": prog_name,
            "addr": addr_hex,
            "is_thunk": meta["is_thunk"],
            "is_external": meta["is_external"],
            "segment_name": meta["segment_name"],
            "origin": meta["origin"],
            "bb_count": cfg["bb_count"],
            "edge_count": cfg["edge_count"],
            "max_in_degree": cfg["max_in_degree"],
        })

    # 5. Static call edges between selected functions
    edges = []
    seen_edges = set()
    for src_id, meta in selected_fns:
        if len(edges) >= max_edges:
            break
        fn = meta["fn"]
        try:
            callees = fn.getCalledFunctions(monitor)
            for callee in callees:
                dst_id = func_map.get(str(callee.getEntryPoint()))
                if not dst_id or dst_id == src_id:
                    continue
                key = (src_id, dst_id)
                if key not in seen_edges:
                    seen_edges.add(key)
                    edges.append({"src_id": src_id, "dst_id": dst_id, "kind": "static"})
                    if len(edges) >= max_edges:
                        break
        except Exception:
            continue

    # 6. Optional on-demand decompilation via DecompInterface
    decompiled = {}
    decompile_targets = []
    seen_dec = set()
    for _src_id, meta in selected_fns:
        if meta["is_requested"] and meta["addr_hex"] not in seen_dec:
            seen_dec.add(meta["addr_hex"])
            decompile_targets.append(meta)
            if len(decompile_targets) >= 30:
                break
    for _src_id, meta in selected_fns:
        if meta["is_jni"] and meta["addr_hex"] not in seen_dec and len(decompile_targets) < 30:
            seen_dec.add(meta["addr_hex"])
            decompile_targets.append(meta)

    if decompile_targets:
        try:
            from ghidra.app.decompiler import DecompInterface  # type: ignore

            decomp = DecompInterface()
            decomp.openProgram(prog)
            try:
                for meta in decompile_targets:
                    try:
                        res = decomp.decompileFunction(meta["fn"], 30, monitor)
                        if res is not None and res.decompileCompleted():
                            df = res.getDecompiledFunction()
                            if df is not None:
                                c_code = str(df.getC())
                                if c_code:
                                    k = meta["name"]
                                    if k in decompiled:
                                        k = "%s@%s" % (k, meta["addr_hex"])
                                    decompiled[k] = c_code[:16384]
                    except Exception:
                        continue
            finally:
                decomp.dispose()
        except Exception:
            pass

    payload = {
        "program": prog_name,
        "language": lang_id,
        "total_function_count": all_func_count,
        "function_count": len(nodes),
        "edge_count": len(edges),
        "jni_entries": jni_entries,
        "imports": imports,
        "exports": exports,
        "nodes": nodes,
        "edges": edges,
        "strings": strings_out,
        "string_xrefs": string_xrefs,
        "requested_decompile_targets": requested_specs,
        "decompiled": decompiled,
    }
    with open(out_path, "w") as fh:
        json.dump(payload, fh, indent=2)


_run()
