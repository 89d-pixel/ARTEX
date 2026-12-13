# Read-only Ghidra analyzeHeadless postScript for ARTEX RevLab.
# Exports functions, imports/exports/JNI entries, defined strings, and static
# call edges as JSON to the path specified by env var REVLAB_GHIDRA_OUT.
# Compatible with Ghidra's Jython (Python 2.7) and PyGhidra (Python 3).

import json
import os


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

    max_funcs = 2000
    max_edges = 4000
    max_strings = 1000

    nodes = []
    func_map = {}
    jni_entries = []
    exports = []
    imports = []

    idx = 0
    fn_iter = fm.getFunctions(True)
    while fn_iter.hasNext() and idx < max_funcs:
        fn = fn_iter.next()
        entry = fn.getEntryPoint()
        addr_hex = "0x" + str(entry)
        name = str(fn.getName())
        node_id = "native:%s!%s" % (prog_name, addr_hex)
        func_map[str(entry)] = node_id
        nodes.append(
            {
                "id": node_id,
                "name": name,
                "lang": "native",
                "pkg": prog_name,
                "addr": addr_hex,
                "is_thunk": bool(fn.isThunk()),
            }
        )
        if name.startswith("Java_") or name == "JNI_OnLoad":
            jni_entries.append({"name": name, "addr": addr_hex})
        idx += 1

    # Exports and external imports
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
            sym = symtab.getPrimarySymbol(ep)
            if sym is not None:
                exports.append({"name": str(sym.getName()), "addr": "0x" + str(ep)})
    except Exception:
        pass

    # Static call edges between indexed functions
    edges = []
    seen_edges = set()
    fn_iter2 = fm.getFunctions(True)
    while fn_iter2.hasNext() and len(edges) < max_edges:
        fn = fn_iter2.next()
        src_id = func_map.get(str(fn.getEntryPoint()))
        if not src_id:
            continue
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

    # Defined strings
    strings_out = []
    try:
        data_iter = listing.getDefinedData(True)
        while data_iter.hasNext() and len(strings_out) < max_strings:
            d = data_iter.next()
            if d.hasStringValue():
                val = d.getDefaultValueRepresentation()
                if val is not None:
                    s = str(val).strip('"')
                    if len(s) >= 4:
                        strings_out.append(
                            {"addr": "0x" + str(d.getAddress()), "value": s[:256]}
                        )
    except Exception:
        pass

    payload = {
        "program": prog_name,
        "language": lang_id,
        "function_count": len(nodes),
        "edge_count": len(edges),
        "jni_entries": jni_entries,
        "imports": imports,
        "exports": exports,
        "nodes": nodes,
        "edges": edges,
        "strings": strings_out,
    }
    with open(out_path, "w") as fh:
        json.dump(payload, fh, indent=2)


_run()
