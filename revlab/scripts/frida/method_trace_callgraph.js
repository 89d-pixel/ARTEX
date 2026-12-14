"use strict";

/**
 * Authorized call-graph observation template for Frida 16 & 17+.
 *
 * Emits JSON messages compatible with revlab/callgraph.DynamicHit so
 * observed runtime method edges can be highlighted on the static call graph.
 * Configure targetClasses / targetExports via rpc.exports.configure().
 */

const config = {
  targetClasses: [],
  targetExports: [],
  maxEvents: 500,
};

let emitted = 0;

function emitHit(srcId, dstId, kind, sampleArgs, meta) {
  if (emitted >= config.maxEvents) {
    return;
  }
  emitted += 1;
  const now = Date.now();
  const extra = meta || {};
  send({
    type: "revlab_dynamic_hit",
    src_id: srcId || "",
    dst_id: dstId,
    kind: kind || "dynamic",
    count: 1,
    timestamp: new Date(now).toISOString(),
    timestamp_ms: now,
    sample_args: String(sampleArgs || "").slice(0, 256),
    src_name: extra.src_name || "",
    src_lang: extra.src_lang || "",
    src_pkg: extra.src_pkg || "",
    dst_name: extra.dst_name || "",
    dst_lang: extra.dst_lang || "",
    dst_pkg: extra.dst_pkg || "",
  });
}

function findExportCompat(moduleName, exportName) {
  if (!exportName) {
    return null;
  }
  if (moduleName) {
    try {
      const mod = Process.findModuleByName(moduleName);
      if (mod && typeof mod.findExportByName === "function") {
        const ptr = mod.findExportByName(exportName);
        if (ptr && !ptr.isNull()) {
          return ptr;
        }
      }
    } catch (_err) {}
  }
  try {
    if (typeof Module.findGlobalExportByName === "function") {
      const gptr = Module.findGlobalExportByName(exportName);
      if (gptr && !gptr.isNull()) {
        return gptr;
      }
    }
  } catch (_err) {}
  try {
    if (typeof Module.findExportByName === "function") {
      const lptr = Module.findExportByName(moduleName || null, exportName);
      if (lptr && !lptr.isNull()) {
        return lptr;
      }
    }
  } catch (_err) {}
  return null;
}

function attachJavaClass(className) {
  if (typeof Java === "undefined" || !Java.available) {
    send({
      type: "revlab_trace_warning",
      target: className,
      warning: "Java bridge unavailable (Frida 17 requires frida-java-bridge)",
    });
    return;
  }
  Java.perform(() => {
    try {
      const cls = Java.use(className);
      const methods = cls.class.getDeclaredMethods();
      const seen = new Set();
      for (let i = 0; i < methods.length; i += 1) {
        const methodName = methods[i].getName();
        if (seen.has(methodName) || !cls[methodName]) {
          continue;
        }
        seen.add(methodName);
        const overloads = cls[methodName].overloads || [];
        for (let j = 0; j < overloads.length; j += 1) {
          const ov = overloads[j];
          ov.implementation = function observedMethod() {
            const dstId = `java:${className}.${methodName}`;
            const argSummary = Array.prototype.slice
              .call(arguments, 0, 4)
              .map((v) => (v === null || v === undefined ? String(v) : String(v).slice(0, 48)))
              .join(", ");
            emitHit("runtime:caller", dstId, "dynamic", argSummary, {
              src_name: "caller",
              src_lang: "java",
              dst_name: `${className}.${methodName}`,
              dst_lang: "java",
              dst_pkg: className,
            });
            return ov.apply(this, arguments);
          };
        }
      }
    } catch (err) {
      send({ type: "revlab_trace_error", target: className, error: String(err) });
    }
  });
}

function attachNativeExport(moduleName, exportName) {
  try {
    const addr = findExportCompat(moduleName || null, exportName);
    if (!addr || addr.isNull()) {
      return;
    }
    const modLabel = moduleName || "global";
    const dstId = moduleName ? `native:${moduleName}!${exportName}` : `native:${exportName}`;
    Interceptor.attach(addr, {
      onEnter(args) {
        emitHit(
          `native:${modLabel}`,
          dstId,
          "jni",
          `a0=${args[0]} a1=${args[1]}`,
          {
            src_name: modLabel,
            src_lang: "native",
            src_pkg: moduleName || "",
            dst_name: exportName,
            dst_lang: "native",
            dst_pkg: moduleName || "",
          }
        );
      },
    });
  } catch (err) {
    send({ type: "revlab_trace_error", target: exportName, error: String(err) });
  }
}

rpc.exports = {
  configure(opts) {
    if (opts && Array.isArray(opts.targetClasses)) {
      config.targetClasses = opts.targetClasses.slice(0, 64);
    }
    if (opts && Array.isArray(opts.targetExports)) {
      config.targetExports = opts.targetExports.slice(0, 64);
    }
    if (opts && typeof opts.maxEvents === "number" && opts.maxEvents > 0) {
      config.maxEvents = Math.min(opts.maxEvents, 5000);
    }
    for (const cls of config.targetClasses) {
      attachJavaClass(cls);
    }
    for (const exp of config.targetExports) {
      attachNativeExport(exp.module || null, exp.name);
    }
    return { ok: true, classes: config.targetClasses.length, exports: config.targetExports.length };
  },
};
