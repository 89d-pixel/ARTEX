"use strict";

/**
 * Authorized call-graph observation template for Frida 17+.
 *
 * Emits newline-delimited JSON compatible with revlab/callgraph.DynamicHit so
 * observed runtime method edges can be highlighted on the static call graph.
 * Configure TARGET_CLASSES / TARGET_EXPORTS via rpc.exports.configure().
 */

const config = {
  targetClasses: [],
  targetExports: [],
  maxEvents: 500,
};

let emitted = 0;

function emitHit(srcId, dstId, kind, sampleArgs) {
  if (emitted >= config.maxEvents) {
    return;
  }
  emitted += 1;
  send({
    type: "revlab_dynamic_hit",
    src_id: srcId,
    dst_id: dstId,
    kind: kind || "dynamic",
    sample_args: String(sampleArgs || "").slice(0, 256),
    timestamp_ms: Date.now(),
  });
}

function attachJavaClass(className) {
  if (typeof Java === "undefined" || !Java.available) {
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
            emitHit("runtime:caller", dstId, "dynamic", argSummary);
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
    const addr = Module.findExportByName(moduleName || null, exportName);
    if (!addr) {
      return;
    }
    Interceptor.attach(addr, {
      onEnter(args) {
        emitHit(
          `native:${moduleName || "global"}`,
          `native:${exportName}`,
          "jni",
          `x0=${args[0]} x1=${args[1]}`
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
