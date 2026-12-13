"use client";

import { Suspense, useEffect, useState } from "react";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { AlertTriangleIcon, ArrowRightIcon, BinaryIcon, RefreshCwIcon } from "lucide-react";

import { listTargets } from "@/components/revlab/api";
import { targetLabel } from "@/components/revlab/device-meta";
import { Studio } from "@/components/studio/studio";
import { Button } from "@/components/ui/button";
import { t } from "@/i18n";

type TargetLookupState =
  | { id: string; status: "loading" }
  | { id: string; status: "resolved"; name: string }
  | { id: string; status: "not_found" }
  | { id: string; status: "error"; error: string };

function ResearchStudio() {
  const rawId = useSearchParams().get("target");
  const id = rawId?.trim() || null;
  const [lookup, setLookup] = useState<TargetLookupState | undefined>();
  const [retryNonce, setRetryNonce] = useState(0);

  // biome-ignore lint/correctness/useExhaustiveDependencies: retryNonce is an explicit retry trigger
  useEffect(() => {
    if (!id) {
      setLookup(undefined);
      return;
    }
    let disposed = false;
    setLookup({ id, status: "loading" });
    void listTargets()
      .then((targets) => {
        if (disposed) return;
        const target = targets.find((item) => item.id === id);
        if (target) {
          setLookup({ id, status: "resolved", name: targetLabel(target) });
        } else {
          setLookup({ id, status: "not_found" });
        }
      })
      .catch((err: unknown) => {
        if (disposed) return;
        const message = err instanceof Error && err.message.trim() ? err.message : t("Network or service unavailable");
        setLookup({ id, status: "error", error: message });
      });
    return () => {
      disposed = true;
    };
  }, [id, retryNonce]);

  const currentLookup = id && lookup?.id === id ? lookup : undefined;
  const resolvedName = currentLookup?.status === "resolved" ? currentLookup.name : undefined;
  const revlabHref = id
    ? `/function/revlab?target=${encodeURIComponent(id)}&view=workspace&project=${encodeURIComponent(id)}&sub=research`
    : "/function/revlab";
  let backLabel = t("Open RevLab Reverse Workbench");
  if (resolvedName) backLabel = t("Back to “{name}” Workbench", { name: resolvedName });
  else if (id) backLabel = t("Back to sample {id} Workbench", { id });

  return (
    <div className="flex min-w-0 flex-1 flex-col gap-2">
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border bg-muted/30 px-3 py-2 text-xs">
        <div className="flex min-w-0 items-center gap-2 text-muted-foreground">
          <BinaryIcon className="size-4 shrink-0 text-indigo-500" />
          <span className="truncate">
            {t(
              "Offline research scratchpad (export JSON and import it into RevLab Research Lines for server persistence)",
            )}
          </span>
        </div>
        <Button asChild size="sm" variant="outline" className="h-7 shrink-0 text-xs">
          <Link href={revlabHref}>
            {backLabel}
            <ArrowRightIcon className="size-3.5" />
          </Link>
        </Button>
      </div>
      {currentLookup?.status === "error" && (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-300"
        >
          <span className="flex min-w-0 items-center gap-1.5">
            <AlertTriangleIcon className="size-3.5 shrink-0" />
            <span className="min-w-0 break-words">
              {t(
                "Failed to fetch sample name ({error}). The workbench link still points to sample {id}; notes will not auto-bind.",
                { error: currentLookup.error, id: id ?? "" },
              )}
            </span>
          </span>
          <Button
            size="sm"
            variant="outline"
            className="h-6 shrink-0 gap-1 px-2 text-[11px]"
            onClick={() => setRetryNonce((n) => n + 1)}
          >
            <RefreshCwIcon className="size-3" />
            {t("Retry sample lookup")}
          </Button>
        </div>
      )}
      {currentLookup?.status === "not_found" && (
        <div
          role="status"
          className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-300"
        >
          <span>{t("Could not verify sample ({id}); notes will not auto-bind.", { id: id ?? "" })}</span>
          <Button
            size="sm"
            variant="outline"
            className="h-6 shrink-0 gap-1 px-2 text-[11px]"
            onClick={() => setRetryNonce((n) => n + 1)}
          >
            <RefreshCwIcon className="size-3" />
            {t("Re-check")}
          </Button>
        </div>
      )}
      <Studio targetId={resolvedName && id ? id : undefined} targetName={resolvedName} />
    </div>
  );
}

export default function StudioPage() {
  return (
    <Suspense fallback={null}>
      <ResearchStudio />
    </Suspense>
  );
}
