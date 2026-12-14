"use client";
import { Button } from "@/components/ui/button";
import { t } from "@/i18n";

import { PackageVersionPanel } from "./package-version-panel";
import { RuntimeExperimentPanel } from "./runtime-experiment-panel";
import { RuntimePlatformPanel } from "./runtime-platform-panel";
import { useRuntimeSession } from "./runtime-session-context";

export function RuntimeExperimentDock() {
  const session = useRuntimeSession();
  if (!session?.open) return null;
  return (
    <aside
      className="fixed inset-y-8 right-4 z-50 w-[min(52rem,calc(100vw-2rem))] overflow-auto rounded border bg-background p-4 shadow-xl"
      aria-label={t("Runtime experiments")}
    >
      <Button size="xs" variant="outline" onClick={() => session.setOpen(false)}>
        {t("Close")}
      </Button>
      {session.run && (
        <RuntimePlatformPanel
          key={session.scopeEpoch}
          run={session.run}
          host={session.binding.host_id}
          nodeId={session.nodeId}
        />
      )}
      {session.run ? (
        <RuntimeExperimentPanel
          run={session.run}
          selectedExperimentId={session.experimentId}
          onSelected={session.selectExperiment}
          binding={session.binding}
          onBinding={session.setBinding}
          nodeId={session.nodeId}
          scopeEpoch={session.scopeEpoch}
          onWriting={session.setWriting}
        />
      ) : (
        <p>{t("Select a current run before preparing an experiment.")}</p>
      )}
      {session.run && session.binding.package === "io.artex.revlab.fixture" && (
        <PackageVersionPanel key={session.scopeEpoch} run={session.run} binding={session.binding} />
      )}
    </aside>
  );
}
