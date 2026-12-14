"use client";

import * as React from "react";

import { Button } from "@/components/ui/button";
import { t } from "@/i18n";

import { runtimeDraft as createRuntimeDraft, type Run } from "./analysis-runs";
import { useRuntimeSession } from "./runtime-session-context";
import { RuntimeSnapshotPanel } from "./runtime-snapshot-panel";

type Props = {
  run: Run;
  revision?: number;
  disabled: boolean;
  onWriting: (writing: boolean) => void;
  // Reserved for P1's separately polled execution state. No executor in P0.
  experimentActivity?: boolean;
};

export function RuntimeSnapshotSection(props: Props) {
  return (
    <ScopedSnapshotSection
      key={JSON.stringify([props.run.target_id, props.run.project_id, props.run.id, props.run.task_id])}
      {...props}
    />
  );
}

function ScopedSnapshotSection({ run, revision, disabled, onWriting, experimentActivity = false }: Props) {
  const session = useRuntimeSession();
  const [runtimeDraft, setRuntimeDraft] = React.useState(() => createRuntimeDraft(run.runtime));
  const [snapshotWriting, setSnapshotWriting] = React.useState(false);
  const [experimentWriting, setExperimentWriting] = React.useState(experimentActivity);
  const report = React.useRef(onWriting);
  report.current = onWriting;
  React.useEffect(
    () => setExperimentWriting(experimentActivity === true || session?.writing === true),
    [experimentActivity, session?.writing],
  );
  const updateWriting = React.useCallback(
    (writing: boolean) => {
      setSnapshotWriting(writing);
      report.current(writing || experimentWriting);
    },
    [experimentWriting],
  );
  React.useEffect(() => {
    report.current(snapshotWriting || experimentWriting);
  }, [snapshotWriting, experimentWriting]);
  React.useEffect(() => () => report.current(false), []);
  const unavailable =
    !run.task_id ||
    run.state === "cancelled" ||
    run.state === "failed" ||
    !run.stages.some((stage) => stage.id === "inventory" && stage.status === "completed");
  return (
    <div data-testid="runtime-snapshot-section">
      <p className="text-muted-foreground">
        {t("Capture uses the current run and the existing project device binding.")}
      </p>
      {session && (
        <Button
          size="xs"
          variant="outline"
          onClick={() => {
            if (session.run?.id !== run.id) session.selectRun(run);
            session.setOpen(true);
          }}
        >
          {t("Runtime experiments")}
        </Button>
      )}
      <RuntimeSnapshotPanel
        run={run}
        revision={revision}
        value={runtimeDraft}
        onChange={setRuntimeDraft}
        disabled={disabled || unavailable || snapshotWriting || experimentWriting}
        onWriting={updateWriting}
      />
    </div>
  );
}
