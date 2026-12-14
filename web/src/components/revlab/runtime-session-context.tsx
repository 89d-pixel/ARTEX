"use client";
import * as React from "react";

import { type Run, type Runtime, runtimeDraft } from "./analysis-runs";

type RuntimeSession = {
  run: Run | null;
  binding: Runtime;
  nodeId: string;
  experimentId: string;
  scopeEpoch: number;
  open: boolean;
  writing: boolean;
  selectRun: (run: Run) => void;
  setBinding: (binding: Runtime) => void;
  selectNode: (nodeId: string) => void;
  selectExperiment: (id: string) => void;
  setOpen: (open: boolean) => void;
  setWriting: (writing: boolean) => void;
};
const Context = React.createContext<RuntimeSession | null>(null);
export function useRuntimeSession() {
  return React.useContext(Context);
}
export function RuntimeSessionProvider({
  children,
  initialBinding,
}: {
  children: React.ReactNode;
  initialBinding: Runtime;
}) {
  const [run, setRun] = React.useState<Run | null>(null);
  const [binding, updateBinding] = React.useState(() => runtimeDraft(initialBinding));
  const [nodeId, setNodeId] = React.useState("");
  const [experimentId, selectExperiment] = React.useState("");
  const [scopeEpoch, setEpoch] = React.useState(0);
  const [open, setOpen] = React.useState(false);
  const [writing, setWriting] = React.useState(false);
  const selectRun = React.useCallback((next: Run) => {
    setRun(next);
    selectExperiment("");
    setEpoch((x) => x + 1);
    updateBinding((previous) => ({ ...previous, consent: false }));
  }, []);
  const setBinding = React.useCallback((next: Runtime) => {
    updateBinding(next);
    selectExperiment("");
    setEpoch((x) => x + 1);
  }, []);
  const selectNode = React.useCallback((id: string) => {
    setNodeId(id);
    selectExperiment("");
    setEpoch((x) => x + 1);
    setOpen(true);
  }, []);
  return (
    <Context
      value={{
        run,
        binding,
        nodeId,
        experimentId,
        scopeEpoch,
        open,
        writing,
        selectRun,
        setBinding,
        selectNode,
        selectExperiment,
        setOpen,
        setWriting,
      }}
    >
      {children}
    </Context>
  );
}
