// Stato e handler per eseguire, fermare e importare i workflow: le mutation
// del flag «attivo» e dell'eliminazione, l'esecuzione immediata (con eventuale
// richiesta dei parametri) e sugli asset, e l'import da file.

import { useRef, useState } from "react";
import { useNavigate } from "react-router";
import { toast } from "sonner";
import { useQueryClient } from "@tanstack/react-query";
import { useApiMutation } from "@/hooks/api";
import * as ep from "@/api/endpoints";
import type { ParamValues, RunAssetsRequest, Workflow, WorkflowSummary } from "@/api/types";
import { ApiError } from "@/api/client";
import { errorText } from "@/lib/format";
import { tr } from "@/lib/i18n";
import { MAX_IMPORT_BYTES, parseImport } from "@/lib/playbook";

/** Un workflow con parametri chiede i valori prima di partire; error è il
 *  rifiuto del server di un tentativo precedente. */
export type Ask = { w: WorkflowSummary; wf: Workflow; initial?: ParamValues; assets?: RunAssetsRequest; error?: string };

export function useWorkflowActions(onShowRuns: (w: WorkflowSummary) => void) {
  const nav = useNavigate();
  const qc = useQueryClient();
  const [running, setRunning] = useState<number | null>(null);

  // Solo il flag (PUT /workflows/:id/enabled): nodi ed edge restano gli stessi.
  const toggle = useApiMutation(({ id, enabled }: { id: number; enabled: boolean }) => ep.setWorkflowEnabled(id, enabled), {
    invalidate: ["workflows", "workflow"],
    success: (w) => (w.enabled ? tr("wfa.enabled", { name: w.name }) : tr("wfa.disabled", { name: w.name })),
  });
  const del = useApiMutation((id: number) => ep.deleteWorkflow(id), { invalidate: ["workflows", "dashboard"], success: tr("wfa.deleted") });

  const [ask, setAsk] = useState<Ask | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);
  const [importing, setImporting] = useState(false);
  // Errore dell'ultimo import, mostrato finché non se ne tenta un altro.
  const [importError, setImportError] = useState<string | null>(null);

  const importFile = async (f: File) => {
    setImportError(null);
    if (f.size > MAX_IMPORT_BYTES) {
      setImportError(tr("wfa.tooBig", { name: f.name, kb: MAX_IMPORT_BYTES >> 10 }));
      return;
    }
    const parsed = parseImport(await f.text());
    if (!parsed.value) {
      setImportError(tr("wfa.importParse", { name: f.name, err: parsed.error ?? "" }));
      return;
    }
    setImporting(true);
    try {
      const wf = await ep.importWorkflow(parsed.value);
      void qc.invalidateQueries({ predicate: (x) => x.queryKey.includes("workflows") });
      toast.success(tr("wfa.imported", { name: wf.name }));
      nav(`/workflows/${wf.id}`);
    } catch (e) {
      setImportError(tr("wfa.importRejected", { err: errorText(e) }));
    }
    setImporting(false);
  };

  const fermaGiro = async (id: number) => {
    try {
      if (await ep.stopRunOnAssets(id)) toast.success(tr("wfa.assetsStopped"));
      else toast.info(tr("wfa.assetsAlreadyDone"));
    } catch (e) {
      toast.error(errorText(e));
    }
  };

  const runOnAssets = async (w: WorkflowSummary, wf: Workflow, req: RunAssetsRequest) => {
    setRunning(w.id);
    try {
      const r = await ep.runOnAssets(w.id, req);
      void qc.invalidateQueries({ predicate: (x) => ["runs", "dashboard"].some((k) => x.queryKey.includes(k)) });
      if (r.hosts.length) {
        toast.success(tr("wfa.namedStarted", { name: w.name, n: r.hosts.length }) + (r.skipped ? tr("wfa.skippedSuffix", { n: r.skipped }) : ""), {
          description: tr("wfa.inBackground"),
          action: { label: tr("wfa.history"), onClick: () => onShowRuns(w) },
          cancel: { label: tr("wfa.stop"), onClick: () => void fermaGiro(w.id) },
          duration: 15000,
        });
      } else toast.info(tr("wfa.namedNoAssetMatch", { name: w.name }));
    } catch (e) {
      if (e instanceof ApiError && e.status === 400) setAsk({ w, wf, assets: req, error: e.message });
      else toast.error(errorText(e));
    }
    setRunning(null);
  };

  const runNow = async (w: WorkflowSummary) => {
    if (w.param_count) {
      setRunning(w.id);
      try {
        const wf = await ep.getWorkflow(w.id);
        if (wf.params.length) {
          setAsk({ w, wf });
          setRunning(null);
          return;
        }
      } catch (e) {
        toast.error(errorText(e));
        setRunning(null);
        return;
      }
    }
    await execute(w);
  };

  const execute = async (w: WorkflowSummary, values?: ParamValues, wf?: Workflow) => {
    setRunning(w.id);
    try {
      const run = await ep.runWorkflow(w.id, values);
      void qc.invalidateQueries({ predicate: (x) => ["runs", "dashboard", "findings"].some((k) => x.queryKey.includes(k)) });
      (run.status === "SUCCESS" ? toast.success : toast.error)(run.status === "SUCCESS" ? tr("wfa.namedRun", { name: w.name }) : tr("wfa.namedFail", { name: w.name }), {
        action: { label: tr("wfa.result"), onClick: () => nav(`/runs/${run.id}`) },
      });
    } catch (e) {
      if (values && wf && e instanceof ApiError && e.status === 400) setAsk({ w, wf, initial: values, error: e.message });
      else toast.error(errorText(e));
    }
    setRunning(null);
  };

  return { running, toggle, del, ask, setAsk, fileRef, importing, importError, setImportError, importFile, runOnAssets, runNow, execute };
}
