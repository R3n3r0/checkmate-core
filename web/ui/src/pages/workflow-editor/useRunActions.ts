// Salvataggio ed esecuzioni: persist, run, run con parametri o sugli asset, ripresa e il blocco di navigazione.

import { useCallback, useEffect } from "react";
import { useBlocker, type BlockerFunction } from "react-router";
import { toast } from "sonner";
import * as ep from "@/api/endpoints";
import { ApiError } from "@/api/client";
import type { ParamValues, RunAssetsRequest, RunResponse, Workflow } from "@/api/types";
import { flowToRequest, groupNodeRuns, workflowToFlow } from "@/features/flow/convert";
import { paramRefsError } from "@/lib/params";
import { errorText } from "@/lib/format";
import { tr } from "@/lib/i18n";
import type { EditorState } from "./useEditorState";

export function useRunActions(st: EditorState, onCreated: (id: number) => void) {
  const { nav, qc, mode, plugins, name, params, team, id, sel, lastRun, dirty } = st;
  const { nodesRef, edgesRef, dirtyRef } = st;
  const { setEdges, setNodes, setSel, setName, setEnabled, setTeam, setParams, setDirty, setId, setBusy, setRuns, setLastRun, setPanel, setAsk, setSheet } = st;

  const persist = async (): Promise<Workflow> => {
    const nm = name.trim() || `flow-${new Date().toISOString().slice(0, 16).replace("T", " ")}`;
    const req = { ...flowToRequest(nm, nodesRef.current, edgesRef.current), params, ...(team !== undefined ? { team } : {}) };
    // Lo stesso controllo del server, con un messaggio che dice cosa fare.
    const refs = paramRefsError(params, req.nodes.map((n) => n.config));
    if (refs) throw new Error(refs);
    const wf = id ? await ep.updateWorkflow(id, req) : await ep.createWorkflow(req);
    const fresh = workflowToFlow(wf, plugins);
    const oldIds = nodesRef.current.map((n) => n.id);
    const selIndex = sel ? oldIds.indexOf(sel) : -1;
    setEdges(fresh.edges);
    const selKey = selIndex >= 0 ? (fresh.nodes[selIndex]?.id ?? null) : null;
    setNodes(fresh.nodes.map((n) => (n.id === selKey ? { ...n, selected: true } : n)));
    setSel(selKey);
    setName(wf.name);
    setEnabled(wf.enabled);
    setTeam(wf.team ?? "");
    setParams(wf.params);
    dirtyRef.current = false;
    setDirty(false);
    void qc.invalidateQueries({ predicate: (q) => q.queryKey.includes("workflows") || q.queryKey.includes("workflow") });
    if (!id) {
      setId(wf.id);
      onCreated(wf.id);
      nav(`/workflows/${wf.id}`, { replace: true });
    }
    return wf;
  };

  const save = async () => {
    setBusy("save");
    try {
      const wf = await persist();
      toast.success(tr("wfa.saved", { name: wf.name }));
    } catch (e) {
      toast.error(tr("wfa.saveFailed", { err: errorText(e) }));
    }
    setBusy(null);
  };
  // Durante il run si mostrano man mano gli esiti dei nodi conclusi; un errore qui non conta.
  const seguiAvanzamento = (wfId: number, keys: Map<number, string>, oltre: number) => {
    if (mode === "demo") return () => {};
    let fermo = false;
    let timer: ReturnType<typeof setTimeout>;
    const giro = async () => {
      try {
        const corrente = (await ep.listRuns(wfId)).find((r) => r.id > oltre && r.status === "RUNNING");
        if (corrente && !fermo) {
          const det = await ep.getRun(corrente.id);
          if (!fermo) setRuns(groupNodeRuns(det.node_runs, keys));
        }
      } catch {
        /* l'esito arriva comunque alla fine */
      }
      if (!fermo) timer = setTimeout(giro, 1500);
    };
    timer = setTimeout(giro, 1500);
    return () => {
      fermo = true;
      clearTimeout(timer);
    };
  };

  const mostraEsito = (res: RunResponse, wf: Workflow, kind: "run" | "resume") => {
    setRuns(groupNodeRuns(res.node_runs, new Map(wf.nodes.map((n) => [n.id, `n${n.id}`]))));
    setLastRun({ run: res, wf });
    setPanel("run");
    void qc.invalidateQueries({ predicate: (q) => ["runs", "dashboard", "findings"].some((k) => q.queryKey.includes(k)) });
    const action = { label: tr("wfa.result"), onClick: () => nav(`/runs/${res.id}`) };
    if (res.status === "SUCCESS") toast.success(tr(kind === "run" ? "wfa.runOk" : "wfa.resumeOk"), { action });
    else {
      const msg = res.error
        ? tr(kind === "run" ? "wfa.runFailErr" : "wfa.resumeFailErr", { err: res.error })
        : tr(kind === "run" ? "wfa.runFail" : "wfa.resumeFail");
      toast.error(msg, { action });
    }
  };

  const execute = async (wf: Workflow, values?: ParamValues, ingaggioId?: number) => {
    setBusy("run");
    setRuns(new Map());
    try {
      const oltre = mode === "demo" ? 0 : ((await ep.listRuns(wf.id).catch(() => []))[0]?.id ?? 0);
      const ferma = seguiAvanzamento(wf.id, new Map(wf.nodes.map((n) => [n.id, `n${n.id}`])), oltre);
      try {
        mostraEsito(await ep.runWorkflow(wf.id, values, ingaggioId), wf, "run");
      } finally {
        ferma();
      }
    } catch (e) {
      if (values && e instanceof ApiError && e.status === 400) setAsk({ wf, initial: values, error: e.message });
      else toast.error(errorText(e));
    }
    setBusy(null);
  };
  const run = async () => {
    setBusy("run");
    try {
      // Si esegue il flow aperto salvandolo, per non lasciare workflow usa-e-getta.
      const wf = await persist();
      // Con parametri o un ingaggio attivo si apre prima il dialogo (valori e ingaggio).
      if (wf.params.length || st.ingaggiAttivi.length) {
        setAsk({ wf });
        setBusy(null);
        return;
      }
      await execute(wf);
    } catch (e) {
      toast.error(errorText(e));
    }
    setBusy(null);
  };

  const fermaGiro = async (wfId: number) => {
    try {
      if (await ep.stopRunOnAssets(wfId)) toast.success(tr("wfa.assetsStopped"));
      else toast.info(tr("wfa.assetsAlreadyDone"));
    } catch (e) {
      toast.error(errorText(e));
    }
  };

  const executeOnAssets = async (wf: Workflow, req: RunAssetsRequest) => {
    setBusy("run");
    try {
      const r = await ep.runOnAssets(wf.id, req);
      void qc.invalidateQueries({ predicate: (q) => ["runs", "dashboard"].some((k) => q.queryKey.includes(k)) });
      const msg = tr("wfa.started", { n: r.hosts.length }) + (r.skipped ? tr("wfa.skippedSuffix", { n: r.skipped }) : "");
      if (r.hosts.length)
        toast.success(msg, {
          description: tr("wfa.inBackground"),
          action: { label: tr("wfa.history"), onClick: () => setSheet("runs") },
          cancel: { label: tr("wfa.stop"), onClick: () => void fermaGiro(wf.id) },
          duration: 15000,
        });
      else toast.info(tr("wfa.noAssetMatch"));
    } catch (e) {
      if (e instanceof ApiError && e.status === 400) setAsk({ wf, assets: req, error: e.message });
      else toast.error(errorText(e));
    }
    setBusy(null);
  };

  // Riprende l'ultimo run fallito: il server riusa i nodi riusciti e riesegue il resto, sul flow SALVATO.
  const resume = async () => {
    if (!lastRun) return;
    setBusy("run");
    try {
      const { wf } = lastRun;
      const ferma = seguiAvanzamento(wf.id, new Map(wf.nodes.map((n) => [n.id, `n${n.id}`])), lastRun.run.id);
      try {
        mostraEsito(await ep.resumeRun(lastRun.run.id), wf, "resume");
      } finally {
        ferma();
      }
    } catch (e) {
      toast.error(errorText(e));
    }
    setBusy(null);
  };

  // Modifiche non salvate: chiudere/ricaricare passa da beforeunload, navigare dentro la console da un dialog nostro.
  useEffect(() => {
    if (!dirty) return;
    const h = (e: BeforeUnloadEvent) => e.preventDefault();
    window.addEventListener("beforeunload", h);
    return () => window.removeEventListener("beforeunload", h);
  }, [dirty]);

  const blocker = useBlocker(useCallback<BlockerFunction>(({ currentLocation, nextLocation }) => dirtyRef.current && currentLocation.pathname !== nextLocation.pathname, [dirtyRef]));

  const saveAndLeave = async () => {
    setBusy("save");
    try {
      await persist();
      if (blocker.state === "blocked") blocker.proceed();
    } catch (e) {
      toast.error(tr("wfa.saveFailed", { err: errorText(e) }));
      if (blocker.state === "blocked") blocker.reset();
    }
    setBusy(null);
  };

  return { persist, save, run, execute, executeOnAssets, resume, blocker, saveAndLeave };
}

export type RunActions = ReturnType<typeof useRunActions>;
