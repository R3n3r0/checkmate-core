import { api, ApiError, qs } from "../client";
import { isDemo } from "../mode";
import { normComparison, normRun, normRunAssets, normRunSummaries, normRunSummaryResponse } from "../normalize";
import { demo, sleep } from "./state";
import { demoRun, demoRunFindings, demoRunSummary } from "./runs-demo";
import { resolveParams } from "@/lib/params";
import { criticalityRank } from "@/lib/assets";
import { compareFindings, digestOf, isConcluded } from "@/lib/runs";
import type {
  ParamValues,
  RunAssetsRequest,
  RunAssetsResponse,
  RunComparison,
  RunFinding,
  RunResponse,
  RunSummary,
  RunSummaryResponse,
} from "../types";

/**
 * Avvia un run per ogni asset confermato che corrisponde al selettore, in
 * background: la risposta (202) dice quali host sono partiti e quanti sono
 * rimasti fuori dal limite.
 */
export async function runOnAssets(id: number, req: RunAssetsRequest): Promise<RunAssetsResponse> {
  if (isDemo()) {
    const wf = demo.workflows.find((w) => w.id === id);
    if (!wf) throw new ApiError(404, "Workflow not found");
    const r = resolveParams(wf.params, { ...req.params, [req.assets.param]: "asset.example" });
    if (r.error) throw new ApiError(400, r.error);
    const min = req.assets.criticality ? criticalityRank(req.assets.criticality) : 0;
    const hosts = demo.assets
      .filter((a) => a.status === "confirmed" && (!req.assets.tag || a.tags.includes(req.assets.tag)) && (!min || criticalityRank(a.criticality) >= min))
      .map((a) => a.host);
    for (const h of hosts) demoRun(wf, { ...r.values, [req.assets.param]: h });
    return { hosts, skipped: 0 };
  }
  return normRunAssets(await api<RunAssetsResponse>(`/api/workflows/${id}/run-assets`, { method: "POST", json: req }));
}

/**
 * Ferma l'esecuzione sugli asset in corso: i run in corso si interrompono,
 * quelli in coda non partono. false se non ce n'era una (già finita).
 */
export async function stopRunOnAssets(id: number): Promise<boolean> {
  if (isDemo()) return false;
  try {
    await api<void>(`/api/workflows/${id}/run-assets`, { method: "DELETE" });
    return true;
  } catch (e) {
    if (e instanceof ApiError && e.status === 404) return false;
    throw e;
  }
}

/**
 * Esegue un workflow. params sono i valori dei parametri: il server li
 * completa con i default e risponde 400 se ne manca uno obbligatorio o se
 * il workflow non ne ha uno. ingaggioId, se dato, lega il run a un
 * ingaggio/perimetro (docs/DESIGN-AUDIT-PRODOTTO.md §1.6): il server risponde
 * 409 se l'ingaggio non è attivo o non è visibile.
 */
export async function runWorkflow(id: number, params?: ParamValues, ingaggioId?: number): Promise<RunResponse> {
  if (isDemo()) {
    await sleep(700);
    const wf = demo.workflows.find((w) => w.id === id);
    if (!wf) throw new ApiError(404, "Workflow not found");
    const r = resolveParams(wf.params, params);
    if (r.error) throw new ApiError(400, r.error);
    return demoRun(wf, r.values);
  }
  const body: { params?: ParamValues; ingaggio_id?: number } = {};
  if (params) body.params = params;
  if (ingaggioId) body.ingaggio_id = ingaggioId;
  return normRun(
    await api<RunResponse>(`/api/workflows/${id}/run`, {
      method: "POST",
      ...(body.params || body.ingaggio_id ? { json: body } : {}),
    }),
  );
}

/**
 * Riprende un run fallito o interrotto: il server crea un run nuovo che riusa
 * gli esiti riusciti e riesegue il resto. 409 se il run non è fallito o se il
 * grafo è cambiato da allora.
 */
export async function resumeRun(runId: number): Promise<RunResponse> {
  if (isDemo()) {
    await sleep(500);
    const r = demo.runs.find((x) => x.id === runId);
    const wf = demo.workflows.find((w) => w.id === r?.workflow_id);
    if (!r || !wf) throw new ApiError(404, "Run not found");
    if (r.status !== "FAILED") throw new ApiError(409, `il run ${runId} è ${r.status}: si può riprendere solo un run fallito`);
    const run = demoRun(wf, r.params);
    // In demo il primo nodo fa da esito riusato.
    const primo = run.node_runs[0]?.node_id;
    run.node_runs = run.node_runs.map((nr) => (nr.node_id === primo ? { ...nr, reused: true } : nr));
    run.resumed_from = runId;
    demo.runs[0] = { ...demo.runs[0], resumed_from: runId };
    return run;
  }
  return normRun(await api<RunResponse>(`/api/runs/${runId}/resume`, { method: "POST" }));
}

/**
 * Storico dei run di un workflow, dal più recente, a pagine: before è l'ID
 * dell'ultimo run già ricevuto.
 */
export async function listRuns(workflowId: number, opts: { limit?: number; before?: number } = {}): Promise<RunSummary[]> {
  if (isDemo()) {
    const all = demo.runs.filter((r) => r.workflow_id === workflowId && (!opts.before || r.id < opts.before)).map(demoRunSummary);
    return opts.limit ? all.slice(0, opts.limit) : all;
  }
  return normRunSummaries(await api<RunSummary[]>(`/api/workflows/${workflowId}/runs${qs({ limit: opts.limit, before: opts.before })}`));
}

/** Riepilogo di un run e, finché l'output c'è, i suoi finding. */
export async function getRunSummary(runId: number): Promise<RunSummaryResponse> {
  if (isDemo()) {
    const r = demo.runs.find((x) => x.id === runId);
    if (!r) throw new ApiError(404, "Run not found");
    const x = demoRunSummary(r);
    return {
      run_id: r.id,
      workflow_id: r.workflow_id,
      summary: x.summary ?? digestOf([]),
      findings: x.output_pruned ? [] : demoRunFindings(r),
      output_pruned: x.output_pruned,
    };
  }
  return normRunSummaryResponse(await api<RunSummaryResponse>(`/api/runs/${runId}/summary`));
}

/**
 * Confronta due run: cosa compare, sparisce o cambia dal run base al run
 * target. 409 se uno dei due non è concluso o ha l'output potato.
 */
export async function compareRuns(base: number, target: number): Promise<RunComparison> {
  if (isDemo()) {
    const a = demo.runs.find((x) => x.id === base);
    const b = demo.runs.find((x) => x.id === target);
    if (!a || !b) throw new ApiError(404, "Run not found");
    if (base === target) throw new ApiError(409, "servono due run diversi");
    for (const r of [a, b]) {
      if (!isConcluded(r.status)) throw new ApiError(409, `il run ${r.id} non è concluso`);
      if (demoRunSummary(r).output_pruned)
        throw new ApiError(409, `run ${r.id}: l'output dei nodi di questo run è stato tolto dalla pulizia dei run vecchi: restano solo il riepilogo e gli esiti`);
    }
    const fa = demoRunFindings(a);
    const fb = demoRunFindings(b);
    const wf = demo.workflows.find((w) => w.id === b.workflow_id);
    const conta = (fs: RunFinding[], id: number) => fs.filter((f) => f.node_id === id).length;
    const ref = (r: RunSummary) => ({ id: r.id, workflow_id: r.workflow_id, status: r.status, started_at: r.started_at, params: r.params, summary: demoRunSummary(r).summary });
    return {
      base: ref(a),
      target: ref(b),
      ...compareFindings(fa, fb),
      nodes: (wf?.nodes ?? []).map((n, i) => ({
        node_id: n.id,
        name: n.name,
        plugin_id: n.plugin_id,
        base_status: a.status === "FAILED" && i === 1 ? "FAILED" : "SUCCESS",
        target_status: b.status === "FAILED" && i === 1 ? "FAILED" : "SUCCESS",
        base_duration_ms: 3000 + ((a.id + i) % 5) * 1700,
        target_duration_ms: 3000 + ((b.id + i) % 5) * 1700,
        base_findings: conta(fa, n.id),
        target_findings: conta(fb, n.id),
      })),
    };
  }
  return normComparison(await api<RunComparison>(`/api/runs/compare${qs({ base, target })}`));
}

export async function getRun(runId: number): Promise<RunResponse> {
  if (isDemo()) {
    const r = demo.runs.find((x) => x.id === runId);
    const wf = demo.workflows.find((w) => w.id === r?.workflow_id);
    if (!r || !wf) throw new ApiError(404, "Run not found");
    const x = demoRunSummary(r);
    const run = { ...demoRun(wf, r.params), id: r.id, status: r.status, error: r.error, started_at: r.started_at, trigger_id: r.trigger_id };
    // demoRun aggiunge un run allo storico: qui si rilegge, non si esegue.
    demo.runs.shift();
    return { ...run, summary: x.summary, output_pruned: x.output_pruned, node_runs: x.output_pruned ? run.node_runs.map((nr) => ({ ...nr, output: undefined })) : run.node_runs };
  }
  return normRun(await api<RunResponse>(`/api/runs/${runId}`));
}
