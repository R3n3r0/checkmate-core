import { api, ApiError } from "../client";
import { isDemo } from "../mode";
import { arr } from "../normalize";
import * as mock from "../mock";
import { clone, nextId, nowIso } from "./state";
import type { Engagement, EngagementPreview, EngagementRequest, EngagementResults, EngagementTask } from "../types";

/* ---------------- ingaggi / perimetro ---------------- */

// Gli ingaggi/perimetro (docs/DESIGN-AUDIT-PRODOTTO.md §1/§6), nello stesso
// stile di workflowPolicy/listApprovals/decideApproval/runWorkflow: ogni
// funzione gestisce il ramo demo con dati di mock. Regola ferma (§2.5): qui
// non passano MAI valori di segreti, solo i nomi NOME@host dei riferimenti.

const demoEngagements: Engagement[] = clone(mock.MOCK_ENGAGEMENTS);
const demoEngagementRuns: Record<number, EngagementTask[]> = clone(mock.MOCK_ENGAGEMENT_RUNS);

/** Elenca gli ingaggi visibili (filtrati per team dal server). */
export async function listEngagements(): Promise<Engagement[]> {
  if (isDemo()) return clone(demoEngagements).sort((a, b) => b.id - a.id);
  const r = await api<{ items: Engagement[] }>("/api/engagements");
  return arr(r?.items);
}

/** Dettaglio di un ingaggio. */
export async function getEngagement(id: number): Promise<Engagement> {
  if (isDemo()) {
    const e = demoEngagements.find((x) => x.id === id);
    if (!e) throw new ApiError(404, "ingaggio non trovato");
    return clone(e);
  }
  return api<Engagement>(`/api/engagements/${id}`);
}

/**
 * Crea un ingaggio in bozza: non decide nulla finché un'altra persona non lo
 * approva (§2.4). In demo nasce in bozza, pronto per essere approvato.
 */
export async function createEngagement(req: EngagementRequest): Promise<Engagement> {
  if (isDemo()) {
    const now = nowIso();
    const e: Engagement = {
      id: nextId(), team: (req.team || "demo").trim().toLowerCase(),
      nome: req.nome, descrizione: req.descrizione,
      targets: [...req.targets], finestre: [...req.finestre], livello: req.livello,
      stato: "draft", riferimenti_segreti: [...req.riferimenti_segreti], versione: 1,
      creato_da: "demo", created_at: now, updated_at: now,
      // Chi crea non può approvare (no auto-approvazione): in demo "demo" l'ha creato.
      can_approve: false, reason: "chi ha creato l'ingaggio non può approvarlo: serve un'altra persona",
    };
    demoEngagements.push(e);
    demoEngagementRuns[e.id] = [];
    return clone(e);
  }
  return api<Engagement>("/api/engagements", { method: "POST", json: req });
}

/**
 * Approva un ingaggio (bozza -> attivo): da qui i run legati si decidono dentro
 * il suo perimetro. Chi l'ha creato NON può approvarlo (403, §2.4). Il commento
 * è facoltativo e resta nell'audit.
 */
export async function approveEngagement(id: number, comment = ""): Promise<Engagement> {
  if (isDemo()) {
    const e = demoEngagements.find((x) => x.id === id);
    if (!e) throw new ApiError(404, "ingaggio non trovato");
    if (e.stato !== "draft") throw new ApiError(409, `si approva solo un ingaggio in bozza (è "${e.stato}")`);
    if (!e.can_approve) throw new ApiError(403, "chi ha creato l'ingaggio non può approvarlo: serve un'altra persona");
    Object.assign(e, {
      stato: "attivo" as const, approvato_da: "demo", approvato_il: nowIso(), updated_at: nowIso(),
      can_approve: false, reason: 'si approva solo un ingaggio in bozza (è "attivo")',
    });
    void comment;
    return clone(e);
  }
  return api<Engagement>(`/api/engagements/${id}/approve`, { method: "POST", json: { comment } });
}

/**
 * Risultati di un ingaggio: l'ingaggio, l'anteprima di ciò che impone a un run
 * (perimetro/finestre/soglia + avvisi) e i run che vi sono legati, dal più
 * recente. Non chiama la rete: è una lettura dell'ingaggio salvato.
 */
export async function engagementResults(id: number): Promise<EngagementResults> {
  if (isDemo()) {
    const e = demoEngagements.find((x) => x.id === id);
    if (!e) throw new ApiError(404, "ingaggio non trovato");
    const avvisi: string[] = [];
    if (e.stato !== "attivo") avvisi.push(`l'ingaggio è "${e.stato}": nessun run offensivo legato parte finché non è attivo`);
    if (!e.finestre.length) avvisi.push("nessuna finestra temporale: l'ingaggio vale a ogni ora");
    const preview: EngagementPreview = { stato: e.stato, targets: e.targets, finestre: e.finestre, livello: e.livello, avvisi };
    const runs = clone(demoEngagementRuns[id] ?? []).sort((a, b) => b.id - a.id);
    return { engagement: clone(e), preview, runs };
  }
  const r = await api<EngagementResults>(`/api/engagements/${id}/results`);
  return { ...r, runs: arr(r?.runs) };
}
