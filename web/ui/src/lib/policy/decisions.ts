// Come la console mostra una decisione di policy: il tono, l'etichetta, il
// testo della richiesta di approvazione e le spie dei nodi bloccati sul canvas.

import type { PolicyDecision } from "@/api/types";
import type { NodePolicyPreview, WorkflowPolicyPreview } from "./rule-types";
import { tr } from "@/lib/i18n";

/** Come si mostra una decisione: "avrebbe negato" è un consenti in sola registrazione. */
export type DecisionTone = "consenti" | "nega" | "avrebbe-negato" | "approvazione";

export function decisionTone(d: Pick<PolicyDecision, "esito" | "solo_registra">): DecisionTone {
  if (d.esito === "consenti") return d.solo_registra ? "avrebbe-negato" : "consenti";
  return d.esito === "nega" ? "nega" : "approvazione";
}

/** Etichetta della decisione e se il motivo va mostrato (non per un consenti pieno). */
export function decisionView(d: Pick<PolicyDecision, "esito" | "solo_registra">): { tone: DecisionTone; label: string; showMotivo: boolean } {
  const tone = decisionTone(d);
  const label = { consenti: tr("pol.decision.consenti"), nega: tr("pol.decision.nega"), "avrebbe-negato": tr("pol.decision.avrebbeNegato"), approvazione: tr("pol.decision.approvazione") }[tone];
  return { tone, label, showMotivo: tone !== "consenti" };
}

const STATO_APPROVAZIONE: Record<string, string> = {
  pending: "pol.stato.pending",
  approved: "pol.stato.approved",
  rejected: "pol.stato.rejected",
  expired: "pol.stato.expired",
  cancelled: "pol.stato.cancelled",
};

/**
 * La richiesta di approvazione di una decisione, in parole: «in attesa di
 * approvazione (richiesta #12)», «approvata da bea@example.com (richiesta
 * #12)». null se la decisione non ne ha.
 */
export function approvalText(d: Pick<PolicyDecision, "approvazione">): string | null {
  const a = d.approvazione;
  if (!a) return null;
  const stato = STATO_APPROVAZIONE[a.stato] ? tr(STATO_APPROVAZIONE[a.stato]) : a.stato;
  const da = a.decisa_da && (a.stato === "approved" || a.stato === "rejected") ? tr("pol.approvalBy", { who: a.decisa_da }) : "";
  return tr("pol.approvalText", { stato, da, id: a.id });
}

/** Chiave del nodo sul canvas per l'ID del database (vedi flow/convert). */
const canvasKey = (id: number) => `n${id}`;

/**
 * Le decisioni previste che fermerebbero un nodo, o che lo fermerebbero in
 * "applica" (solo_registra), per chiave del canvas. I nodi consentiti non
 * compaiono: la spia si accende solo dove serve.
 */
export function blockedNodes(p: WorkflowPolicyPreview | undefined | null): Map<string, NodePolicyPreview> {
  const out = new Map<string, NodePolicyPreview>();
  for (const it of p?.items ?? []) {
    if (decisionTone(it) !== "consenti" && it.node_id > 0) out.set(canvasKey(it.node_id), it);
  }
  return out;
}

/** Testo della spia di un nodo: esito, regola e motivo, su più righe. */
export function blockedTitle(d: Pick<NodePolicyPreview, "esito" | "regola" | "motivo" | "solo_registra">): string {
  const head = {
    approvazione: tr("pol.blocked.approvazione"),
    "avrebbe-negato": tr("pol.blocked.avrebbeNegato"),
    nega: tr("pol.blocked.nega"),
    consenti: tr("pol.blocked.consenti"),
  }[decisionTone(d)];
  return [`${head}${d.regola ? tr("pol.blocked.rule", { rule: d.regola }) : ""}`, d.motivo].filter(Boolean).join("\n");
}
