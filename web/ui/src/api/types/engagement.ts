/* ---------- ingaggi / perimetro ---------- */

import type { RunStatus } from "./workflow-def";

// Gli ingaggi/perimetro (model.Engagement, docs/DESIGN-AUDIT-PRODOTTO.md §1/§6):
// l'oggetto dentro cui ogni azione vive, approvato da una persona. Rispecchia
// i dto (dto/ingaggio.go). Regola ferma (§2.5): qui non compaiono MAI i VALORI
// dei segreti, solo i NOMI dei riferimenti (schema NOME@host).

/** Ciclo di vita di un ingaggio (model.EngagementStatus): solo "attivo" decide i run. */
export type EngagementStatus = "draft" | "attivo" | "sospeso" | "chiuso";

/** Soglia di intrusività (services/policy.Intrusivita). Il distruttivo non è un livello. */
export type EngagementLivello = "passivo" | "attivo-non-distruttivo";

/** Un ingaggio come lo mostra la console (dto.EngagementDTO). */
export interface Engagement {
  id: number;
  team: string;
  nome: string;
  descrizione: string;
  /** Perimetro: domini, host, *.dominio, IP o reti CIDR (policy.OpzioniPerimetro). */
  targets: string[];
  /** Finestre temporali (policy.ParseFinestra, fuso IANA); vuota: vale a ogni ora. */
  finestre: string[];
  /** Soglia di intrusività: "passivo" o "attivo-non-distruttivo". */
  livello: string;
  stato: EngagementStatus;
  /** SOLO i nomi NOME@host dei riferimenti ai segreti: mai valori. */
  riferimenti_segreti: string[];
  /** Si incrementa a ogni modifica: entra nell'improntaPolicy dell'approvazione del nodo. */
  versione: number;
  creato_da?: string;
  approvato_da?: string;
  approvato_il?: string;
  created_at: string;
  updated_at: string;
  /** Chi chiede può approvare ora (è in bozza e non l'ha creato lui); se no, reason spiega. */
  can_approve: boolean;
  reason?: string;
}

/** Body di creazione (POST /api/engagements) di un ingaggio in bozza. */
export interface EngagementRequest {
  /** Vuoto: il team di default di chi crea. Deve essere uno che gestisce. */
  team?: string;
  nome: string;
  descrizione: string;
  targets: string[];
  finestre: string[];
  livello: string;
  /** SOLO nomi NOME@host, mai valori. */
  riferimenti_segreti: string[];
}

/**
 * Un run/task legato all'ingaggio nei risultati (dto.EngagementRunDTO):
 * l'essenziale, senza output (il dettaglio sta nella pagina del run).
 */
export interface EngagementTask {
  id: number;
  workflow_id: number;
  status: RunStatus;
  error?: string;
  started_at: string;
  finished_at?: string;
  /** Revisione dell'ingaggio con cui il run è partito: se < versione attuale, l'ingaggio è stato modificato dopo il lancio. */
  ingaggio_versione?: number;
}

/**
 * Anteprima di ciò che l'ingaggio impone a un run che vi si lega
 * (dto.EngagementPreview): non chiama la rete, è una lettura dell'ingaggio.
 */
export interface EngagementPreview {
  stato: EngagementStatus;
  targets: string[];
  finestre: string[];
  livello: string;
  /** Note per la console (ingaggio non attivo, nessuna finestra, versione superata…). */
  avvisi?: string[];
}

/** Risposta di GET /api/engagements/:id/results (dto.EngagementResults). */
export interface EngagementResults {
  engagement: Engagement;
  preview: EngagementPreview;
  runs: EngagementTask[];
}
