/* ---------- dashboard ---------- */

import type { Criticality, Severity } from "./common";
import type { RunStatus } from "./workflow-def";

/** Un giorno dell'andamento: i finding aperti alla fine del giorno (UTC; oggi: adesso). */
export interface TrendPoint {
  /** AAAA-MM-GG. */
  date: string;
  by_severity: Partial<Record<Severity, number>>;
  total: number;
}

/** GET /api/findings/trend: days+1 punti, da days giorni fa a oggi. */
export interface FindingTrend {
  days: number;
  generated_at: string;
  points: TrendPoint[];
  /** Come il server ricostruisce i giorni passati da first_seen e resolved_at. */
  approximation: string;
}

export interface DashboardSummary {
  /** Aperti attivi: senza rischi accettati e falsi positivi, contati a parte. */
  open_by_severity: Record<Severity, number>;
  open_total: number;
  /** Aperti con rischio accettato non scaduto. Assente da un server senza triage. */
  accepted_total?: number;
  /** Aperti segnati come falsi positivi. */
  false_positive_total?: number;
  /** Rischi accettati aperti che scadono nei prossimi 30 giorni. */
  accepted_expiring_30d?: number;
  /** Host distinti con finding aperti (il nome è rimasto per compatibilità). */
  assets: number;
  /** Lo stesso numero di assets. */
  finding_hosts?: number;
  /** Asset distinti con finding aperti. */
  endpoints?: number;
  new_last_24h: number;
  resolved_last_24h: number;
  /** Finding aperti oltre la scadenza SLA. Assente da un server senza SLA. */
  overdue_total?: number;
  /** Classifica per host: asset è l'host ("" senza host), endpoints gli asset sotto. */
  /** Prima per criticità dell'host, poi per gravità. */
  top_assets: { asset: string; open: number; max_severity: Severity; endpoints?: number; owner?: string; tags?: string[]; criticality?: Criticality | "" }[];
  recent_runs: {
    run_id: number;
    workflow_id: number;
    workflow_name: string;
    status: RunStatus;
    created_at: string;
  }[];
  /** Host dell'inventario (/api/hosts), non quelli dei finding. */
  hosts: number;
  workflows: number;
  plugins: number;
}
