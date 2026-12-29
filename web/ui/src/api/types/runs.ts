/* ---------- run ---------- */

import type { Severity } from "./common";
import type { PluginOutput } from "./plugin";
import type { ParamValues, RunStatus } from "./workflow-def";
import type { ApprovalStatus } from "./approvals";

export interface NodeRun {
  node_id: number;
  status: RunStatus;
  output?: PluginOutput | string | null;
  error?: string;
  iteration?: string;
  /** Esito riusato dal run ripreso: il nodo non è stato rieseguito. */
  reused?: boolean;
  /** Tempo impiegato dal plugin, se misurato. */
  duration_ms?: number;
  /** Decisione della policy sul nodo, anche quando l'ha negato; assente se il nodo non è passato dalla policy (riusato, saltato, run precedente). */
  policy?: PolicyDecision;
}

/** Decisione della policy su un nodo: esito, regola che ha deciso e motivo. */
export interface PolicyDecision {
  esito: "consenti" | "nega" | "approvazione";
  regola: string;
  motivo: string;
  /** Il nodo è partito solo perché il team è in modalità "registra" sui bersagli: in "applica" sarebbe stato negato, e il motivo dice perché. */
  solo_registra?: boolean;
  /** Il nodo ha ricevuto gli ambiti autorizzati per le sue connessioni: netguard rifiuta ("applica") o scrive nel log ("registra") quelle verso host fuori. */
  netguard?: "applica" | "registra";
  /** Con esito "approvazione": la richiesta che la policy ha aperto per il nodo (in attesa, il nodo è WAITING). */
  approvazione?: PolicyApproval;
}

/** Richiesta di approvazione aperta dalla policy per un nodo, come la ricorda la decisione nel run. */
export interface PolicyApproval {
  id: number;
  stato: ApprovalStatus;
  decisa_da?: string;
  scade?: string;
}

export interface RunResponse {
  id: number;
  workflow_id: number;
  status: RunStatus;
  error?: string;
  started_at: string;
  /** Fine del run; assente finché è in corso. */
  finished_at?: string;
  /** Run ripreso da questo, se è una ripresa. */
  resumed_from?: number;
  /** Valori dei parametri con cui è girato il run. */
  params?: ParamValues;
  /** Trigger che ha lanciato il run, se l'ha lanciato il cron. */
  trigger_id?: number;
  /** Ingaggio/perimetro a cui il run è legato (assente/0 = run non legato). */
  ingaggio_id?: number;
  /** Revisione dell'ingaggio con cui il run è partito: se < versione attuale, l'ingaggio è stato modificato dopo il lancio. */
  ingaggio_versione?: number;
  /** Riepilogo del run (tutti i nodi messi insieme); assente finché è in corso. */
  summary?: RunDigest;
  /** L'output dei nodi è stato tolto dalla pulizia dei run vecchi. */
  output_pruned?: boolean;
  node_runs: NodeRun[];
}

export interface RunSummary {
  id: number;
  workflow_id: number;
  status: RunStatus;
  error?: string;
  started_at: string;
  finished_at?: string;
  resumed_from?: number;
  params?: ParamValues;
  trigger_id?: number;
  summary?: RunDigest;
  output_pruned?: boolean;
}

/**
 * Riepilogo di un run: quello che tutti i nodi hanno trovato, messo insieme.
 * Il server lo calcola a fine run e lo tiene anche quando la pulizia toglie
 * l'output dei nodi.
 */
export interface RunDigest {
  /** Finding riportati dai nodi nel run, dopo la deduplica. */
  findings: number;
  by_severity: Record<Severity, number>;
  /** Cosa il run ha cambiato nello storico dei finding. */
  events: { new: number; resolved: number; changed: number; reopened: number };
  /** Nodi per esito (SUCCESS, FAILED, SKIPPED…). */
  nodes: Partial<Record<RunStatus, number>>;
  /** Nodi riusati da un run ripreso. */
  reused?: number;
  /** Host dei finding, i più colpiti per primi (al più 20). */
  hosts: string[];
  host_count: number;
  /** Host entrati negli asset con questo run. */
  assets_discovered: number;
  duration_ms?: number;
}

/** Un finding come l'ha visto un run. */
export interface RunFinding {
  fingerprint: string;
  severity: Severity;
  title: string;
  asset: string;
  kind: string;
  node_id?: number;
}

/** GET /api/runs/:runId/summary */
export interface RunSummaryResponse {
  run_id: number;
  workflow_id: number;
  summary: RunDigest;
  /** Finding del run; vuota se l'output è stato potato. */
  findings: RunFinding[];
  truncated?: boolean;
  output_pruned?: boolean;
}

/** Un run in un confronto. */
export interface RunRef {
  id: number;
  workflow_id: number;
  status: RunStatus;
  started_at: string;
  params?: ParamValues;
  summary?: RunDigest;
}

export interface NodeComparison {
  node_id: number;
  name: string;
  plugin_id?: string;
  base_status?: RunStatus;
  target_status?: RunStatus;
  base_duration_ms?: number;
  target_duration_ms?: number;
  base_findings: number;
  target_findings: number;
}

/** GET /api/runs/compare?base=&target=: cosa cambia dal run base al run target. */
export interface RunComparison {
  base: RunRef;
  target: RunRef;
  /** Finding che target ha e base no. */
  added: RunFinding[];
  /** Finding che base ha e target no. */
  removed: RunFinding[];
  /** Finding in entrambi con gravità o titolo diversi. */
  changed: { before: RunFinding; after: RunFinding }[];
  unchanged: number;
  truncated?: boolean;
  nodes: NodeComparison[];
}
