/* ---------- export / revisioni / trigger ---------- */

import type { Criticality } from "./common";
import type { EdgeDTO, NodeDTO, ParamValues, WorkflowParam } from "./workflow-def";

/** Formato di un workflow esportato (playbook). */
export const WORKFLOW_EXPORT_FORMAT = "checkmate.workflow/v1";

/**
 * Workflow esportato (GET /api/workflows/:id/export) o da importare (POST
 * /api/workflows/import): niente ID del database, gli edge referenziano i
 * nodi per chiave.
 */
export interface WorkflowExport {
  format: string;
  name: string;
  params: WorkflowParam[];
  nodes: Omit<NodeDTO, "id">[];
  edges: EdgeDTO[];
}

/** Una versione salvata di un workflow (GET /api/workflows/:id/revisions). */
export interface WorkflowRevision {
  version: number;
  created_at: string;
  actor?: string;
  name: string;
  node_count: number;
}

/** Una versione con il workflow di allora (GET /api/workflows/:id/revisions/:version). */
export interface WorkflowRevisionDetail {
  version: number;
  created_at: string;
  actor?: string;
  workflow: WorkflowExport;
}

/** Body di POST /api/workflows/:id/run-assets: un run in background per asset. */
export interface RunAssetsRequest {
  params?: ParamValues;
  assets: TriggerAssets;
}

/** Risposta 202 di run-assets: gli host avviati e quanti ne restano oltre il limite. */
export interface RunAssetsResponse {
  hosts: string[];
  skipped: number;
}

/** Selettore degli asset di un trigger: un run per asset confermato che corrisponde. */
export interface TriggerAssets {
  /** Parametro del workflow che riceve l'host dell'asset. */
  param: string;
  tag?: string;
  /** Criticità minima. */
  criticality?: Criticality | "";
}

export interface Trigger {
  id: number;
  workflow_id: number;
  type: string;
  cron_expr: string;
  enabled: boolean;
  params?: ParamValues;
  assets?: TriggerAssets;
  /** Chi l'ha creato (forma di services/identita); assente per i trigger di prima. */
  created_by?: string;
  created_at: string;
}

/** Body di POST /api/workflows/:id/triggers. */
export interface TriggerRequest {
  cron_expr: string;
  params?: ParamValues;
  assets?: TriggerAssets;
}
