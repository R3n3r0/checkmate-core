/* ---------- workflow ---------- */

/** WAITING: il run (o il nodo) è fermo su approval-gate in attesa di una decisione. */
export type RunStatus = "PENDING" | "RUNNING" | "SUCCESS" | "FAILED" | "SKIPPED" | "WAITING";

export interface WorkflowSummary {
  id: number;
  name: string;
  enabled: boolean;
  /** Team del workflow; "" o assente: comune. */
  team?: string;
  node_count: number;
  /** Quanti parametri chiede il workflow (0 con un server che non li conosce). */
  param_count?: number;
  created_at: string;
  updated_at: string;
}

export interface NodeDTO {
  /** ID di un nodo già salvato: nell'update il nodo viene aggiornato sul posto e lo conserva. */
  id?: number;
  key: string;
  name: string;
  plugin_id: string;
  config?: Record<string, unknown>;
  pos_x: number;
  pos_y: number;
}

export interface EdgeDTO {
  from_key: string;
  from_port: string;
  to_key: string;
  to_port: string;
}

/** Tipo di un parametro: un testo o una lista di testi. */
export type WorkflowParamType = "string" | "list";

/**
 * Parametro dichiarato da un workflow: i nodi lo usano nella config come
 * "{{params.<name>}}", il valore arriva dal run o dal trigger.
 */
export interface WorkflowParam {
  name: string;
  title?: string;
  description?: string;
  type: WorkflowParamType;
  required?: boolean;
  default?: string | string[];
  /** Il valore identifica il bersaglio: con almeno un target, solo questi separano i finding. */
  target?: boolean;
}

/** Valori dei parametri di un run o di un trigger. */
export type ParamValues = Record<string, string | string[]>;

export interface WorkflowSaveRequest {
  name: string;
  enabled?: boolean;
  /** Assente: alla creazione il team di default, alla modifica invariato. */
  team?: string;
  params?: WorkflowParam[];
  nodes: NodeDTO[];
  edges: EdgeDTO[];
}

/** Bozza di nl-workflow-builder (POST /api/workflows/draft): non è salvata. */
export interface WorkflowDraft {
  name: string;
  nodes: NodeDTO[];
  edges: EdgeDTO[];
  /** Trigger proposto, vuoto se la richiesta non chiede una pianificazione. */
  cron: string;
  /** Spiegazione del modello: testo non fidato, si mostra come testo semplice. */
  notes: string;
  valid: boolean;
  errors?: string[];
  warnings?: string[];
  rounds: number;
  model: string;
  endpoint: string;
  format: string;
}

export interface NodeResponse {
  id: number;
  name: string;
  plugin_id: string;
  config?: Record<string, unknown> | null;
  pos_x: number;
  pos_y: number;
}

export interface EdgeResponse {
  id: number;
  from_node_id: number;
  from_port: string;
  to_node_id: number;
  to_port: string;
}

export interface Workflow {
  id: number;
  name: string;
  enabled: boolean;
  team?: string;
  /** Parametri dichiarati; sempre una lista (vuota con un server vecchio, vedi normWorkflow). */
  params: WorkflowParam[];
  nodes: NodeResponse[];
  edges: EdgeResponse[];
}
