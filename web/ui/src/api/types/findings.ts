/* ---------- findings ---------- */

import type { Criticality, Severity } from "./common";

export type FindingStatus = "open" | "resolved";

export interface Finding {
  id: number;
  fingerprint: string;
  workflow_id: number;
  asset: string;
  /** Macchina dell'asset, per raggruppare; "" se l'asset non è un host. Non fa parte dell'identità. */
  host: string;
  kind: string;
  key: string;
  severity: Severity;
  title: string;
  detail?: string;
  port?: number;
  protocol?: string;
  evidence?: Record<string, unknown> | null;
  references?: string[] | null;
  status: FindingStatus;
  first_seen: string;
  last_seen: string;
  resolved_at: string | null;
  last_run_id: number;
  /** Scadenza della politica SLA (first_seen + giorni della gravità); null se la gravità non ne ha. Calcolata dal server. */
  due_at?: string | null;
  /** Aperto e oltre la scadenza. */
  overdue?: boolean;
  /** Metadati dell'host (GET /api/assets) al momento della lettura; vuoti se non ne ha. */
  owner?: string;
  tags?: string[];
  criticality?: Criticality | "";
  /** Decisione di una persona, separata da status; un rischio accettato scaduto arriva già come "none". Assente da un server senza triage. */
  triage_state?: TriageState;
  triage_reason?: string;
  /** Scadenza del rischio accettato. */
  triage_expires_at?: string | null;
  assignee?: string;
  triage_updated_at?: string | null;
  triage_updated_by?: string;
}

/* ---------- triage ---------- */

export type TriageState = "none" | "acknowledged" | "accepted_risk" | "false_positive" | "fixed_pending_verification";

/** Body di PATCH /api/findings/{id}/triage: i campi assenti restano come sono. */
export interface TriageRequest {
  state?: TriageState;
  /** Obbligatorio per accepted_risk e false_positive. */
  reason?: string;
  /** Solo per accepted_risk: data AAAA-MM-GG (valida fino a fine giornata UTC), al massimo fra un anno. */
  expires_at?: string;
  /** "" toglie l'assegnatario. */
  assignee?: string;
}

export interface BulkTriageRequest extends TriageRequest {
  ids: number[];
}

export interface BulkTriageResult {
  updated: number;
  unchanged: number;
  errors: { id: number; error: string }[];
}

export type TriageCause = "user" | "expired" | "resolved" | "seen_again" | "escalated";

/** Una voce di GET /api/findings/{id}/history. */
export interface TriageEvent {
  id: number;
  finding_id: number;
  from_state: TriageState;
  to_state: TriageState;
  from_assignee: string;
  to_assignee: string;
  reason: string;
  expires_at: string | null;
  /** "sistema" per i cambi automatici. */
  actor: string;
  cause: TriageCause;
  run_id: number;
  created_at: string;
}

export interface FindingComment {
  id: number;
  finding_id: number;
  author: string;
  text: string;
  created_at: string;
}

export type FindingEventType = "new" | "resolved" | "changed" | "reopened";

export interface FindingEvent {
  id: number;
  finding_id: number;
  workflow_id: number;
  run_id: number;
  type: FindingEventType;
  severity: Severity;
  asset: string;
  title: string;
  created_at: string;
}

export interface FindingDetail extends Finding {
  events: FindingEvent[];
  /** Dal più vecchio. */
  comments: FindingComment[];
}

export interface FindingFilters {
  status?: "open" | "resolved" | "all";
  severity?: Severity | "";
  asset?: string;
  /** Host esatto; "-" per i finding senza host. */
  host?: string;
  kind?: string;
  workflow_id?: number | "";
  /** Solo i finding trovati da questo run (finché il run ha l'output dei nodi). */
  run_id?: number | "";
  search?: string;
  /** Solo i finding aperti oltre la scadenza SLA. */
  overdue?: boolean;
  /** Tag esatto dell'host. */
  tag?: string;
  /** Proprietario esatto dell'host; "-" per gli host senza. */
  owner?: string;
  /** Criticità minima dell'host; "-" per gli host senza. */
  criticality?: Criticality | "-" | "";
  /** Stato di triage; "active" senza rischi accettati e falsi positivi, "suppressed" solo quelli; "" nessun filtro. */
  triage?: TriageFilter;
  /** Assegnatario esatto; "-" per i finding senza. */
  assignee?: string;
  /** Solo i rischi accettati che scadono entro tanti giorni. */
  expires_within?: number | "";
  page?: number;
  size?: number;
}

export type TriageFilter = TriageState | "active" | "suppressed" | "";

export interface Page<T> {
  items: T[];
  total: number;
}

/** Una riga di GET /api/findings/hosts. */
export interface HostSummary {
  /** "" per i finding il cui asset non è un host. */
  host: string;
  open: number;
  max_severity: Severity;
  by_severity: Record<Severity, number>;
  /** Asset distinti dell'host, al massimo 20; endpoints_total li conta tutti. */
  endpoints: string[];
  endpoints_total: number;
  last_seen: string;
  /** ID dei metadati dell'host (/api/assets/{id}), 0 se non ne ha. */
  asset_id?: number;
  owner?: string;
  tags?: string[];
  criticality?: Criticality | "";
  /** Finding del gruppo per stato di triage. */
  by_triage?: Partial<Record<TriageState, number>>;
}
