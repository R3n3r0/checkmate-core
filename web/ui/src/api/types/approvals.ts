/* ---------- approvazioni ---------- */

export type ApprovalStatus = "pending" | "approved" | "rejected" | "expired" | "cancelled";

/** Richiesta di approvazione (GET /api/approvals): di approval-gate@builtin o, con kind "policy", di una regola di policy. */
export interface Approval {
  id: number;
  workflow_id: number;
  workflow_name?: string;
  run_id: number;
  origin_run_id: number;
  node_id: number;
  status: ApprovalStatus;
  title: string;
  message?: string;
  /** JSON (troncato) dei dati arrivati al nodo: ciò su cui si decide. */
  summary?: string;
  approver_role: "operator" | "admin" | string;
  approvers?: string[];
  signed_links: boolean;
  on_timeout: "reject" | "fail" | string;
  expires_at: string;
  decided_by?: string;
  decided_via?: "console" | "link" | "timeout" | "system" | string;
  comment?: string;
  decided_at?: string;
  created_at: string;
  /** Chi chiede può decidere ora; se no, reason spiega perché. */
  can_decide: boolean;
  reason?: string;
  /** "policy": aperta da una regola con esito approvazione prima che il nodo parta; assente per approval-gate. */
  kind?: "policy" | string;
  /** Giro del ciclo del nodo, per le richieste della policy. */
  iteration?: string;
  /** Regola di policy che l'ha chiesta ("db:N"). */
  rule?: string;
  /**
   * Chi risponde del run (chi l'ha lanciato o ha lanciato i run che riprende,
   * chi ha creato il trigger o il token API che l'ha lanciato), nella forma
   * di services/identita ("persona:sub=<subject>;email=<email>",
   * "apikey:id=<ID>;nome=<nome>", "token"; "ignoto" per un trigger di prima):
   * non la può decidere. Si legge con requesterOf.
   */
  requested_by?: string;
}

export interface ApprovalPage {
  items: Approval[];
  /** Richieste ancora aperte, in tutto. */
  pending: number;
}

/** Ciò che un link firmato mostra prima di decidere (POST /api/approval-links/inspect). */
export interface ApprovalLink {
  id: number;
  title: string;
  message?: string;
  summary?: string;
  status: ApprovalStatus;
  /** La decisione che il link prende. */
  decision: "approved" | "rejected";
  expires_at: string;
  decided_by?: string;
  decided_at?: string;
}
