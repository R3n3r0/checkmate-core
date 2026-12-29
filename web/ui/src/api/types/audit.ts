/* ---------- audit ---------- */

export interface AuditEntry {
  id: number;
  at: string;
  method: string;
  path: string;
  status: number;
  role: string;
  /** Utente della sessione SSO (email o subject); assente per token e anonimi. */
  user?: string;
  remote_addr: string;
  target_id: string;
}
