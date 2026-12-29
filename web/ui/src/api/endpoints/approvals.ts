import { api, ApiError, qs } from "../client";
import { isDemo } from "../mode";
import { arr } from "../normalize";
import * as mock from "../mock";
import { clone, demoOnly, nowIso } from "./state";
import type { Approval, ApprovalLink, ApprovalPage, ApprovalStatus } from "../types";

/* ---------------- approvazioni ---------------- */

const demoApprovals: Approval[] = clone(mock.MOCK_APPROVALS);

/** Richieste di approvazione; con status=pending da quella che scade prima. */
export async function listApprovals(f: { status?: ApprovalStatus | ""; run_id?: number; workflow_id?: number } = {}): Promise<ApprovalPage> {
  if (isDemo()) {
    let items = demoApprovals.filter((a) => (!f.status || a.status === f.status) && (!f.run_id || a.run_id === f.run_id || a.origin_run_id === f.run_id));
    items = f.status === "pending" ? [...items].sort((a, b) => a.expires_at.localeCompare(b.expires_at)) : [...items].sort((a, b) => b.id - a.id);
    return { items: clone(items), pending: demoApprovals.filter((a) => a.status === "pending").length };
  }
  const r = await api<ApprovalPage>(`/api/approvals${qs({ status: f.status, run_id: f.run_id, workflow_id: f.workflow_id })}`);
  return { items: arr(r?.items), pending: r?.pending ?? 0 };
}

export async function getApproval(id: number): Promise<Approval> {
  if (isDemo()) {
    const a = demoApprovals.find((x) => x.id === id);
    if (!a) throw new ApiError(404, "richiesta di approvazione non trovata");
    return clone(a);
  }
  return api<Approval>(`/api/approvals/${id}`);
}

/** Approva o rifiuta: il run in attesa prosegue in background. */
export async function decideApproval(id: number, decision: "approve" | "reject", comment: string): Promise<Approval> {
  if (isDemo()) {
    const a = demoApprovals.find((x) => x.id === id);
    if (!a) throw new ApiError(404, "richiesta di approvazione non trovata");
    if (a.status !== "pending") throw new ApiError(409, `la richiesta è già stata decisa: ${a.status}`);
    Object.assign(a, {
      status: decision === "approve" ? "approved" : "rejected",
      decided_by: "demo",
      decided_via: "console",
      comment,
      decided_at: nowIso(),
      can_decide: false,
      reason: `la richiesta è già stata decisa`,
    });
    return clone(a);
  }
  return api<Approval>(`/api/approvals/${id}/decision`, { method: "POST", json: { decision, comment } });
}

/** Legge un link firmato senza decidere: non chiede login. */
export async function inspectApprovalLink(token: string): Promise<ApprovalLink> {
  if (isDemo()) demoOnly();
  return api<ApprovalLink>("/api/approval-links/inspect", { method: "POST", json: { token } });
}

/** Applica la decisione di un link firmato: vale una volta. */
export async function decideApprovalLink(token: string, comment: string): Promise<ApprovalLink> {
  if (isDemo()) demoOnly();
  return api<ApprovalLink>("/api/approval-links/decide", { method: "POST", json: { token, comment } });
}
