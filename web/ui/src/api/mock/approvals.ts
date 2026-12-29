import type { Approval } from "../types";
import { H, ago, now } from "./common";

// Richieste di approval-gate: una aperta (si può decidere anche in demo), una
// solo per un amministratore, e due già chiuse con la loro decisione.
export const MOCK_APPROVALS: Approval[] = [
  {
    id: 12, workflow_id: 2, workflow_name: "Esposizione web", run_id: 41, origin_run_id: 41, node_id: 9, status: "pending",
    title: "Apertura ticket per le CVE sfruttate", message: "Controlla l'elenco prima di aprire i ticket su Jira.",
    summary: '{"findings":[{"asset":"10.0.1.15","kind":"cve","key":"CVE-2024-3400","severity":"critical"},{"asset":"10.0.1.22","kind":"cve","key":"CVE-2023-4966","severity":"high"}]}',
    approver_role: "operator", signed_links: false, on_timeout: "reject", expires_at: new Date(now + 20 * H).toISOString(),
    created_at: ago(4 * H), can_decide: true,
  },
  {
    id: 11, workflow_id: 3, workflow_name: "Report mensile", run_id: 38, origin_run_id: 38, node_id: 14, status: "pending",
    title: "Invio del report al cliente", approver_role: "admin", approvers: ["ciso@example.com"], signed_links: false,
    on_timeout: "fail", expires_at: new Date(now + 60 * H).toISOString(), created_at: ago(12 * H),
    can_decide: false, reason: "questa richiesta la decidono solo le persone indicate nel nodo, entrate con SSO",
  },
  {
    id: 9, workflow_id: 2, workflow_name: "Esposizione web", run_id: 33, origin_run_id: 33, node_id: 9, status: "approved",
    title: "Apertura ticket per le CVE sfruttate", approver_role: "operator", signed_links: true, on_timeout: "reject",
    expires_at: ago(24 * H), created_at: ago(70 * H), decided_by: "link firmato", decided_via: "link",
    comment: "ok, procedere", decided_at: ago(66 * H), can_decide: false, reason: "la richiesta è già stata decisa: approved",
  },
  {
    id: 7, workflow_id: 2, workflow_name: "Esposizione web", run_id: 29, origin_run_id: 29, node_id: 9, status: "expired",
    title: "Apertura ticket per le CVE sfruttate", approver_role: "operator", signed_links: false, on_timeout: "reject",
    expires_at: ago(120 * H), created_at: ago(144 * H), decided_by: "scadenza", decided_via: "timeout",
    decided_at: ago(120 * H), can_decide: false, reason: "la richiesta è già stata decisa: expired",
  },
];
