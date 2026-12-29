import type { AssetMeta, Finding, FindingEvent } from "../types";
import { H, ago, now } from "./common";
import { MOCK_FINDINGS } from "./findings";

// Triage già deciso per alcuni finding demo, per ID: endpoints.ts lo unisce
// ai finding come fa il server.
const endOfDayIn = (days: number) => `${new Date(now + days * 24 * H).toISOString().slice(0, 10)}T23:59:59Z`;
export const MOCK_TRIAGE: Record<number, Partial<Finding>> = {
  2: { triage_state: "acknowledged", triage_reason: "", triage_expires_at: null, assignee: "ops@example.com", triage_updated_at: ago(20 * H), triage_updated_by: "ops@example.com" },
  4: { triage_state: "false_positive", triage_reason: "Il banner è di un honeypot del SOC.", triage_expires_at: null, assignee: "", triage_updated_at: ago(70 * H), triage_updated_by: "admin@example.com" },
  9: { triage_state: "accepted_risk", triage_reason: "Rete isolata, dismissione prevista a fine trimestre.", triage_expires_at: endOfDayIn(18), assignee: "Team Rete", triage_updated_at: ago(90 * H), triage_updated_by: "admin@example.com" },
  13: { triage_state: "fixed_pending_verification", triage_reason: "", triage_expires_at: null, assignee: "Team Web", triage_updated_at: ago(3 * H), triage_updated_by: "ops@example.com" },
};

// Metadati di alcuni host dei finding, e di uno che non ha finding aperti.
// open e max_severity li ricalcola endpoints.ts dai finding.
export const MOCK_ASSETS: AssetMeta[] = [
  { id: 1, host: "10.0.4.12", owner: "Team Infrastruttura", tags: ["dmz", "pci"], criticality: "critical", notes: "Gateway dei pagamenti.", updated_by: "admin@example.com", created_at: ago(400 * H), updated_at: ago(30 * H), open: 0, max_severity: "", status: "confirmed" },
  { id: 2, host: "web.esempio.it", owner: "Team Web", tags: ["dmz", "env:prod"], criticality: "high", notes: "", updated_by: "ops@example.com", created_at: ago(300 * H), updated_at: ago(50 * H), open: 0, max_severity: "", status: "confirmed" },
  { id: 3, host: "10.0.7.2", owner: "Team Infrastruttura", tags: ["lan"], criticality: "medium", notes: "", updated_by: "ops@example.com", created_at: ago(200 * H), updated_at: ago(80 * H), open: 0, max_severity: "", status: "confirmed" },
  { id: 4, host: "192.168.10.5", owner: "", tags: ["lab"], criticality: "low", notes: "Macchina di test, si può spegnere.", updated_by: "ops@example.com", created_at: ago(100 * H), updated_at: ago(90 * H), open: 0, max_severity: "", status: "confirmed" },
  { id: 5, host: "10.0.9.1", owner: "Team Rete", tags: ["lan"], criticality: "high", notes: "Core switch: nessun finding aperto.", updated_by: "admin@example.com", created_at: ago(500 * H), updated_at: ago(120 * H), open: 0, max_severity: "", status: "confirmed" },
  { id: 6, host: "shop.esempio.it", owner: "", tags: [], criticality: "", notes: "", updated_by: "checkmate (scoperta)", created_at: ago(26 * H), updated_at: ago(26 * H), open: 0, max_severity: "", status: "discovered", source: "workflow 2 · subdomain-enum", first_seen: ago(26 * H), last_seen: ago(2 * H) },
  { id: 7, host: "staging.esempio.it", owner: "", tags: [], criticality: "", notes: "", updated_by: "checkmate (scoperta)", created_at: ago(26 * H), updated_at: ago(26 * H), open: 0, max_severity: "", status: "discovered", source: "workflow 2 · subdomain-enum", first_seen: ago(26 * H), last_seen: ago(2 * H) },
  { id: 8, host: "cdn.fornitore.example", owner: "", tags: [], criticality: "", notes: "Non è nostro: CDN del fornitore.", updated_by: "ops@example.com", created_at: ago(70 * H), updated_at: ago(60 * H), open: 0, max_severity: "", status: "excluded", source: "workflow 1 · web-crawl", first_seen: ago(70 * H), last_seen: ago(5 * H) },
];

export const MOCK_EVENTS: FindingEvent[] = (() => {
  const ev: FindingEvent[] = [];
  let id = 1;
  for (const f of MOCK_FINDINGS) {
    ev.push({ id: id++, finding_id: f.id, workflow_id: f.workflow_id, run_id: f.last_run_id - 40, type: "new", severity: f.severity, asset: f.asset, title: f.title, created_at: f.first_seen });
    if (f.id % 4 === 0) {
      ev.push({ id: id++, finding_id: f.id, workflow_id: f.workflow_id, run_id: f.last_run_id - 12, type: "changed", severity: f.severity, asset: f.asset, title: f.title, created_at: ago(Date.parse(f.first_seen) > 0 ? 30 * H : 0) });
    }
    if (f.status === "resolved" && f.resolved_at) {
      ev.push({ id: id++, finding_id: f.id, workflow_id: f.workflow_id, run_id: f.last_run_id, type: "resolved", severity: f.severity, asset: f.asset, title: f.title, created_at: f.resolved_at });
    }
  }
  return ev.sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at));
})();
