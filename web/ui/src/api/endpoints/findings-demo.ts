// Helper demo condivisi dei finding: query, lettura con triage e metadati
// host, filtro e conteggi. Usati da findings, dashboard ed export. Interno,
// non ri-esportato dal barrel.

import { qs } from "../client";
import * as mock from "../mock";
import { demo } from "./state";
import { severityRank } from "@/lib/severity";
import { NO_HOST } from "@/lib/hosts";
import { criticalityRank, NO_VALUE } from "@/lib/assets";
import { effectiveTriage, isSuppressed, matchesTriage } from "@/lib/triage";
import { withSla } from "@/lib/sla";
import type { AssetMeta, Finding, FindingFilters, TriageState } from "../types";

export function findingQuery(f: FindingFilters) {
  return qs({
    status: f.status,
    severity: f.severity,
    asset: f.asset,
    host: f.host,
    kind: f.kind,
    workflow_id: f.workflow_id,
    run_id: f.run_id,
    search: f.search,
    overdue: f.overdue ? "true" : undefined,
    tag: f.tag,
    owner: f.owner,
    criticality: f.criticality,
    triage: f.triage,
    assignee: f.assignee,
    expires_within: f.expires_within,
    page: f.page,
    size: f.size,
  });
}

/**
 * I finding demo con il loro triage (in demo.triage) e le scadenze della
 * politica demo, come li darebbe il server: un rischio accettato scaduto
 * vale none, e un soppresso non è mai in ritardo.
 */
export const demoFindings = () =>
  mock.MOCK_FINDINGS.map((f) => {
    const t = { ...f, ...demo.triage[f.id] };
    const state = effectiveTriage(t);
    const x = withSla({ ...t, triage_state: state, ...(state === "none" ? { triage_reason: "", triage_expires_at: null } : {}) }, demo.sla.policy);
    return { ...x, overdue: !!x.overdue && !isSuppressed(state) };
  });

/** In demo, come il server: i metadati dell'host uniti al finding. */
export function withDemoMeta<T extends { host: string }>(x: T): T & { owner: string; tags: string[]; criticality: AssetMeta["criticality"] } {
  const m = x.host ? demo.assets.find((a) => a.host === x.host) : undefined;
  return { ...x, owner: m?.owner ?? "", tags: [...(m?.tags ?? [])], criticality: m?.criticality ?? "" };
}

export function demoFilter(f: FindingFilters): Finding[] {
  const min = f.severity ? severityRank(f.severity) : -1;
  const q = (f.search ?? "").trim().toLowerCase();
  return demoFindings().map(withDemoMeta).filter((x) => {
    if (f.overdue && !x.overdue) return false;
    if (f.status && f.status !== "all" && x.status !== f.status) return false;
    if (min >= 0 && severityRank(x.severity) < min) return false;
    if (f.asset && x.asset !== f.asset) return false;
    if (f.host && x.host !== (f.host === NO_HOST ? "" : f.host)) return false;
    if (f.kind && x.kind !== f.kind) return false;
    if (f.workflow_id && x.workflow_id !== Number(f.workflow_id)) return false;
    // In demo un run ha trovato i finding che ha visto per ultimo.
    if (f.run_id && x.last_run_id !== Number(f.run_id)) return false;
    if (q && !`${x.title} ${x.asset} ${x.key} ${x.kind}`.toLowerCase().includes(q)) return false;
    if (f.tag && !x.tags.includes(f.tag)) return false;
    if (f.owner && (f.owner === NO_VALUE ? x.owner !== "" : x.owner !== f.owner)) return false;
    if (f.criticality && (f.criticality === NO_VALUE ? x.criticality !== "" : criticalityRank(x.criticality) < criticalityRank(f.criticality))) return false;
    if (!matchesTriage(x, f)) return false;
    return true;
  }).sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || Date.parse(b.last_seen) - Date.parse(a.last_seen));
}

/** Conteggi per stato di triage, come by_triage di GET /api/findings/hosts. */
export function countTriage(rows: Finding[]): Partial<Record<TriageState, number>> {
  const out: Partial<Record<TriageState, number>> = {};
  for (const r of rows) out[r.triage_state ?? "none"] = (out[r.triage_state ?? "none"] ?? 0) + 1;
  return out;
}
