import { api, qs } from "../client";
import { isDemo } from "../mode";
import { arr, normDashboard } from "../normalize";
import * as mock from "../mock";
import { groupByHost } from "@/lib/hosts";
import { compareAssetRows } from "@/lib/assets";
import { isSuppressed, matchesTriage } from "@/lib/triage";
import { SEVERITIES } from "@/lib/severity";
import { buildTrend, clampDays } from "@/lib/trend";
import { demoFindings, withDemoMeta } from "./findings-demo";
import { demo, sleep } from "./state";
import type { DashboardSummary, FindingTrend } from "../types";

/* ---------------- dashboard ---------------- */

/** Andamento degli aperti per gravità negli ultimi days giorni (GET /api/findings/trend). */
export async function findingTrend(days: number): Promise<FindingTrend> {
  const d = clampDays(days);
  if (isDemo()) {
    await sleep(120);
    return buildTrend(demoFindings(), d);
  }
  const t = await api<FindingTrend>(`/api/findings/trend${qs({ days: d })}`);
  return { ...t, points: arr(t?.points) };
}

export async function dashboardSummary(): Promise<DashboardSummary> {
  if (isDemo()) {
    await sleep(150);
    // Come il server: gli aperti sono quelli attivi, rischi accettati e
    // falsi positivi si contano a parte.
    const openAll = demoFindings().filter((f) => f.status === "open");
    const open = openAll.filter((f) => !isSuppressed(f.triage_state));
    const accepted = openAll.filter((f) => f.triage_state === "accepted_risk");
    const by = Object.fromEntries(SEVERITIES.map((s) => [s, open.filter((f) => f.severity === s).length])) as DashboardSummary["open_by_severity"];
    const dayAgo = new Date(Date.now() - 24 * 3600_000).toISOString();
    // Come il server: si conta per host, gli asset sono gli endpoint; la
    // classifica mette prima la criticità dell'host.
    const groups = groupByHost(open)
      .map(withDemoMeta)
      .sort((a, b) => compareAssetRows(a, b));
    const hostCount = groups.filter((g) => g.host !== "").length;
    return {
      open_by_severity: by,
      open_total: open.length,
      accepted_total: accepted.length,
      false_positive_total: openAll.filter((f) => f.triage_state === "false_positive").length,
      accepted_expiring_30d: accepted.filter((f) => matchesTriage(f, { expires_within: 30 })).length,
      assets: hostCount,
      finding_hosts: hostCount,
      endpoints: new Set(open.map((f) => f.asset)).size,
      new_last_24h: mock.MOCK_EVENTS.filter((e) => e.type === "new" && e.created_at >= dayAgo).length,
      resolved_last_24h: mock.MOCK_EVENTS.filter((e) => e.type === "resolved" && e.created_at >= dayAgo).length,
      overdue_total: open.filter((f) => f.overdue).length,
      top_assets: groups.slice(0, 10).map((g) => ({
        asset: g.host,
        open: g.open,
        max_severity: g.max_severity,
        endpoints: g.endpoints_total,
        owner: g.owner,
        tags: g.tags,
        criticality: g.criticality,
      })),
      recent_runs: demo.runs.slice(0, 8).map((r) => ({
        run_id: r.id,
        workflow_id: r.workflow_id,
        workflow_name: demo.workflows.find((w) => w.id === r.workflow_id)?.name ?? `#${r.workflow_id}`,
        status: r.status,
        created_at: r.started_at,
      })),
      hosts: demo.hosts.length,
      workflows: demo.workflows.length,
      plugins: demo.plugins.length,
    };
  }
  return normDashboard(await api<DashboardSummary>("/api/dashboard/summary"));
}
