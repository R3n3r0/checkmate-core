// Normalizzazione delle risposte: Go serializza una slice nil come null, e un
// null al posto di un array fa cadere i componenti (.map, .filter). Ogni lista
// che arriva dall'API passa di qui e diventa [] se manca.

import type {
  DashboardSummary,
  FindingDetail,
  Manifest,
  Page,
  Plugin,
  Port,
  RunAssetsResponse,
  RunComparison,
  RunDigest,
  RunFinding,
  RunRef,
  RunResponse,
  RunSummary,
  RunSummaryResponse,
  Severity,
  Workflow,
  WorkflowExport,
  WorkflowRevision,
  WorkflowRevisionDetail,
} from "./types";

/** L'array così com'è, oppure [] se null, undefined o non un array. */
export const arr = <T>(v: T[] | null | undefined): T[] => (Array.isArray(v) ? v : []);

const ports = (v: Port[] | null | undefined): Port[] => arr(v);

export function normManifest(m: Manifest | null | undefined): Manifest {
  const x = (m ?? {}) as Manifest;
  return {
    ...x,
    name: x.name ?? "",
    version: x.version ?? "",
    category: x.category ?? "",
    ui: x.ui ?? { type: "json" },
    inputs: ports(x.inputs),
    outputs: ports(x.outputs),
    requires: arr(x.requires),
    examples: arr(x.examples).map((e) => ({ ...e, chain: arr(e.chain) })),
  };
}

export const normPlugin = (p: Plugin): Plugin => ({ ...p, manifest: normManifest(p.manifest) });
export const normPlugins = (v: Plugin[] | null | undefined): Plugin[] => arr(v).map(normPlugin);

export function normWorkflow(w: Workflow): Workflow {
  return { ...w, params: arr(w?.params), nodes: arr(w?.nodes), edges: arr(w?.edges) };
}

export function normExport(x: WorkflowExport): WorkflowExport {
  return { ...x, format: x?.format ?? "", name: x?.name ?? "", params: arr(x?.params), nodes: arr(x?.nodes), edges: arr(x?.edges) };
}

export const normRevisions = (v: WorkflowRevision[] | null | undefined): WorkflowRevision[] => arr(v).map((r) => ({ ...r, name: r.name ?? "", node_count: r.node_count ?? 0 }));

export function normRevision(r: WorkflowRevisionDetail): WorkflowRevisionDetail {
  return { ...r, workflow: normExport(r?.workflow) };
}

export function normRunAssets(r: RunAssetsResponse): RunAssetsResponse {
  return { hosts: arr(r?.hosts), skipped: r?.skipped ?? 0 };
}

const num = (v: unknown): number => (typeof v === "number" && Number.isFinite(v) ? v : 0);

/** Riepilogo di un run con tutte le chiavi presenti (zero dove mancano). */
export function normDigest(d: RunDigest | null | undefined): RunDigest | undefined {
  if (!d) return undefined;
  const sev = (d.by_severity ?? {}) as Partial<Record<Severity, number>>;
  const ev = (d.events ?? {}) as Partial<RunDigest["events"]>;
  return {
    ...d,
    findings: num(d.findings),
    by_severity: { critical: num(sev.critical), high: num(sev.high), medium: num(sev.medium), low: num(sev.low), info: num(sev.info) },
    events: { new: num(ev.new), resolved: num(ev.resolved), changed: num(ev.changed), reopened: num(ev.reopened) },
    nodes: d.nodes ?? {},
    hosts: arr(d.hosts),
    host_count: num(d.host_count),
    assets_discovered: num(d.assets_discovered),
  };
}

const normFinding = (f: RunFinding): RunFinding => ({ ...f, severity: f.severity || "info", title: f.title ?? "", asset: f.asset ?? "", kind: f.kind ?? "" });

export function normRun(r: RunResponse): RunResponse {
  return { ...r, summary: normDigest(r?.summary), node_runs: arr(r?.node_runs) };
}

export const normRunSummaries = (v: RunSummary[] | null | undefined): RunSummary[] => arr(v).map((r) => ({ ...r, summary: normDigest(r.summary) }));

export function normRunSummaryResponse(r: RunSummaryResponse): RunSummaryResponse {
  return { ...r, summary: normDigest(r?.summary) ?? normDigest({} as RunDigest)!, findings: arr(r?.findings).map(normFinding) };
}

const normRef = (r: RunRef): RunRef => ({ ...r, summary: normDigest(r?.summary) });

export function normComparison(c: RunComparison): RunComparison {
  return {
    ...c,
    base: normRef(c?.base),
    target: normRef(c?.target),
    added: arr(c?.added).map(normFinding),
    removed: arr(c?.removed).map(normFinding),
    changed: arr(c?.changed).map((x) => ({ before: normFinding(x.before), after: normFinding(x.after) })),
    unchanged: num(c?.unchanged),
    nodes: arr(c?.nodes).map((n) => ({ ...n, base_findings: num(n.base_findings), target_findings: num(n.target_findings) })),
  };
}

export function normPage<T>(r: Page<T> | null | undefined): Page<T> {
  return { items: arr(r?.items), total: r?.total ?? 0 };
}

export function normFindingDetail(f: FindingDetail): FindingDetail {
  return { ...f, events: arr(f?.events), comments: arr(f?.comments) };
}

export function normDashboard(d: DashboardSummary): DashboardSummary {
  return { ...d, top_assets: arr(d?.top_assets).map((t) => ({ ...t, tags: arr(t.tags) })), recent_runs: arr(d?.recent_runs) };
}
