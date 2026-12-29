// Esecuzioni: scelta del run da confrontare, ordine dei due run, confronto
// dei finding (lo stesso del server, usato dalla modalità demo) e conteggi
// del riepilogo.

import type { ParamValues, RunComparison, RunDigest, RunFinding, RunStatus, RunSummary, Severity } from "@/api/types";
import { SEVERITIES, severityRank } from "./severity";

/** Un run concluso: si può riepilogare e confrontare. */
export const isConcluded = (s: RunStatus): boolean => s === "SUCCESS" || s === "FAILED";

/** Stessi valori dei parametri (ordine delle chiavi e delle liste compreso). */
export function sameParams(a: ParamValues | undefined, b: ParamValues | undefined): boolean {
  const norm = (v: ParamValues | undefined) =>
    JSON.stringify(
      Object.keys(v ?? {})
        .sort()
        .map((k) => [k, v![k]]),
    );
  return norm(a) === norm(b);
}

/**
 * Il run con cui confrontare run: il più recente fra quelli conclusi, più
 * vecchi e con l'output ancora presente, preferendo lo stesso bersaglio
 * (stessi parametri). undefined se non ce n'è.
 */
export function previousRun(runs: RunSummary[], run: Pick<RunSummary, "id" | "params">): RunSummary | undefined {
  const prima = runs.filter((r) => r.id < run.id && isConcluded(r.status) && !r.output_pruned).sort((a, b) => b.id - a.id);
  return prima.find((r) => sameParams(r.params, run.params)) ?? prima[0];
}

/** I due run in ordine: base è il più vecchio. */
export function orderPair(a: number, b: number): { base: number; target: number } {
  return a < b ? { base: a, target: b } : { base: b, target: a };
}

/** Dal più grave, poi per asset e titolo: l'ordine del server. */
export function sortFindings(fs: RunFinding[]): RunFinding[] {
  return [...fs].sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || a.asset.localeCompare(b.asset) || a.title.localeCompare(b.title));
}

/** Confronta i finding di due run per impronta, come GET /api/runs/compare. */
export function compareFindings(base: RunFinding[], target: RunFinding[]): Pick<RunComparison, "added" | "removed" | "changed" | "unchanged"> {
  const prima = new Map(base.map((f) => [f.fingerprint, f]));
  const visti = new Set<string>();
  const out: Pick<RunComparison, "added" | "removed" | "changed" | "unchanged"> = { added: [], removed: [], changed: [], unchanged: 0 };
  for (const f of target) {
    visti.add(f.fingerprint);
    const p = prima.get(f.fingerprint);
    if (!p) out.added.push(f);
    else if (p.severity !== f.severity || p.title !== f.title) out.changed.push({ before: p, after: f });
    else out.unchanged++;
  }
  out.removed = base.filter((f) => !visti.has(f.fingerprint));
  return out;
}

/** Finding filtrati per gravità e testo (titolo, asset, tipo). */
export function filterFindings(fs: RunFinding[], sev: Severity | "", text: string): RunFinding[] {
  const q = text.trim().toLowerCase();
  return fs.filter((f) => (!sev || f.severity === sev) && (!q || `${f.title} ${f.asset} ${f.kind}`.toLowerCase().includes(q)));
}

/** Riepilogo calcolato da un elenco di finding (modalità demo). */
export function digestOf(fs: RunFinding[], extra: Partial<RunDigest> = {}): RunDigest {
  const by = Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as Record<Severity, number>;
  const hosts = new Map<string, number>();
  for (const f of fs) {
    by[f.severity]++;
    const h = hostOf(f.asset);
    if (h) hosts.set(h, (hosts.get(h) ?? 0) + 1);
  }
  return {
    findings: fs.length,
    by_severity: by,
    events: { new: 0, resolved: 0, changed: 0, reopened: 0 },
    nodes: {},
    hosts: [...hosts.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).map(([h]) => h).slice(0, 20),
    host_count: hosts.size,
    assets_discovered: 0,
    ...extra,
  };
}

/** Host di un asset: URL, host:porta o nome. */
export function hostOf(asset: string): string {
  let h = asset.trim();
  const i = h.indexOf("://");
  if (i >= 0) h = h.slice(i + 3).split(/[/?#]/)[0];
  h = h.replace(/^\[|\](:\d+)?$/g, "");
  if (/^[^:]+:\d+$/.test(h)) h = h.split(":")[0];
  return h.toLowerCase();
}

/** Somma dei nodi per esito di un riepilogo. */
export const nodeTotal = (d: RunDigest): number => Object.values(d.nodes).reduce((a, n) => a + (n ?? 0), 0);
