// Dimensione host dei finding: la macchina a cui appartiene l'asset.
// 127.0.0.1, http://127.0.0.1:18765 e http://127.0.0.1:18765/ sono tre asset
// (tre identità, che non cambiano) ma un host solo. Il server calcola l'host
// all'ingest (findings.HostOf); qui ci sono gli aiuti per mostrarlo.

import type { Finding, HostSummary, Severity } from "@/api/types";
import { SEVERITIES, severityRank } from "@/lib/severity";

/** Valore del filtro host che seleziona i finding senza host. */
export const NO_HOST = "-";
/** Come si mostra il gruppo dei finding senza host. */
export const NO_HOST_LABEL = "—";

/** Nome del gruppo di un host: l'host, o "—" se l'asset non è un host. */
export const hostLabel = (host: string | null | undefined): string => host || NO_HOST_LABEL;

/** Valore del filtro host per un gruppo: il gruppo senza host diventa NO_HOST. */
export const hostFilterValue = (host: string | null | undefined): string => host || NO_HOST;

const NON_HOST = new Set(["workflow"]);
const ADVISORY = /^(cve-\d{4}-\d{4,}|ghsa(-[0-9a-z]{4}){3})$/i;
const LABEL = /^(?!-)[a-z0-9_\-\u0080-￿]{1,63}(?<!-)$/;

function hostPart(h: string): string {
  h = h.replace(/^\[/, "").replace(/\]$/, "").toLowerCase().replace(/\.$/, "");
  if (!h) return "";
  if (h.includes(":")) return h; // IPv6: il server la rende canonica
  if (NON_HOST.has(h) || ADVISORY.test(h)) return "";
  return h.length <= 253 && h.split(".").every((l) => LABEL.test(l)) ? h : "";
}

/**
 * Host di un asset, come findings.HostOf ma semplificato (niente forma
 * canonica degli IPv6 né delle reti): serve solo ai dati della modalità
 * demo. In modalità live l'host arriva dal server.
 */
export function hostOf(asset: string): string {
  let a = asset.trim();
  if (!a) return "";
  if (a.includes("://")) {
    try {
      return hostPart(new URL(a).hostname);
    } catch {
      return "";
    }
  }
  if (/^[\d.]+\/\d+$/.test(a)) return a;
  a = a.split(/[/?#]/)[0];
  const v6 = /^\[([^\]]+)\](?::\d+)?$/.exec(a);
  if (v6) return hostPart(v6[1]);
  if ((a.match(/:/g) ?? []).length === 1) a = a.slice(0, a.indexOf(":"));
  return hostPart(a);
}

/**
 * La parte dell'asset che lo distingue dal suo host, per la colonna asset
 * della vista raggruppata: http://127.0.0.1:18765/ sotto 127.0.0.1 è
 * ":18765/". "" se l'asset è l'host stesso (o ne differisce solo per schema e
 * maiuscole), null se l'host non compare nell'asset: allora si mostra
 * l'asset intero.
 */
export function assetRest(asset: string, host: string | null | undefined): string | null {
  if (!host) return null;
  const a = asset.trim();
  const lower = a.toLowerCase();
  let offset = 0;
  const scheme = lower.indexOf("://");
  if (scheme >= 0) offset = scheme + 3;
  // Credenziali prima dell'host (user:pass@host).
  const tail = lower.slice(offset);
  const end = tail.search(/[/?#]/);
  const at = tail.lastIndexOf("@", end < 0 ? tail.length : end);
  if (at >= 0) offset += at + 1;
  const body = lower.slice(offset);
  for (const cand of [host, `[${host}]`]) {
    if (!body.startsWith(cand)) continue;
    let rest = a.slice(offset + cand.length);
    // Il punto finale del nome (example.com./) non è una differenza.
    if (rest.startsWith(".") && (rest.length === 1 || /^[.][:/?#]/.test(rest))) rest = rest.slice(1);
    if (rest && !/^[:/?#]/.test(rest)) return null; // 10.0.0.1 dentro 10.0.0.12
    return rest;
  }
  return null;
}

/** Le gravità presenti, dalla più grave, con il loro conteggio (gli zeri no). */
export function severityChips(by: Partial<Record<Severity, number>> | null | undefined): { severity: Severity; n: number }[] {
  return SEVERITIES.filter((s) => (by?.[s] ?? 0) > 0).map((s) => ({ severity: s, n: by![s]! }));
}

/** Etichetta "N endpoint" (la parola non cambia al plurale). */
export const endpointsLabel = (n: number): string => `${n} endpoint`;

/**
 * Raggruppa i finding per host come GET /api/findings/hosts: dalla gravità
 * massima, poi per numero di finding, poi per nome; il gruppo senza host ha
 * host "". Serve alla modalità demo.
 */
export function groupByHost(findings: Pick<Finding, "asset" | "host" | "severity" | "last_seen">[], maxEndpoints = 20): HostSummary[] {
  const groups = new Map<string, { s: HostSummary; eps: Set<string> }>();
  for (const f of findings) {
    const h = f.host ?? "";
    let g = groups.get(h);
    if (!g) {
      g = {
        s: { host: h, open: 0, max_severity: "info", by_severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, endpoints: [], endpoints_total: 0, last_seen: f.last_seen },
        eps: new Set(),
      };
      groups.set(h, g);
    }
    g.s.open++;
    g.s.by_severity[f.severity]++;
    if (severityRank(f.severity) > severityRank(g.s.max_severity)) g.s.max_severity = f.severity;
    if (Date.parse(f.last_seen) > Date.parse(g.s.last_seen)) g.s.last_seen = f.last_seen;
    g.eps.add(f.asset);
  }
  return [...groups.values()]
    .map(({ s, eps }) => {
      const all = [...eps].sort();
      return { ...s, endpoints: all.slice(0, maxEndpoints), endpoints_total: all.length };
    })
    .sort((a, b) => severityRank(b.max_severity) - severityRank(a.max_severity) || b.open - a.open || (a.host < b.host ? -1 : a.host > b.host ? 1 : 0));
}
