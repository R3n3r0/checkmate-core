// Andamento dei finding aperti (GET /api/findings/trend): righe per il
// grafico della Dashboard, variazione sul periodo e, per la modalità demo, la
// stessa ricostruzione del server. Logica pura, senza React.

import type { FindingTrend, Severity, TrendPoint } from "@/api/types";
import { SEVERITIES } from "@/lib/severity";

/** Periodi selezionabili nel grafico, in giorni. */
export const TREND_PERIODS = [7, 30, 90, 365] as const;
export const DEFAULT_TREND_DAYS = 30;
export const MAX_TREND_DAYS = 365;

export type TrendRow = { date: string; label: string; total: number } & Record<Severity, number>;

/** "2026-11-26" → "26/11", come le date brevi della console. */
export function shortDate(date: string): string {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(date);
  return m ? `${m[3]}/${m[2]}` : date;
}

/** Righe del grafico: una per giorno, tutte le gravità presenti (anche a zero). */
export function trendRows(t: FindingTrend | undefined | null): TrendRow[] {
  return (t?.points ?? []).map((p) => {
    const row = { date: p.date, label: shortDate(p.date), total: 0 } as TrendRow;
    for (const s of SEVERITIES) {
      row[s] = p.by_severity?.[s] ?? 0;
      row.total += row[s];
    }
    return row;
  });
}

export interface TrendDelta {
  first: number;
  last: number;
  delta: number;
}

/** Aperti al primo e all'ultimo punto e la differenza; null senza punti. */
export function trendDelta(t: FindingTrend | undefined | null, sev?: Severity): TrendDelta | null {
  const pts = t?.points ?? [];
  if (!pts.length) return null;
  const v = (p: TrendPoint) => (sev ? (p.by_severity?.[sev] ?? 0) : p.total);
  const first = v(pts[0]);
  const last = v(pts[pts.length - 1]);
  return { first, last, delta: last - first };
}

/** "+3", "−2" o "invariato", come il riepilogo del nodo findings-report. */
export function deltaLabel(n: number): string {
  if (n > 0) return `+${n}`;
  if (n < 0) return `−${-n}`;
  return "invariato";
}

/** Riduce days a 1..MAX_TREND_DAYS, come il server. */
export function clampDays(days: number): number {
  if (!Number.isFinite(days)) return DEFAULT_TREND_DAYS;
  return Math.min(Math.max(Math.trunc(days), 1), MAX_TREND_DAYS);
}

interface TrendSource {
  severity: Severity;
  status: "open" | "resolved";
  first_seen: string;
  resolved_at?: string | null;
}

const DAY = 86_400_000;

/**
 * Ricostruzione del server (services/findings/trend.go) sui finding dati: per
 * ogni giorno da days giorni fa a oggi, quelli aperti alla fine del giorno
 * UTC (oggi: adesso). Aperto all'istante t vuol dire first_seen <= t e mai
 * risolto, o risolto dopo t.
 */
export function buildTrend(findings: TrendSource[], days: number, now: Date = new Date()): FindingTrend {
  const n = clampDays(days);
  const today = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
  const base = today - n * DAY;
  const points: TrendPoint[] = [];
  for (let i = 0; i <= n; i++) {
    const end = i === n ? now.getTime() : base + (i + 1) * DAY;
    const by: Partial<Record<Severity, number>> = {};
    let total = 0;
    for (const s of SEVERITIES) by[s] = 0;
    for (const f of findings) {
      const seen = Date.parse(f.first_seen);
      if (!(seen <= end)) continue;
      if (f.resolved_at) {
        if (Date.parse(f.resolved_at) <= end) continue;
      } else if (f.status === "resolved") {
        continue;
      }
      by[f.severity] = (by[f.severity] ?? 0) + 1;
      total++;
    }
    points.push({ date: new Date(base + i * DAY).toISOString().slice(0, 10), by_severity: by, total });
  }
  return {
    days: n,
    generated_at: now.toISOString(),
    points,
    approximation: "Aperti alla fine di ogni giorno, ricostruiti da first_seen e resolved_at.",
  };
}
