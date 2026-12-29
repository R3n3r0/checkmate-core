// Esito dell'ultimo run di un nodo: finding per gravità, durata, archi che
// hanno portato dati.

import type { NodeRun, Severity } from "@/api/types";
import { SEVERITIES, isSeverity } from "@/lib/severity";

/* ---------------- esito del run ---------------- */

export type SeverityCounts = Record<Severity, number>;

export const emptyCounts = (): SeverityCounts => ({ critical: 0, high: 0, medium: 0, low: 0, info: 0 });

/** Output di un giro come oggetto, se lo è. */
function outputOf(nr: NodeRun): { data?: Record<string, unknown>; items?: unknown[]; items_port?: string } | null {
  const o = nr.output;
  if (!o || typeof o !== "object") return null;
  return o as { data?: Record<string, unknown>; items?: unknown[]; items_port?: string };
}

/**
 * Finding prodotti da un nodo, per gravità: si contano gli elementi di
 * data.findings di ogni giro. null se nessun giro ha un'uscita findings.
 */
export function findingCounts(giri: NodeRun[]): SeverityCounts | null {
  let found = false;
  const out = emptyCounts();
  for (const g of giri) {
    const list = outputOf(g)?.data?.findings;
    if (!Array.isArray(list)) continue;
    found = true;
    for (const f of list) {
      const s = f && typeof f === "object" ? (f as { severity?: unknown }).severity : undefined;
      out[isSeverity(s) ? s : "info"]++;
    }
  }
  return found ? out : null;
}

/** Gravità con almeno un finding, dalla più grave. */
export function nonZero(c: SeverityCounts): [Severity, number][] {
  return SEVERITIES.filter((s) => c[s] > 0).map((s) => [s, c[s]]);
}

/** Durata complessiva dei giri, in ms; undefined se nessun giro l'ha misurata. */
export function totalDuration(giri: NodeRun[]): number | undefined {
  const ms = giri.map((g) => g.duration_ms).filter((x): x is number => typeof x === "number" && x > 0);
  return ms.length ? ms.reduce((a, b) => a + b, 0) : undefined;
}

/** "850 ms", "4,2 s", "2 min 5 s". */
export function formatDuration(ms: number | undefined): string {
  if (ms === undefined || !Number.isFinite(ms) || ms < 0) return "";
  if (ms < 1000) return `${Math.round(ms)} ms`;
  const s = ms / 1000;
  if (s < 60) return `${s.toFixed(s < 10 ? 1 : 0).replace(".", ",")} s`;
  const m = Math.floor(s / 60);
  const r = Math.round(s - m * 60);
  return r ? `${m} min ${r} s` : `${m} min`;
}

export interface RunLike {
  status: NodeRun["status"];
  giri: NodeRun[];
}

/**
 * Che cosa ha fatto un arco nell'ultimo run: "carried" se l'uscita di
 * partenza ha prodotto un valore (o gli elementi di un ciclo) e il nodo di
 * arrivo non è stato saltato; "skipped" se il nodo di arrivo è stato saltato;
 * null se non si sa (nessun run, o nodi non ancora conclusi).
 */
export function edgeOutcome(sourceHandle: string | null | undefined, src: RunLike | undefined, dst: RunLike | undefined): "carried" | "skipped" | null {
  if (dst?.status === "SKIPPED") return "skipped";
  if (!src || !dst || src.status !== "SUCCESS") return null;
  const carried = src.giri.some((g) => {
    const o = outputOf(g);
    if (!o) return false;
    if (o.items && (o.items_port || "") === (sourceHandle ?? "")) return true;
    const v = sourceHandle ? o.data?.[sourceHandle] : undefined;
    return v !== undefined && v !== null;
  });
  return carried ? "carried" : null;
}

/**
 * Conteggi esatti per gravità da conteggi cumulativi ("almeno questa
 * gravità", come li dà il filtro severity di GET /api/findings).
 */
export function countsFromCumulative(atLeast: SeverityCounts): SeverityCounts {
  const out = emptyCounts();
  SEVERITIES.forEach((s, i) => {
    const above = i > 0 ? atLeast[SEVERITIES[i - 1]] : 0;
    out[s] = Math.max(0, atLeast[s] - above);
  });
  return out;
}
