// Criticità degli asset: ordine, etichette e rango, come nel model del server.

import type { Criticality } from "@/api/types";

/** Criticità in ordine decrescente, come si mostrano. */
export const CRITICALITIES: Criticality[] = ["critical", "high", "medium", "low"];

/** Chiavi i18n della criticità: usa t(CRITICALITY_KEY[c]). */
export const CRITICALITY_KEY: Record<Criticality, string> = {
  critical: "criticality.critical",
  high: "criticality.high",
  medium: "criticality.medium",
  low: "criticality.low",
};

/** Rango come model.CriticalityRankOf: 1 (low) … 4 (critical), 0 se non assegnata o sconosciuta. */
export function criticalityRank(c: string | null | undefined): number {
  switch (c) {
    case "low":
      return 1;
    case "medium":
      return 2;
    case "high":
      return 3;
    case "critical":
      return 4;
    default:
      return 0;
  }
}

export function isCriticality(c: unknown): c is Criticality {
  return typeof c === "string" && criticalityRank(c) > 0;
}
