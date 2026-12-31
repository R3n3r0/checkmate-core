import type { Severity } from "@/api/types";

// Ordine decrescente: è quello in cui le gravità si mostrano ovunque.
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

/** Chiavi i18n delle etichette di gravità: usa t(SEVERITY_KEY[s]). */
export const SEVERITY_KEY: Record<Severity, string> = {
  critical: "severity.critical",
  high: "severity.high",
  medium: "severity.medium",
  low: "severity.low",
  info: "severity.info",
};

// Rank come plugincontract.Severity.Rank: info=0 … critical=4, -1 se ignota.
export function severityRank(s: string | undefined | null): number {
  switch (s) {
    case "info":
      return 0;
    case "low":
      return 1;
    case "medium":
      return 2;
    case "high":
      return 3;
    case "critical":
      return 4;
    default:
      return -1;
  }
}

export function isSeverity(s: unknown): s is Severity {
  return typeof s === "string" && severityRank(s) >= 0;
}

/** Variabile CSS del colore della gravità (definita in index.css). */
export function severityVar(s: Severity): string {
  return `var(--sev-${s})`;
}

// Classi Tailwind statiche: devono comparire per intero nel sorgente perché
// Tailwind le generi.
export const SEVERITY_CLASSES: Record<Severity, { text: string; bg: string; soft: string; border: string; dot: string }> = {
  critical: { text: "text-sev-critical", bg: "bg-sev-critical", soft: "bg-sev-critical/15", border: "border-sev-critical/40", dot: "bg-sev-critical" },
  high: { text: "text-sev-high", bg: "bg-sev-high", soft: "bg-sev-high/15", border: "border-sev-high/40", dot: "bg-sev-high" },
  medium: { text: "text-sev-medium", bg: "bg-sev-medium", soft: "bg-sev-medium/15", border: "border-sev-medium/40", dot: "bg-sev-medium" },
  low: { text: "text-sev-low", bg: "bg-sev-low", soft: "bg-sev-low/15", border: "border-sev-low/40", dot: "bg-sev-low" },
  info: { text: "text-sev-info", bg: "bg-sev-info", soft: "bg-sev-info/15", border: "border-sev-info/40", dot: "bg-sev-info" },
};
