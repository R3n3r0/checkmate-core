// Nomi, colori e filtri degli stati di triage, con i predicati che li
// riconoscono. La decisione di una persona (presa in carico, rischio
// accettato, falso positivo, corretto in attesa di verifica), separata dallo
// stato aperto/risolto che decidono i run. Le regole con il ciclo di vita
// sono in docs/plugin-dev/03-findings.md, «Il triage».

import type { TriageCause, TriageFilter, TriageState } from "@/api/types";

export const TRIAGE_STATES: TriageState[] = ["none", "acknowledged", "accepted_risk", "false_positive", "fixed_pending_verification"];

export const TRIAGE_LABEL: Record<TriageState, string> = {
  none: "Da valutare",
  acknowledged: "Presa in carico",
  accepted_risk: "Rischio accettato",
  false_positive: "Falso positivo",
  fixed_pending_verification: "Corretto, da verificare",
};

/** Etichetta breve per le pastiglie dell'intestazione di un host. */
export const TRIAGE_SHORT: Record<TriageState, string> = {
  none: "da valutare",
  acknowledged: "in carico",
  accepted_risk: "accettati",
  false_positive: "falsi positivi",
  fixed_pending_verification: "da verificare",
};

export const TRIAGE_CLASSES: Record<TriageState, string> = {
  none: "text-muted-foreground bg-muted border-border",
  acknowledged: "text-sky-600 dark:text-sky-400 bg-sky-500/10 border-sky-500/30",
  accepted_risk: "text-amber-600 dark:text-amber-400 bg-amber-500/10 border-amber-500/30",
  false_positive: "text-violet-600 dark:text-violet-400 bg-violet-500/10 border-violet-500/30",
  fixed_pending_verification: "text-emerald-600 dark:text-emerald-400 bg-emerald-500/10 border-emerald-500/30",
};

export const CAUSE_LABEL: Record<TriageCause, string> = {
  user: "",
  expired: "accettazione scaduta",
  resolved: "risolto da un run",
  seen_again: "ancora visto da un run",
  escalated: "gravità salita",
};

/** Opzioni del filtro della pagina Finding; "active" è la vista predefinita. */
export const TRIAGE_FILTERS: { value: TriageFilter | "all"; label: string }[] = [
  { value: "active", label: "Attivi" },
  { value: "all", label: "Ogni triage" },
  ...TRIAGE_STATES.map((s) => ({ value: s, label: TRIAGE_LABEL[s] })),
  { value: "suppressed", label: "Accettati e falsi positivi" },
];

export function isTriageState(s: unknown): s is TriageState {
  return typeof s === "string" && (TRIAGE_STATES as string[]).includes(s);
}

/** Il filtro triage dall'URL: assente vale "active", "all" nessun filtro. */
export function triageFilterFromParam(p: string | null): TriageFilter {
  if (p === "all") return "";
  if (p === "suppressed" || isTriageState(p)) return p;
  return "active";
}

/** Stati che tolgono il finding dai conteggi degli aperti e dalle scadenze SLA. */
export const isSuppressed = (s: TriageState | undefined): boolean => s === "accepted_risk" || s === "false_positive";

/** Stati che valgono solo per i finding aperti. */
export const onlyOpen = (s: TriageState): boolean => s === "acknowledged" || s === "fixed_pending_verification";
