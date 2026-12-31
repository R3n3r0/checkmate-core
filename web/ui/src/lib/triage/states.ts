// Nomi, colori e filtri degli stati di triage, con i predicati che li
// riconoscono. La decisione di una persona (presa in carico, rischio
// accettato, falso positivo, corretto in attesa di verifica), separata dallo
// stato aperto/risolto che decidono i run. Le regole con il ciclo di vita
// sono in docs/plugin-dev/03-findings.md, «Il triage».

import type { TriageCause, TriageFilter, TriageState } from "@/api/types";

export const TRIAGE_STATES: TriageState[] = ["none", "acknowledged", "accepted_risk", "false_positive", "fixed_pending_verification"];

export const TRIAGE_CLASSES: Record<TriageState, string> = {
  none: "text-muted-foreground bg-muted border-border",
  acknowledged: "text-sky-600 dark:text-sky-400 bg-sky-500/10 border-sky-500/30",
  accepted_risk: "text-amber-600 dark:text-amber-400 bg-amber-500/10 border-amber-500/30",
  false_positive: "text-violet-600 dark:text-violet-400 bg-violet-500/10 border-violet-500/30",
  fixed_pending_verification: "text-emerald-600 dark:text-emerald-400 bg-emerald-500/10 border-emerald-500/30",
};

/** Chiavi i18n degli stati di triage: usa t(TRIAGE_KEY[s]). */
export const TRIAGE_KEY: Record<TriageState, string> = {
  none: "triage.state.none",
  acknowledged: "triage.state.acknowledged",
  accepted_risk: "triage.state.accepted_risk",
  false_positive: "triage.state.false_positive",
  fixed_pending_verification: "triage.state.fixed_pending_verification",
};

/** Chiavi i18n delle etichette brevi di triage. */
export const TRIAGE_SHORT_KEY: Record<TriageState, string> = {
  none: "triage.short.none",
  acknowledged: "triage.short.acknowledged",
  accepted_risk: "triage.short.accepted_risk",
  false_positive: "triage.short.false_positive",
  fixed_pending_verification: "triage.short.fixed_pending_verification",
};

/** Chiavi i18n della causa di un cambio di triage automatico; user = nessuna. */
export const CAUSE_KEY: Record<TriageCause, string> = {
  user: "",
  expired: "triage.cause.expired",
  resolved: "triage.cause.resolved",
  seen_again: "triage.cause.seen_again",
  escalated: "triage.cause.escalated",
};

/** Opzioni del filtro come coppie valore/chiave i18n (TRIAGE_KEY per gli stati). */
export const TRIAGE_FILTER_OPTIONS: { value: TriageFilter | "all"; key: string }[] = [
  { value: "active", key: "triage.filter.active" },
  { value: "all", key: "triage.filter.all" },
  ...TRIAGE_STATES.map((s) => ({ value: s, key: TRIAGE_KEY[s] })),
  { value: "suppressed", key: "triage.filter.suppressed" },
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
