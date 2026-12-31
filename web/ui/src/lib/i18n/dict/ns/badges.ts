// Namespace "badges": le stringhe proprie dei badge e delle pastiglie
// (stato di un finding, ritardo SLA, prefissi dei tooltip).

import type { Bundle } from "../types";

export const bundle: Bundle = {
  en: {
    "badge.finding.open": "open",
    "badge.finding.resolved": "resolved",
    "badge.overdue": "Overdue",
    "badge.triagePrefix": "Triage: {label}",
    "badge.criticalityPrefix": "Host criticality: {label}",
    "badge.ownerPrefix": "Owner: {owner}",
    "badge.tagPrefix": "Tag {tag}",
    "badge.filterHint": "{title} (filter)",
  },
  it: {
    "badge.finding.open": "aperto",
    "badge.finding.resolved": "risolto",
    "badge.overdue": "In ritardo",
    "badge.triagePrefix": "Triage: {label}",
    "badge.criticalityPrefix": "Criticità dell'host: {label}",
    "badge.ownerPrefix": "Proprietario: {owner}",
    "badge.tagPrefix": "Tag {tag}",
    "badge.filterHint": "{title} (filtra)",
  },
};
