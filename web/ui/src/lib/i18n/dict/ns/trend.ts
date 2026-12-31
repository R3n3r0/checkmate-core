// Namespace "trend": l'andamento dei finding aperti (TrendChart, lib/trend).

import type { Bundle } from "../types";

export const bundle: Bundle = {
  en: {
    "tc.unchanged": "unchanged",
    "tc.approximation": "Open at the end of each day, reconstructed from first_seen and resolved_at.",
    "tc.title": "Open findings over time",
    "tc.howCalc": "How it is calculated",
    "tc.open": "open",
    "tc.deltaPre": "{last} open today, ",
    "tc.deltaPost": " versus {days} days ago ({first})",
    "tc.period": "Period",
    "tc.year": "1 year",
    "tc.days": "{n} d",
  },
  it: {
    "tc.unchanged": "invariato",
    "tc.approximation": "Aperti alla fine di ogni giorno, ricostruiti da first_seen e resolved_at.",
    "tc.title": "Andamento dei finding aperti",
    "tc.howCalc": "Come si calcola",
    "tc.open": "aperti",
    "tc.deltaPre": "{last} aperti oggi, ",
    "tc.deltaPost": " rispetto a {days} giorni fa ({first})",
    "tc.period": "Periodo",
    "tc.year": "1 anno",
    "tc.days": "{n} g",
  },
};
