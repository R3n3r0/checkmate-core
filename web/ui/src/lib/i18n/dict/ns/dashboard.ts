// Namespace "dashboard": la pagina iniziale — KPI per gravità, delta 24h,
// pastiglie di triage, host più esposti ed esecuzioni recenti.

import type { Bundle } from "../types";

export const bundle: Bundle = {
  en: {
    "dash.subtitle": "Current exposure, trend and activity over the last 24 hours.",

    "dash.delta.new24h": "New in the last 24h",
    "dash.delta.resolved24h": "Resolved in the last 24h",
    "dash.delta.overdue": "SLA overdue",
    "dash.delta.overdueTip": "Open findings past their SLA deadline (Settings → SLA deadlines)",

    "dash.inv.hosts": "Hosts",
    "dash.inv.findingHosts": "Hosts with findings",
    "dash.inv.workflows": "Workflows",
    "dash.inv.plugins": "Plugins",

    "dash.kpi.activeOpen": "active open",
    "dash.kpi.activeOpenTip": "Excluding accepted risks and false positives",

    "dash.recentRuns": "Recent runs",
    "dash.noRuns": "No runs",
    "dash.openRunTip": "Open the run result",

    "dash.openBySeverity": "Open findings by severity",
    "dash.openOnHosts": "{open} open across {hosts} hosts",
    "dash.endpointsUnder": "{eps} (distinct assets) under these hosts",
    "dash.endpointsNA": "Distinct assets not available",

    "dash.topHosts": "Most exposed hosts",
    "dash.topHostsDescPre": "By host criticality (",
    "dash.topHostsDescPost": " page), then by max severity and number of open findings",
    "dash.noOpenHosts": "No hosts with open findings",
    "dash.nonHostTip": "Findings whose asset is not a host",
    "dash.openCount": "{n} open",

    "dash.triage.accepted": "Accepted risks",
    "dash.triage.acceptedHint": "Open findings with an unexpired accepted risk: excluded from open counts and SLA deadlines",
    "dash.triage.falsePos": "False positives",
    "dash.triage.falsePosHint": "Open findings marked as false positives: excluded from open counts and SLA deadlines",
    "dash.triage.expiring": "Expiring acceptances ({days} days)",
    "dash.triage.expiringHint": "Accepted risks returning to review in the next 30 days: review or renew them",
  },
  it: {
    "dash.subtitle": "Esposizione attuale, andamento e attività delle ultime 24 ore.",

    "dash.delta.new24h": "Nuovi nelle ultime 24h",
    "dash.delta.resolved24h": "Risolti nelle ultime 24h",
    "dash.delta.overdue": "In ritardo sullo SLA",
    "dash.delta.overdueTip": "Finding aperti oltre la scadenza SLA (Impostazioni → Scadenze SLA)",

    "dash.inv.hosts": "Host",
    "dash.inv.findingHosts": "Host con finding",
    "dash.inv.workflows": "Workflow",
    "dash.inv.plugins": "Plugin",

    "dash.kpi.activeOpen": "aperti attivi",
    "dash.kpi.activeOpenTip": "Senza rischi accettati e falsi positivi",

    "dash.recentRuns": "Esecuzioni recenti",
    "dash.noRuns": "Nessuna esecuzione",
    "dash.openRunTip": "Apri il risultato dell'esecuzione",

    "dash.openBySeverity": "Finding aperti per gravità",
    "dash.openOnHosts": "{open} aperti su {hosts} host",
    "dash.endpointsUnder": "{eps} (asset distinti) sotto questi host",
    "dash.endpointsNA": "Asset distinti non disponibili",

    "dash.topHosts": "Host più esposti",
    "dash.topHostsDescPre": "Per criticità dell'host (pagina ",
    "dash.topHostsDescPost": "), poi per gravità massima e numero di finding aperti",
    "dash.noOpenHosts": "Nessun host con finding aperti",
    "dash.nonHostTip": "Finding il cui asset non è un host",
    "dash.openCount": "{n} aperti",

    "dash.triage.accepted": "Rischi accettati",
    "dash.triage.acceptedHint": "Finding aperti con rischio accettato non scaduto: esclusi dagli aperti e dalle scadenze SLA",
    "dash.triage.falsePos": "Falsi positivi",
    "dash.triage.falsePosHint": "Finding aperti segnati come falsi positivi: esclusi dagli aperti e dalle scadenze SLA",
    "dash.triage.expiring": "Accettati in scadenza ({days} giorni)",
    "dash.triage.expiringHint": "Rischi accettati che tornano da valutare nei prossimi 30 giorni: vanno rivisti o rinnovati",
  },
};
