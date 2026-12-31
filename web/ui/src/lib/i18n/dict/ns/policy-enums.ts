// Namespace "policy-enums": modalità, effetti, origini ed esiti delle regole
// di policy (etichette brevi e aiuti).

import type { Bundle } from "../types";

export const bundle: Bundle = {
  en: {
    "pol.mode.off.label": "off",
    "pol.mode.off.hint": "The control is off: nodes start as before, without looking at the targets.",
    "pol.mode.registra.label": "record only",
    "pol.mode.registra.hint": "It checks and the run records «would have denied» with the reason, but the node starts anyway; connections outside the scopes go through and end up in the log.",
    "pol.mode.applica.label": "enforce",
    "pol.mode.applica.hint": "A node with a target outside the team's scopes does not start, and netguard rejects all its connections to hosts outside (redirects and discovered hosts included).",

    "pol.effect.net:public": "public network",
    "pol.effect.net:private": "private network",
    "pol.effect.intrusive": "intrusive",
    "pol.effect.reads:all-data": "reads everyone's data",
    "pol.effect.writes:external": "writes outside",
    "pol.effect.secrets": "reads secrets",

    "pol.origin.manuale": "manual",
    "pol.origin.cron": "cron",
    "pol.origin.asset-trigger": "asset trigger",
    "pol.origin.api": "API",
    "pol.origin.agente": "agent",

    "pol.outcome.nega.label": "deny",
    "pol.outcome.nega.help": "the node does not start and the run fails with the reason",
    "pol.outcome.approvazione.label": "ask for approval",
    "pol.outcome.approvazione.help": "the node waits: the run goes on hold with a request on the Approvals page, decided by an operator or an admin other than who launched the run (72 hours, then the node fails). The agent's calls with that outcome are denied.",
  },
  it: {
    "pol.mode.off.label": "off",
    "pol.mode.off.hint": "Il controllo è spento: i nodi partono come prima, senza guardare i bersagli.",
    "pol.mode.registra.label": "solo registra",
    "pol.mode.registra.hint": "Si controlla e il run registra «avrebbe negato» con il motivo, ma il nodo parte lo stesso; le connessioni fuori dagli ambiti partono e finiscono nel log.",
    "pol.mode.applica.label": "applica",
    "pol.mode.applica.hint": "Un nodo con un bersaglio fuori dagli ambiti del team non parte, e netguard rifiuta ogni sua connessione verso host fuori (redirect e host scoperti compresi).",

    "pol.effect.net:public": "rete pubblica",
    "pol.effect.net:private": "rete privata",
    "pol.effect.intrusive": "intrusivo",
    "pol.effect.reads:all-data": "legge i dati di tutti",
    "pol.effect.writes:external": "scrive fuori",
    "pol.effect.secrets": "legge segreti",

    "pol.origin.manuale": "manuale",
    "pol.origin.cron": "cron",
    "pol.origin.asset-trigger": "asset trigger",
    "pol.origin.api": "API",
    "pol.origin.agente": "agente",

    "pol.outcome.nega.label": "nega",
    "pol.outcome.nega.help": "il nodo non parte e il run fallisce con il motivo",
    "pol.outcome.approvazione.label": "chiede un'approvazione",
    "pol.outcome.approvazione.help": "il nodo aspetta: il run va in attesa con una richiesta nella pagina Approvazioni, che decide un operator o un admin diverso da chi ha lanciato il run (72 ore, poi il nodo fallisce). Le chiamate dell'agente con quell'esito sono negate.",
  },
};
