// Namespace "inspector": l'ispettore del nodo nell'editor e le sue note
// (modello dell'agente, anteprima della policy).

import type { Bundle } from "../types";

export const bundle: Bundle = {
  en: {
    "ins.nodeName": "Node name",
    "ins.docs": "Documentation",
    "ins.docsExamples": "Documentation and examples ({n})",
    "ins.pluginNotInstalled": "The plugin is not installed on this server: the flow cannot be saved while the node stays.",
    "ins.collectsTitle": "Collects the rounds.",
    "ins.collectsDesc": "Downstream of an iterating node it runs once, at the end, and receives on each port the list of values arrived on each round.",
    "ins.receives": "Receives",
    "ins.produces": "Produces",
    "ins.nothing": "nothing",
    "ins.inputUnlinkedPre": "Required input unlinked: ",
    "ins.inputUnlinkedPost": ". Connect it to an upstream node, or use a processing node (constant, extract) to provide it.",
    "ins.config": "Configuration",
    "ins.missing": "missing: {fields}",
    "ins.removeNode": "Remove node",

    "ins.modelPrefix": "Model:",
    "ins.originNode": "chosen in this node",
    "ins.originSettings": "from the settings",
    "ins.endpointPre": "Endpoint ",
    "ins.endpointFrom": ", from {source}.",
    "ins.settingsChangePre": "Endpoint and key are changed in ",

    "ins.policyWouldDenyRecord": "In «record only» it starts, but in «enforce» the policy would deny it",
    "ins.policyWouldAsk": "The policy would request an approval",
    "ins.policyWouldDeny": "The policy would deny this node",
    "ins.inManualLaunch": " on a manual launch",
    "ins.ruleComma": ", rule ",
    "ins.validForSaved": ". Applies to the saved workflow.",
  },
  it: {
    "ins.nodeName": "Nome del nodo",
    "ins.docs": "Documentazione",
    "ins.docsExamples": "Documentazione ed esempi ({n})",
    "ins.pluginNotInstalled": "Il plugin non è installato su questo server: il flow non potrà essere salvato finché il nodo resta.",
    "ins.collectsTitle": "Raccoglie i giri.",
    "ins.collectsDesc": "A valle di un nodo che itera gira una volta sola, alla fine, e riceve su ogni porta la lista dei valori arrivati a ogni giro.",
    "ins.receives": "Riceve",
    "ins.produces": "Produce",
    "ins.nothing": "niente",
    "ins.inputUnlinkedPre": "Ingresso obbligatorio scollegato: ",
    "ins.inputUnlinkedPost": ". Collegalo a un nodo a monte, oppure usa un nodo di elaborazione (constant, extract) per fornirlo.",
    "ins.config": "Configurazione",
    "ins.missing": "manca: {fields}",
    "ins.removeNode": "Rimuovi nodo",

    "ins.modelPrefix": "Modello:",
    "ins.originNode": "scelto in questo nodo",
    "ins.originSettings": "dalle impostazioni",
    "ins.endpointPre": "Endpoint ",
    "ins.endpointFrom": ", da {source}.",
    "ins.settingsChangePre": "Endpoint e chiave si cambiano in ",

    "ins.policyWouldDenyRecord": "In «solo registra» parte, ma in «applica» la policy lo negherebbe",
    "ins.policyWouldAsk": "La policy chiederebbe un'approvazione",
    "ins.policyWouldDeny": "La policy negherebbe questo nodo",
    "ins.inManualLaunch": " in un lancio manuale",
    "ins.ruleComma": ", regola ",
    "ins.validForSaved": ". Vale per il workflow salvato.",
  },
};
