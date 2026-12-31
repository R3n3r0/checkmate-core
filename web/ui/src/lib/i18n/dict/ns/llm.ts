// Namespace "llm": origine e stato del modello LLM dell'agente, riusati
// dall'ispettore e dalla card delle impostazioni.

import type { Bundle } from "../types";

export const bundle: Bundle = {
  en: {
    "llm.source.ui": "console settings",
    "llm.source.env": "host environment variables",
    "llm.source.none": "no configuration",
    "llm.key.notSet": "not set",
    "llm.key.setHint": "set ••••{hint}",
    "llm.key.set": "set",
    "llm.problem.noModel": "No LLM model configured: set it in Settings → LLM model (agent).",
    "llm.problem.providerUnsupported": "provider \"{provider}\" is no longer supported: the agent only uses OpenAI or compatible endpoints. Remove the provider field from the node config.",
  },
  it: {
    "llm.source.ui": "impostazioni della console",
    "llm.source.env": "variabili d'ambiente dell'host",
    "llm.source.none": "nessuna configurazione",
    "llm.key.notSet": "non impostata",
    "llm.key.setHint": "impostata ••••{hint}",
    "llm.key.set": "impostata",
    "llm.problem.noModel": "Nessun modello LLM configurato: impostalo in Impostazioni → Modello LLM (agente).",
    "llm.problem.providerUnsupported": "provider \"{provider}\" non è più supportato: l'agente usa solo endpoint OpenAI o compatibili. Togli il campo provider dalla config del nodo.",
  },
};
