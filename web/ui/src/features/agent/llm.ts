// Modello LLM del nodo agente: quale userà un nodo (override nella config o
// impostazioni del server) e come mostrarlo. La chiave API non arriva mai
// alla console: solo se è impostata e le ultime quattro cifre.

import type { LlmSettings, LlmSource } from "@/api/types";
import { tr } from "@/lib/i18n";

/** Chiavi i18n dell'origine della configurazione LLM: usa t(SOURCE_KEY[source]). */
export const SOURCE_KEY: Record<LlmSource, string> = {
  ui: "llm.source.ui",
  env: "llm.source.env",
  none: "llm.source.none",
};

/** Schema e host di una URL, senza percorso: per mostrarla in breve. */
export function endpointHost(url: string): string {
  try {
    const u = new URL(url);
    return `${u.protocol}//${u.host}`;
  } catch {
    return url;
  }
}

/** Testo per lo stato della chiave API. */
export function keyLabel(s: Pick<LlmSettings, "api_key_set" | "api_key_hint">): string {
  if (!s.api_key_set) return tr("llm.key.notSet");
  return s.api_key_hint ? tr("llm.key.setHint", { hint: s.api_key_hint }) : tr("llm.key.set");
}

export interface AgentModelInfo {
  /** Il modello che il nodo userà. */
  model: string;
  /** Da dove viene il modello. */
  origin: "nodo" | "impostazioni";
  /** Endpoint in breve (schema e host), vuoto se non configurato. */
  endpoint: string;
  source: LlmSource;
  /** Problema da segnalare: nessun endpoint, chiave non decifrabile... */
  problem?: string;
}

/** Quale modello e quale endpoint userà un nodo agente con questa config. */
export function agentModelInfo(config: Record<string, unknown> | undefined, s: LlmSettings): AgentModelInfo {
  const override = typeof config?.model === "string" ? config.model.trim() : "";
  const eff = s.effective;
  const info: AgentModelInfo = {
    model: override || eff.model || s.default_model,
    origin: override ? "nodo" : "impostazioni",
    endpoint: eff.base_url ? endpointHost(eff.base_url) : "",
    source: eff.source,
  };
  if (eff.error) info.problem = eff.error;
  else if (eff.source === "none") info.problem = tr("llm.problem.noModel");
  const provider = typeof config?.provider === "string" ? config.provider.trim().toLowerCase() : "";
  if (provider && provider !== "openai") {
    info.problem = tr("llm.problem.providerUnsupported", { provider });
  }
  return info;
}
