import { api } from "../client";
import { isDemo } from "../mode";
import { clone, demo, nowIso, sleep } from "./state";
import type {
  ApprovalsNotifyConfig,
  ApprovalsNotifySettings,
  ApprovalsNotifyTestResult,
  LlmSettings,
  LlmSettingsUpdate,
  LlmTestResult,
  SlaPolicy,
  SlaSettings,
} from "../types";

/* ---------------- impostazioni ---------------- */

/** Modello LLM dell'agente. La risposta non contiene mai la chiave API. */
export async function getLlmSettings(): Promise<LlmSettings> {
  if (isDemo()) return clone(demo.llm);
  return api<LlmSettings>("/api/settings/llm");
}

/** Salva il modello LLM (solo admin). api_key omessa = invariata, "" = cancellata. */
export async function saveLlmSettings(req: LlmSettingsUpdate): Promise<LlmSettings> {
  if (isDemo()) {
    const key = req.api_key;
    const keySet = key === undefined ? demo.llm.api_key_set : key !== "";
    const hint = key === undefined ? demo.llm.api_key_hint : key.length >= 12 ? key.slice(-4) : "";
    const base = req.base_url.trim().replace(/\/+$/, "");
    const model = req.model.trim();
    const ui = base !== "" || keySet;
    demo.llm = {
      ...demo.llm,
      base_url: base,
      model,
      allow_http: req.allow_http,
      api_key_set: keySet,
      api_key_hint: hint,
      updated_at: nowIso(),
      updated_by: "demo",
      effective: ui
        ? { source: "ui", base_url: base || demo.llm.default_base_url, model: model || demo.llm.default_model, api_key_set: keySet }
        : { source: "none", base_url: "", model: model || demo.llm.default_model, api_key_set: false },
    };
    return clone(demo.llm);
  }
  return api<LlmSettings>("/api/settings/llm", { method: "PUT", json: req });
}

/** Prova la connessione (GET /models): senza argomento la configurazione in uso, altrimenti i valori del form. */
export async function testLlmSettings(req?: LlmSettingsUpdate): Promise<LlmTestResult> {
  if (isDemo()) {
    await sleep(400);
    return { ok: true, endpoint: "https://api.openai.com", model: req?.model || demo.llm.effective.model, models: 42, model_found: true, latency_ms: 180 };
  }
  return api<LlmTestResult>("/api/settings/llm/test", { method: "POST", ...(req ? { json: req } : {}) });
}

/** Politica SLA dei finding: giorni per gravità, i default e chi l'ha cambiata. */
export async function getSlaSettings(): Promise<SlaSettings> {
  if (isDemo()) return clone(demo.sla);
  return api<SlaSettings>("/api/settings/sla");
}

/** Salva la politica SLA (solo admin): tutte e cinque le gravità, 0 = nessuna scadenza. */
export async function saveSlaSettings(policy: SlaPolicy): Promise<SlaSettings> {
  if (isDemo()) {
    demo.sla = { ...demo.sla, policy: { ...policy }, custom: true, updated_at: nowIso(), updated_by: "demo" };
    return clone(demo.sla);
  }
  return api<SlaSettings>("/api/settings/sla", { method: "PUT", json: policy });
}

/** Cancella la politica salvata: tornano i default (solo admin). */
export async function resetSlaSettings(): Promise<SlaSettings> {
  if (isDemo()) {
    demo.sla = { ...demo.sla, policy: { ...demo.sla.default }, custom: false, updated_at: null, updated_by: "" };
    return clone(demo.sla);
  }
  return api<SlaSettings>("/api/settings/sla", { method: "DELETE" });
}

/** Notifica lato server delle approvazioni della policy. Nessun segreto: solo i nomi delle variabili d'ambiente. */
export async function getApprovalsNotify(): Promise<ApprovalsNotifySettings> {
  if (isDemo()) return clone(demo.approvalsNotify);
  return api<ApprovalsNotifySettings>("/api/settings/approvals-notify");
}

/** Salva la configurazione della notifica (solo admin). */
export async function saveApprovalsNotify(config: ApprovalsNotifyConfig): Promise<ApprovalsNotifySettings> {
  if (isDemo()) {
    demo.approvalsNotify = { ...demo.approvalsNotify, config: clone(config), custom: true, updated_at: nowIso(), updated_by: "demo" };
    return clone(demo.approvalsNotify);
  }
  return api<ApprovalsNotifySettings>("/api/settings/approvals-notify", { method: "PUT", json: config });
}

/** Ripristina la notifica predefinita (spenta), solo admin. */
export async function resetApprovalsNotify(): Promise<ApprovalsNotifySettings> {
  if (isDemo()) {
    demo.approvalsNotify = { ...demo.approvalsNotify, config: clone(demo.approvalsNotify.default), custom: false, updated_at: null, updated_by: "" };
    return clone(demo.approvalsNotify);
  }
  return api<ApprovalsNotifySettings>("/api/settings/approvals-notify", { method: "DELETE" });
}

/** Invia un messaggio di prova al canale configurato (solo admin). */
export async function testApprovalsNotify(config?: ApprovalsNotifyConfig): Promise<ApprovalsNotifyTestResult> {
  if (isDemo()) {
    await sleep(400);
    const ch = config?.channel ?? demo.approvalsNotify.config.channel;
    return { ok: true, channel: ch, destination: ch === "email" ? "smtp.example.com:587" : "https://hooks.example.com", latency_ms: 120 };
  }
  return api<ApprovalsNotifyTestResult>("/api/settings/approvals-notify/test", { method: "POST", ...(config ? { json: config } : {}) });
}
