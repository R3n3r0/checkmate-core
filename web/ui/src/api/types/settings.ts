/* ---------- impostazioni ---------- */

import type { Severity } from "./common";

/** Fonte della configurazione LLM in uso: console, ambiente dell'host, nessuna. */
export type LlmSource = "ui" | "env" | "none";

/** GET /api/settings/llm: la chiave API non c'è mai, solo se è impostata e le ultime 4 cifre. */
export interface LlmSettings {
  base_url: string;
  model: string;
  allow_http: boolean;
  api_key_set: boolean;
  api_key_hint: string;
  updated_at: string | null;
  updated_by: string;
  effective: { source: LlmSource; base_url: string; model: string; api_key_set: boolean; error?: string };
  default_model: string;
  default_base_url: string;
  secret_key_source: "env" | "file";
}

/** PUT /api/settings/llm e body facoltativo di POST /api/settings/llm/test. api_key omessa = invariata, "" = cancellata. */
export interface LlmSettingsUpdate {
  base_url: string;
  model: string;
  allow_http: boolean;
  api_key?: string;
}

export interface LlmTestResult {
  ok: boolean;
  endpoint: string;
  model: string;
  models: number;
  model_found?: boolean;
  latency_ms: number;
  error?: string;
  warning?: string;
}

/** Giorni per correggere un finding, per gravità, da first_seen. 0 = nessuna scadenza. */
export type SlaPolicy = Record<Severity, number>;

/** GET /api/settings/sla. */
export interface SlaSettings {
  policy: SlaPolicy;
  default: SlaPolicy;
  /** C'è una politica salvata dalla console (altrimenti valgono i default). */
  custom: boolean;
  max_days: number;
  updated_at: string | null;
  updated_by: string;
}

/** Canale della notifica delle approvazioni della policy. */
export type NotifyChannel = "webhook" | "slack" | "teams" | "pagerduty" | "email";

/** Modo TLS dell'email. */
export type NotifyTls = "starttls" | "implicit" | "none";

/**
 * Configurazione della notifica lato server delle richieste di approvazione
 * della policy. Non contiene MAI un segreto: i campi *_env sono NOMI di
 * variabili d'ambiente.
 */
export interface ApprovalsNotifyConfig {
  enabled: boolean;
  channel: NotifyChannel;
  url?: string;
  url_env?: string;
  routing_key_env?: string;
  smtp_host?: string;
  smtp_port?: number;
  smtp_user?: string;
  smtp_password_env?: string;
  from?: string;
  to?: string[];
  tls?: NotifyTls;
  allow_insecure?: boolean;
  on_open: boolean;
  reminder: boolean;
  reminder_before_minutes?: number;
  timeout_ms?: number;
}

/** GET /api/settings/approvals-notify. */
export interface ApprovalsNotifySettings {
  config: ApprovalsNotifyConfig;
  default: ApprovalsNotifyConfig;
  /** C'è una configurazione salvata dalla console (altrimenti il default spento). */
  custom: boolean;
  updated_at: string | null;
  updated_by: string;
}

/** POST /api/settings/approvals-notify/test. */
export interface ApprovalsNotifyTestResult {
  ok: boolean;
  channel: string;
  /** Destinazione ridotta a schema e host (o host:porta): mai un segreto. */
  destination: string;
  latency_ms: number;
  error?: string;
}
