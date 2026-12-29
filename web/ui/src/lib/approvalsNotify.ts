// Notifica lato server delle richieste di approvazione della policy: la
// logica della card delle impostazioni (quali campi mostrare per canale, i
// default, la validazione lato client e la richiesta da mandare). Il
// trasporto e i segreti stanno sul server (services/notifier); qui non passa
// mai un segreto, solo i NOMI delle variabili d'ambiente.

import type { ApprovalsNotifyConfig, NotifyChannel, NotifyTls } from "@/api/types";

/** I canali, con l'etichetta mostrata nella select. */
export const NOTIFY_CHANNELS: { value: NotifyChannel; label: string }[] = [
  { value: "webhook", label: "Webhook" },
  { value: "slack", label: "Slack" },
  { value: "teams", label: "Microsoft Teams" },
  { value: "pagerduty", label: "PagerDuty" },
  { value: "email", label: "Email (SMTP)" },
];

export const TLS_MODES: { value: NotifyTls; label: string }[] = [
  { value: "starttls", label: "STARTTLS" },
  { value: "implicit", label: "TLS implicito" },
  { value: "none", label: "Nessuno (in chiaro)" },
];

/** Il default del server (notifier.Default): notifica spenta. */
export const DEFAULT_NOTIFY_CONFIG: ApprovalsNotifyConfig = {
  enabled: false,
  channel: "webhook",
  smtp_port: 587,
  tls: "starttls",
  on_open: true,
  reminder: false,
  reminder_before_minutes: 60,
  timeout_ms: 15000,
};

/** Quali gruppi di campi mostrare per il canale scelto. */
export interface ChannelFields {
  /** webhook/slack/teams: la destinazione. */
  url: boolean;
  /** webhook: ammette anche la URL in chiaro (non è un segreto). */
  urlPlain: boolean;
  /** pagerduty: routing_key_env. */
  routingKey: boolean;
  /** email: i campi SMTP. */
  email: boolean;
}

export function channelFields(channel: NotifyChannel): ChannelFields {
  return {
    url: channel === "webhook" || channel === "slack" || channel === "teams",
    urlPlain: channel === "webhook",
    routingKey: channel === "pagerduty",
    email: channel === "email",
  };
}

/** Errori di validazione lato client, per abilitare/segnalare prima dell'invio. */
export function notifyErrors(c: ApprovalsNotifyConfig): Partial<Record<string, string>> {
  const e: Partial<Record<string, string>> = {};
  const f = channelFields(c.channel);
  if (f.url) {
    const hasEnv = !!c.url_env?.trim();
    const hasUrl = !!c.url?.trim();
    if (c.channel === "webhook") {
      if (!hasEnv && !hasUrl) e.url = "Indica url_env (consigliato) oppure url";
    } else if (!hasEnv) {
      e.url = `Per ${c.channel} la URL è un segreto: indicala con url_env`;
    }
  }
  if (f.routingKey && !c.routing_key_env?.trim()) e.routing_key_env = "Nome della variabile con la routing key PagerDuty";
  if (f.email) {
    if (!c.smtp_host?.trim()) e.smtp_host = "Host SMTP mancante";
    if (!c.from?.trim()) e.from = "Mittente mancante";
    if (!(c.to && c.to.length > 0)) e.to = "Almeno un destinatario";
    if (c.tls === "none" && !c.allow_insecure) e.tls = "TLS none invia in chiaro: serve «consenti in chiaro»";
  }
  if (c.reminder) {
    const m = c.reminder_before_minutes ?? 0;
    if (m < 1) e.reminder_before_minutes = "Minuti prima della scadenza non validi";
  }
  return e;
}

/** La config è valida (nessun errore)? */
export function notifyValid(c: ApprovalsNotifyConfig): boolean {
  return Object.keys(notifyErrors(c)).length === 0;
}

/** Normalizza la config per l'invio: toglie i campi non pertinenti al canale. */
export function toRequest(c: ApprovalsNotifyConfig): ApprovalsNotifyConfig {
  const f = channelFields(c.channel);
  const out: ApprovalsNotifyConfig = {
    enabled: c.enabled,
    channel: c.channel,
    on_open: c.on_open,
    reminder: c.reminder,
    reminder_before_minutes: c.reminder_before_minutes ?? 60,
    timeout_ms: c.timeout_ms ?? 15000,
  };
  if (f.url) {
    if (c.url_env?.trim()) out.url_env = c.url_env.trim();
    else if (f.urlPlain && c.url?.trim()) out.url = c.url.trim();
  }
  if (f.routingKey && c.routing_key_env?.trim()) out.routing_key_env = c.routing_key_env.trim();
  if (f.email) {
    out.smtp_host = c.smtp_host?.trim() ?? "";
    out.smtp_port = c.smtp_port || 587;
    if (c.smtp_user?.trim()) out.smtp_user = c.smtp_user.trim();
    if (c.smtp_password_env?.trim()) out.smtp_password_env = c.smtp_password_env.trim();
    out.from = c.from?.trim() ?? "";
    out.to = (c.to ?? []).map((x) => x.trim()).filter(Boolean);
    out.tls = c.tls ?? "starttls";
    if (c.tls === "none") out.allow_insecure = !!c.allow_insecure;
  }
  return out;
}

/** Converte il testo di una textarea (una riga per destinatario) in lista. */
export function parseRecipients(text: string): string[] {
  return text
    .split(/[\n,;]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}
