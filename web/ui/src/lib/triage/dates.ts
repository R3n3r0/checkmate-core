// Date e scadenze del triage: giorni UTC come li salva il server e il testo
// della scadenza di un rischio accettato.

import { DEFAULT_ACCEPT_DAYS } from "./limits";
import { localeTag, tr } from "@/lib/i18n";

const pad = (n: number) => String(n).padStart(2, "0");

/** Data AAAA-MM-GG (UTC) di un istante. */
export function isoDay(t: number | Date): string {
  const d = new Date(t);
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())}`;
}

/** Fine (UTC) del giorno AAAA-MM-GG, come la scadenza salvata dal server. */
export function endOfDay(day: string): number {
  return Date.parse(`${day}T23:59:59Z`);
}

/** Ultimo giorno ammesso per una scadenza: fra un anno. */
export function maxExpiryDay(now = Date.now()): string {
  const d = new Date(now);
  d.setUTCFullYear(d.getUTCFullYear() + 1);
  return isoDay(d);
}

export function defaultExpiryDay(now = Date.now()): string {
  return isoDay(now + DEFAULT_ACCEPT_DAYS * 86_400_000);
}

/** Testo della scadenza di un rischio accettato: "fino al 10/01/2027 · tra 12 g". */
export function expiryText(iso: string | null | undefined, now = Date.now()): string {
  if (!iso) return "";
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return "";
  const day = new Intl.DateTimeFormat(localeTag(), { dateStyle: "short", timeZone: "UTC" }).format(new Date(t));
  const days = Math.ceil((t - now) / 86_400_000);
  if (days <= 0) return tr("triage.expOverdue", { day });
  return tr("triage.expUntil", { day, rest: days === 1 ? tr("triage.expTomorrow") : tr("triage.expInDays", { n: days }) });
}
