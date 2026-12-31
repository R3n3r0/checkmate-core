import { localeTag, tr } from "@/lib/i18n";

// I formatter di Intl si creano per lingua e si riusano: cambiando lingua
// cambia il tag, quindi anche le parole relative ("3 minutes ago"/"3 minuti fa").
const rtfCache = new Map<string, Intl.RelativeTimeFormat>();
const dtfCache = new Map<string, Intl.DateTimeFormat>();

function rtf(): Intl.RelativeTimeFormat {
  const tag = localeTag();
  let f = rtfCache.get(tag);
  if (!f) rtfCache.set(tag, (f = new Intl.RelativeTimeFormat(tag, { numeric: "auto" })));
  return f;
}

function dtf(): Intl.DateTimeFormat {
  const tag = localeTag();
  let f = dtfCache.get(tag);
  if (!f) dtfCache.set(tag, (f = new Intl.DateTimeFormat(tag, { dateStyle: "short", timeStyle: "medium" })));
  return f;
}

export function formatDate(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "—" : dtf().format(d);
}

/** "3 minutes ago", "yesterday"… */
export function timeAgo(iso: string | null | undefined, now = Date.now()): string {
  if (!iso) return "—";
  const t = Date.parse(iso);
  if (Number.isNaN(t)) return "—";
  const s = Math.round((t - now) / 1000);
  const abs = Math.abs(s);
  if (abs < 45) return tr("time.now");
  if (abs < 3600) return rtf().format(Math.round(s / 60), "minute");
  if (abs < 86400) return rtf().format(Math.round(s / 3600), "hour");
  if (abs < 86400 * 30) return rtf().format(Math.round(s / 86400), "day");
  return formatDate(iso);
}

export function errorText(e: unknown): string {
  if (e instanceof Error) return e.message;
  return String(e);
}
