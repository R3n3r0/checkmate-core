// Finestre temporali (passo 7): la sintassi accanto al campo e un controllo
// leggero, con parole da console; quello vero è nel server (policy.ParseFinestra).

import { tr } from "@/lib/i18n";

/** MaxFinestre del server. */
export const MAX_WINDOWS = 20;

/** Aiuto sulla sintassi, accanto al campo (chiave i18n). */
export const WINDOW_HELP = "pol.winHelp";

/** Le righe non vuote della textarea, con gli spazi compattati. */
export function splitWindows(text: string): string[] {
  return text
    .split(/\r?\n/)
    .map((x) => x.trim().split(/\s+/).join(" "))
    .filter(Boolean);
}

const DAY_RE = /^(lun|mar|mer|gio|ven|sab|dom|mon|tue|wed|thu|fri|sat|sun)$/i;
const TIME_RE = /^([01]\d|2[0-3]):[0-5]\d$/;
/** La forma di un nome IANA che il server accetta (policy.leggiFuso). */
const TZ_RE = /^[A-Z][A-Za-z0-9_+-]*(\/[A-Z][A-Za-z0-9_+-]*)*$/;

/**
 * Un controllo leggero della sintassi di una finestra, con parole da console;
 * quello vero, fuso compreso, è nel server (policy.ParseFinestra).
 */
export function windowError(w: string): string | null {
  const parts = w.trim().split(/\s+/);
  if (parts.length !== 3) return tr("pol.winErr.parts", { w });
  const [days, hours, tz] = parts;
  if (days !== "*") {
    for (const item of days.split(",")) {
      const ends = item.split("-");
      if (ends.length > 2 || !ends.every((d) => DAY_RE.test(d))) return tr("pol.winErr.days", { days });
    }
  }
  const [from, to, ...rest] = hours.split("-");
  if (rest.length || !TIME_RE.test(from ?? "") || !(TIME_RE.test(to ?? "") || to === "24:00")) return tr("pol.winErr.hours", { hours });
  if (from === to) return tr("pol.winErr.same");
  if (tz !== "UTC" && !TZ_RE.test(tz)) return tr("pol.winErr.tz", { tz });
  if (tz !== "UTC" && (!tz.includes("/") || /^Etc\/GMT[+-]/.test(tz))) return tr("pol.winErr.tzPlace", { tz });
  return null;
}
