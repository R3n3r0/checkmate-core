// Finestre temporali (passo 7): la sintassi accanto al campo e un controllo
// leggero, con parole da console; quello vero è nel server (policy.ParseFinestra).

/** MaxFinestre del server. */
export const MAX_WINDOWS = 20;

/** Aiuto sulla sintassi, accanto al campo. */
export const WINDOW_HELP =
  "Una per riga: <giorni> HH:MM-HH:MM <fuso IANA>, per esempio «lun-ven 08:00-19:00 Europe/Rome» o «sab,dom 00:00-24:00 UTC». " +
  "Giorni: lun…dom (o mon…sun), intervalli lun-ven, elenchi sab,dom, * per tutti. La fine è esclusa; 22:00-06:00 attraversa la mezzanotte e conta il giorno di inizio. Il fuso è obbligatorio, con il nome IANA del luogo (Europe/Rome) o UTC.";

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
  if (parts.length !== 3) return `«${w}»: scrivi <giorni> HH:MM-HH:MM <fuso>, per esempio «lun-ven 08:00-19:00 Europe/Rome».`;
  const [days, hours, tz] = parts;
  if (days !== "*") {
    for (const item of days.split(",")) {
      const ends = item.split("-");
      if (ends.length > 2 || !ends.every((d) => DAY_RE.test(d))) return `giorni «${days}» non validi: lun…dom (o mon…sun), lun-ven, sab,dom o *.`;
    }
  }
  const [from, to, ...rest] = hours.split("-");
  if (rest.length || !TIME_RE.test(from ?? "") || !(TIME_RE.test(to ?? "") || to === "24:00")) return `orario «${hours}» non valido: HH:MM-HH:MM a due cifre (24:00 solo come fine).`;
  if (from === to) return "inizio e fine coincidono: per il giorno intero scrivi 00:00-24:00.";
  if (tz !== "UTC" && !TZ_RE.test(tz)) return `fuso «${tz}» non valido: un nome IANA come Europe/Rome o UTC, con le maiuscole.`;
  if (tz !== "UTC" && (!tz.includes("/") || /^Etc\/GMT[+-]/.test(tz))) return `fuso «${tz}» non ammesso: scrivi il nome IANA del luogo, come Europe/Rome, o UTC (Etc/GMT±N ha il segno invertito, EST o CET non sono un luogo).`;
  return null;
}
