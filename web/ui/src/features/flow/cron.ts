// Controllo preliminare delle espressioni cron, prima di mandarle al server
// (che resta l'autorità: robfig/cron e intervallo minimo di un minuto).

const UNIT: Record<string, number> = { ms: 0.001, s: 1, m: 60, h: 3600 };

/** Secondi di un "@every 1h30m"; null se la durata non è valida. */
export function everySeconds(expr: string): number | null {
  const m = expr.trim().match(/^@every\s+(.+)$/);
  if (!m) return null;
  const parts = [...m[1].matchAll(/(\d+(?:\.\d+)?)(ms|s|m|h)/g)];
  if (!parts.length || parts.map((p) => p[0]).join("") !== m[1].replace(/\s+/g, "")) return null;
  return parts.reduce((s, p) => s + Number(p[1]) * UNIT[p[2]], 0);
}

/** Messaggio d'errore in italiano, o null se l'espressione sembra accettabile. */
export function cronProblem(expr: string): string | null {
  const e = expr.trim();
  if (!e) return "Espressione vuota.";
  if (e.startsWith("@every")) {
    const s = everySeconds(e);
    if (s === null) return "Durata non valida: usa ad esempio @every 5m o @every 1h30m.";
    if (s < 60) return "L'intervallo minimo è un minuto.";
    return null;
  }
  if (/^@(yearly|annually|monthly|weekly|daily|midnight|hourly)$/.test(e)) return null;
  const fields = e.split(/\s+/);
  if (fields.length === 6) return "Il campo dei secondi non è ammesso: l'intervallo minimo è un minuto.";
  if (fields.length !== 5) return "Servono 5 campi: minuto ora giorno mese giorno-della-settimana.";
  return null;
}
