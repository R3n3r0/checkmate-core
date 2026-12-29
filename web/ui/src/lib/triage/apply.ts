// Il calcolo del triage come lo fa il server: stato effettivo, validazione
// del form, corpo della richiesta, pastiglie, filtri e applicazione di una
// modifica (questi ultimi due per la modalità demo). Il server la valida e la
// applica (services/findings/triage.go).

import type { Finding, TriageFilter, TriageRequest, TriageState } from "@/api/types";
import { MAX_ASSIGNEE, MAX_REASON } from "./limits";
import { endOfDay, maxExpiryDay } from "./dates";
import { TRIAGE_STATES, isSuppressed, isTriageState, onlyOpen } from "./states";

/** Stato effettivo come lo calcola il server: un rischio accettato scaduto vale "none". */
export function effectiveTriage(f: Pick<Finding, "triage_state" | "triage_expires_at">, now = Date.now()): TriageState {
  const s = f.triage_state ?? "none";
  if (s === "accepted_risk" && f.triage_expires_at && now >= Date.parse(f.triage_expires_at)) return "none";
  return isTriageState(s) ? s : "none";
}

/**
 * Perché una modifica di triage non va mandata; undefined se va bene. Sono
 * le regole del server: motivo per rischio accettato e falso positivo,
 * scadenza (al massimo fra un anno) solo per il rischio accettato.
 */
export function triageFormError(req: TriageRequest, now = Date.now()): string | undefined {
  if (req.state === undefined && req.assignee === undefined) return "Scegli uno stato o un assegnatario";
  if (req.assignee !== undefined) {
    if ([...req.assignee.trim()].length > MAX_ASSIGNEE) return `Assegnatario troppo lungo (al massimo ${MAX_ASSIGNEE} caratteri)`;
    if (/[\n\r\t]/.test(req.assignee)) return "L'assegnatario va su una riga";
  }
  if (req.state === undefined) return undefined;
  const reason = (req.reason ?? "").trim();
  if ([...reason].length > MAX_REASON) return `Motivo troppo lungo (al massimo ${MAX_REASON} caratteri)`;
  if (isSuppressed(req.state) && !reason) return req.state === "accepted_risk" ? "Indica perché il rischio è accettato" : "Indica perché è un falso positivo";
  if (req.state !== "accepted_risk") return req.expires_at ? "La scadenza vale solo per il rischio accettato" : undefined;
  if (!req.expires_at || !/^\d{4}-\d{2}-\d{2}$/.test(req.expires_at)) return "Indica fino a quando il rischio è accettato";
  const end = endOfDay(req.expires_at);
  if (Number.isNaN(end) || end <= now) return "La scadenza deve essere nel futuro";
  if (req.expires_at > maxExpiryDay(now)) return "Al massimo fra un anno: un rischio accettato va rivisto";
  return undefined;
}

/** La richiesta pulita come la manda la console: niente campi vuoti che il server rifiuterebbe. */
export function triageBody(state: TriageState, reason: string, expires: string): TriageRequest {
  const req: TriageRequest = { state };
  if (reason.trim()) req.reason = reason.trim();
  if (state === "accepted_risk") req.expires_at = expires;
  return req;
}

/** Le pastiglie del triage di un host: gli stati diversi da "none" con almeno un finding. */
export function triageChips(by: Partial<Record<TriageState, number>> | null | undefined): { state: TriageState; n: number }[] {
  return TRIAGE_STATES.filter((s) => s !== "none" && (by?.[s] ?? 0) > 0).map((s) => ({ state: s, n: by![s]! }));
}

/** Dice se un finding rispetta i filtri triage, assignee ed expires_within, come il server (per la demo). */
export function matchesTriage(
  f: Pick<Finding, "triage_state" | "triage_expires_at" | "assignee">,
  flt: { triage?: TriageFilter; assignee?: string; expires_within?: number | "" },
  now = Date.now(),
): boolean {
  const s = effectiveTriage(f, now);
  switch (flt.triage) {
    case undefined:
    case "":
      break;
    case "active":
      if (isSuppressed(s)) return false;
      break;
    case "suppressed":
      if (!isSuppressed(s)) return false;
      break;
    default:
      if (s !== flt.triage) return false;
  }
  if (flt.assignee && (flt.assignee === "-" ? !!f.assignee : f.assignee !== flt.assignee)) return false;
  if (flt.expires_within) {
    const exp = f.triage_expires_at ? Date.parse(f.triage_expires_at) : NaN;
    if (s !== "accepted_risk" || !(exp <= now + Number(flt.expires_within) * 86_400_000)) return false;
  }
  return true;
}

/**
 * Applica una modifica di triage a un finding, come il server: per la demo.
 * Ritorna il finding nuovo, o null se non cambia nulla; lancia un errore se
 * lo stato vale solo per gli aperti e il finding è risolto.
 */
export function applyTriage<T extends Finding>(f: T, req: TriageRequest, actor: string, now = Date.now()): T | null {
  const from = effectiveTriage(f, now);
  const fromReason = from === "none" ? "" : (f.triage_reason ?? "");
  const fromExp = from === "none" ? null : (f.triage_expires_at ?? null);
  let state = from;
  let reason = fromReason;
  let exp = fromExp;
  if (req.state !== undefined) {
    if (f.status === "resolved" && onlyOpen(req.state)) throw new Error(`il finding è risolto, ${req.state} vale solo per i finding aperti`);
    state = req.state;
    reason = (req.reason ?? "").trim();
    exp = state === "accepted_risk" && req.expires_at ? new Date(endOfDay(req.expires_at)).toISOString() : null;
  }
  const assignee = req.assignee !== undefined ? req.assignee.trim() : (f.assignee ?? "");
  if (state === from && reason === fromReason && exp === fromExp && assignee === (f.assignee ?? "")) return null;
  return {
    ...f,
    triage_state: state,
    triage_reason: reason,
    triage_expires_at: exp,
    assignee,
    triage_updated_at: new Date(now).toISOString(),
    triage_updated_by: actor,
  };
}
