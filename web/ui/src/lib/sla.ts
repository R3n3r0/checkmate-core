// Scadenze SLA dei finding: la politica dà, per gravità, i giorni per
// correggere un finding da quando è stato visto la prima volta. Il server
// calcola due_at e overdue; qui c'è come mostrarli, il form delle impostazioni
// e lo stesso calcolo per la modalità demo.

import type { Finding, Severity, SlaPolicy } from "@/api/types";
import { SEVERITIES, SEVERITY_KEY } from "@/lib/severity";
import { tr } from "@/lib/i18n";

/** I default del server (findings.DefaultSLA). */
export const DEFAULT_SLA: SlaPolicy = { critical: 7, high: 30, medium: 90, low: 180, info: 0 };

/** Tetto dei giorni, come findings.MaxGiorniSLA. */
export const MAX_SLA_DAYS = 3650;

/** Kind dei ritardi emessi dal nodo sla-breaches: non hanno a loro volta una scadenza. */
export const SLA_KIND = "sla-breach";

const DAY = 86_400_000;

/** Scadenza come la calcola il server: first_seen più i giorni della gravità, null senza scadenza. */
export function dueAt(f: Pick<Finding, "kind" | "severity" | "first_seen">, p: SlaPolicy): string | null {
  const days = p[f.severity] ?? 0;
  const t = Date.parse(f.first_seen);
  if (days <= 0 || f.kind === SLA_KIND || Number.isNaN(t)) return null;
  const d = new Date(t);
  d.setUTCDate(d.getUTCDate() + days);
  return d.toISOString();
}

/** Il finding con due_at e overdue calcolati (per i dati demo). */
export function withSla<T extends Finding>(f: T, p: SlaPolicy, now = Date.now()): T {
  const due = dueAt(f, p);
  return { ...f, due_at: due, overdue: due != null && f.status === "open" && now >= Date.parse(due) };
}

export interface DueInfo {
  overdue: boolean;
  /** Testo breve per la tabella: "in ritardo di 3 g", "entro 12 g", "oggi". */
  text: string;
  /** Data della scadenza, per il tooltip. */
  due: string;
}

/** Come mostrare la scadenza di un finding; null se non ne ha o non è aperto. */
export function dueInfo(f: Pick<Finding, "due_at" | "overdue" | "status">, now = Date.now()): DueInfo | null {
  if (!f.due_at || f.status !== "open") return null;
  const t = Date.parse(f.due_at);
  if (Number.isNaN(t)) return null;
  const overdue = f.overdue ?? now >= t;
  const days = Math.floor(Math.abs(now - t) / DAY);
  let text: string;
  if (overdue) text = days === 0 ? tr("sla.overdueToday") : tr("sla.overdueDays", { n: days });
  else text = days === 0 ? tr("sla.dueToday") : tr("sla.dueDays", { n: days });
  return { overdue, text, due: f.due_at };
}

/** Valori del form, come stringhe degli input. */
export type SlaForm = Record<Severity, string>;

export const formFromPolicy = (p: SlaPolicy): SlaForm =>
  Object.fromEntries(SEVERITIES.map((s) => [s, String(p[s] ?? 0)])) as SlaForm;

/** Errori del form per gravità; vuoto se è valido. Accetta solo interi da 0 a max. */
export function slaFormErrors(form: SlaForm, max = MAX_SLA_DAYS): Partial<Record<Severity, string>> {
  const out: Partial<Record<Severity, string>> = {};
  for (const s of SEVERITIES) {
    const v = (form[s] ?? "").trim();
    if (!/^\d+$/.test(v)) out[s] = tr("sla.errInt");
    else if (Number(v) > max) out[s] = tr("sla.errMax", { max });
  }
  return out;
}

/** La politica del form, o null se non è valida. */
export function policyFromForm(form: SlaForm, max = MAX_SLA_DAYS): SlaPolicy | null {
  if (Object.keys(slaFormErrors(form, max)).length) return null;
  return Object.fromEntries(SEVERITIES.map((s) => [s, Number(form[s].trim())])) as SlaPolicy;
}

export const samePolicy = (a: SlaPolicy, b: SlaPolicy) => SEVERITIES.every((s) => (a[s] ?? 0) === (b[s] ?? 0));

/** "Critica 7 g · Alta 30 g · … · Info nessuna". */
export function describePolicy(p: SlaPolicy): string {
  return SEVERITIES.map((s) => `${tr(SEVERITY_KEY[s])} ${p[s] > 0 ? tr("sla.days", { n: p[s] }) : tr("common.none")}`).join(" · ");
}
