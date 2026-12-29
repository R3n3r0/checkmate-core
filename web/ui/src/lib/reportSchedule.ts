// "Report pianificati": dai filtri della pagina Finding al workflow
// findings-report → notify(email) con il suo trigger cron. Logica pura,
// senza React: il dialog (ReportScheduleDialog) raccoglie i campi e chiama le
// API dei workflow e dei trigger.

import type { FindingFilters, Plugin, WorkflowSaveRequest } from "@/api/types";
import { cronProblem } from "@/features/flow/cron";
import { NO_HOST } from "@/lib/hosts";

/** ID del nodo integrato che compone il report. */
export const REPORT_NODE_ID = "findings-report@builtin";

export interface CronPreset {
  key: "daily" | "weekly" | "monthly";
  label: string;
  cron: string;
  /** Periodo del confronto nel riepilogo: lo stesso della frequenza. */
  compareDays: number;
}

/** Frequenze proposte: alle 8:00, ora del server. */
export const CRON_PRESETS: CronPreset[] = [
  { key: "daily", label: "Ogni giorno alle 8:00", cron: "0 8 * * *", compareDays: 1 },
  { key: "weekly", label: "Ogni lunedì alle 8:00", cron: "0 8 * * 1", compareDays: 7 },
  { key: "monthly", label: "Il primo del mese alle 8:00", cron: "0 8 1 * *", compareDays: 30 },
];

export const DEFAULT_PRESET = CRON_PRESETS[1];

export type AttachmentFormat = "pdf" | "html" | "csv" | "none";

export interface ReportScheduleForm {
  name: string;
  title: string;
  /** Destinatari separati da virgole, spazi o a capo. */
  recipients: string;
  /** Una chiave di CRON_PRESETS o "custom" (allora vale cron). */
  preset: CronPreset["key"] | "custom";
  cron: string;
  attachment: AttachmentFormat;
  smtpHost: string;
  smtpPort: string;
  smtpUser: string;
  /** Nome della variabile d'ambiente con la password SMTP, non la password. */
  smtpPasswordEnv: string;
  from: string;
  tls: "starttls" | "implicit" | "none";
}

export function defaultForm(): ReportScheduleForm {
  return {
    name: "Report settimanale dei finding",
    title: "Report settimanale dei finding",
    recipients: "",
    preset: DEFAULT_PRESET.key,
    cron: DEFAULT_PRESET.cron,
    attachment: "pdf",
    smtpHost: "",
    smtpPort: "587",
    smtpUser: "",
    smtpPasswordEnv: "SMTP_PASSWORD",
    from: "",
    tls: "starttls",
  };
}

// Un indirizzo semplice: niente nomi, virgolette o spazi. Il server SMTP
// resta l'autorità; qui si fermano i refusi.
const EMAIL = /^[^\s@<>()",;]+@[^\s@<>()",;]+\.[^\s@<>()",;]+$/;
const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;

/** Indirizzi validi e non validi di una lista separata da virgole, spazi o a capo; senza doppioni. */
export function parseRecipients(s: string): { ok: string[]; bad: string[] } {
  const ok: string[] = [];
  const bad: string[] = [];
  for (const r of s.split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean)) {
    if (!EMAIL.test(r)) bad.push(r);
    else if (!ok.some((o) => o.toLowerCase() === r.toLowerCase())) ok.push(r);
  }
  return { ok, bad };
}

/** Espressione cron della frequenza scelta. */
export function cronOf(form: Pick<ReportScheduleForm, "preset" | "cron">): string {
  return form.preset === "custom" ? form.cron.trim() : (CRON_PRESETS.find((p) => p.key === form.preset)?.cron ?? DEFAULT_PRESET.cron);
}

/** Giorni del confronto: quelli della frequenza, una settimana per un cron libero. */
export function compareDaysOf(form: Pick<ReportScheduleForm, "preset">): number {
  return CRON_PRESETS.find((p) => p.key === form.preset)?.compareDays ?? 7;
}

/** Problemi del form, per campo; vuoto se si può creare. */
export function formProblems(form: ReportScheduleForm): Partial<Record<keyof ReportScheduleForm, string>> {
  const p: Partial<Record<keyof ReportScheduleForm, string>> = {};
  if (!form.name.trim()) p.name = "Serve un nome per il workflow.";
  const rec = parseRecipients(form.recipients);
  if (rec.bad.length) p.recipients = `Indirizzi non validi: ${rec.bad.join(", ")}`;
  else if (!rec.ok.length) p.recipients = "Indica almeno un destinatario.";
  if (form.preset === "custom") {
    const c = cronProblem(form.cron);
    if (c) p.cron = c;
  }
  if (!form.smtpHost.trim()) p.smtpHost = "Serve l'host SMTP.";
  const port = Number(form.smtpPort);
  if (!Number.isInteger(port) || port < 1 || port > 65535) p.smtpPort = "Porta fra 1 e 65535.";
  if (!EMAIL.test(form.from.trim())) p.from = "Serve un mittente valido.";
  if (form.smtpPasswordEnv.trim() && !ENV_NAME.test(form.smtpPasswordEnv.trim())) {
    p.smtpPasswordEnv = "Il nome di una variabile d'ambiente: lettere, cifre e _.";
  }
  return p;
}

/**
 * Config del nodo findings-report dai filtri della pagina Finding, e i filtri
 * che il nodo non conosce (restano fuori dal report, il dialog lo dice).
 */
export function reportConfigFromFilters(f: FindingFilters, compareDays: number): { config: Record<string, unknown>; ignored: string[] } {
  const config: Record<string, unknown> = {};
  const ignored: string[] = [];
  if (f.severity) config.min_severity = f.severity;
  if (f.workflow_id) config.workflow_ids = [Number(f.workflow_id)];
  if (f.host) config.hosts = [f.host === NO_HOST ? "-" : f.host];
  if (f.kind) config.kind = f.kind;
  if (f.tag) config.tag = f.tag;
  if (f.owner) config.owner = f.owner;
  if (f.criticality) config.criticality = f.criticality;
  if (f.overdue) config.overdue = true;
  // Il report è sempre degli aperti: "risolti" e "tutti" diventano gli aperti
  // più i risolti del periodo, salvo con "in ritardo", che li esclude.
  if ((f.status === "resolved" || f.status === "all") && !f.overdue) config.include_resolved_days = compareDays;
  if (f.status === "resolved") ignored.push("stato «risolti» (il report mostra gli aperti più i risolti del periodo)");
  // Triage: il nodo tiene per default solo gli attivi, come la pagina. «Ogni
  // triage» della pagina ("") è "all" per il nodo; gli altri valori passano.
  if (f.triage === "") config.triage = "all";
  else if (f.triage && f.triage !== "active") config.triage = f.triage;
  if (f.assignee?.trim()) ignored.push("assegnatario");
  if (f.expires_within) ignored.push("rischi accettati in scadenza");
  if (f.search?.trim()) ignored.push("ricerca");
  if (f.asset?.trim()) ignored.push("asset");
  if (f.run_id) ignored.push("esecuzione (il report guarda tutti i run del workflow)");
  return { config, ignored };
}

/** Il plugin notify installato che accetta un allegato, se c'è. */
export function findNotify(plugins: Plugin[] | undefined): Plugin | undefined {
  const notifies = (plugins ?? []).filter((p) => (p.manifest?.name ?? p.name) === "notify");
  return notifies.find((p) => p.manifest?.inputs?.some((i) => i.name === "attachment")) ?? notifies[0];
}

/** Il workflow findings-report → notify(email) con i filtri e il form dati. */
export function buildReportWorkflow(
  filters: FindingFilters,
  form: ReportScheduleForm,
  notifyId: string,
  notifyHasAttachment = true,
): { request: WorkflowSaveRequest; cron: string; ignored: string[] } {
  const compareDays = compareDaysOf(form);
  const { config, ignored } = reportConfigFromFilters(filters, compareDays);
  const attachment: AttachmentFormat = notifyHasAttachment ? form.attachment : "none";
  const reportConfig: Record<string, unknown> = { ...config, compare_days: compareDays, attachment };
  if (form.title.trim()) reportConfig.title = form.title.trim();

  const notifyConfig: Record<string, unknown> = {
    channel: "email",
    smtp_host: form.smtpHost.trim(),
    smtp_port: Number(form.smtpPort),
    from: form.from.trim(),
    to: parseRecipients(form.recipients).ok,
    tls: form.tls,
  };
  if (form.smtpUser.trim()) notifyConfig.smtp_user = form.smtpUser.trim();
  if (form.smtpPasswordEnv.trim()) notifyConfig.smtp_password_env = form.smtpPasswordEnv.trim();

  const edges = [{ from_key: "report", from_port: "alert", to_key: "email", to_port: "alert" }];
  if (attachment !== "none") edges.push({ from_key: "report", from_port: "attachment", to_key: "email", to_port: "attachment" });
  return {
    request: {
      name: form.name.trim(),
      enabled: true,
      nodes: [
        { key: "report", name: "Report dei finding", plugin_id: REPORT_NODE_ID, config: reportConfig, pos_x: 80, pos_y: 120 },
        { key: "email", name: "Email", plugin_id: notifyId, config: notifyConfig, pos_x: 420, pos_y: 120 },
      ],
      edges,
    },
    cron: cronOf(form),
    ignored,
  };
}
