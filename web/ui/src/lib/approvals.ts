// Approvazioni di approval-gate@builtin: etichette, scadenze e lettura del
// token dei link firmati. Il server decide comunque (services/approvals):
// qui si prepara solo ciò che la console mostra.

import type { Approval, ApprovalStatus } from "@/api/types";
import { tr } from "@/lib/i18n";

export const APPROVAL_CLASSES: Record<ApprovalStatus, string> = {
  pending: "text-sev-medium bg-sev-medium/10 border-sev-medium/30",
  approved: "text-emerald-500 bg-emerald-500/10 border-emerald-500/30",
  rejected: "text-sev-critical bg-sev-critical/10 border-sev-critical/30",
  expired: "text-muted-foreground bg-muted border-border",
  cancelled: "text-muted-foreground bg-muted border-border",
};

/** Chiavi i18n degli stati di approvazione: usa t(APPROVAL_STATUS_KEY[s]). */
export const APPROVAL_STATUS_KEY: Record<ApprovalStatus, string> = {
  pending: "approval.status.pending",
  approved: "approval.status.approved",
  rejected: "approval.status.rejected",
  expired: "approval.status.expired",
  cancelled: "approval.status.cancelled",
};

/** Chiavi i18n del canale di una decisione (console/link/timeout/system). */
export const VIA_KEY: Record<string, string> = {
  console: "approval.via.console",
  link: "approval.via.link",
  timeout: "approval.via.timeout",
  system: "approval.via.system",
};

/** Quanto manca alla scadenza, in parole: "tra 3 h", "tra 2 g", "scaduta". */
export function expiresIn(iso: string, now = Date.now()): string {
  const ms = Date.parse(iso) - now;
  if (!Number.isFinite(ms)) return "—";
  if (ms <= 0) return tr("appr.expired");
  const min = Math.ceil(ms / 60_000);
  if (min < 60) return tr("appr.inMin", { n: min });
  const h = Math.round(min / 60);
  if (h < 48) return tr("appr.inH", { n: h });
  return tr("appr.inDays", { n: Math.round(h / 24) });
}

/** La scadenza è vicina (meno di 6 ore): la console la evidenzia. */
export function expiresSoon(iso: string, now = Date.now()): boolean {
  const ms = Date.parse(iso) - now;
  return ms > 0 && ms < 6 * 3600_000;
}

/** Chi può decidere, in una frase. */
export function whoDecides(a: Pick<Approval, "approver_role" | "approvers">): string {
  const ruolo = a.approver_role === "admin" ? tr("appr.whoAdmin") : tr("appr.whoOpOrAdmin");
  return a.approvers?.length ? tr("appr.whoAmong", { role: ruolo, names: a.approvers.join(", ") }) : ruolo;
}

/**
 * Il riassunto dei dati in ingresso è JSON (troncato oltre 4 KiB): se si
 * legge, lo si indenta; altrimenti resta com'è.
 */
export function prettySummary(s: string | undefined): string {
  if (!s) return "";
  try {
    return JSON.stringify(JSON.parse(s), null, 2);
  } catch {
    return s;
  }
}

/** Massima lunghezza di un token accettata dalla pagina (come il server). */
const MAX_TOKEN = 256;

/**
 * Il token di un link firmato sta nel frammento: /approve#t=<token>. Il
 * browser non lo manda al server con la GET della pagina; la pagina lo legge
 * da qui e lo manda solo con la POST. Vuoto se manca o non ha la forma
 * attesa (cinque parti separate da punti).
 */
export function tokenFromHash(hash: string): string {
  const h = hash.startsWith("#") ? hash.slice(1) : hash;
  const t = new URLSearchParams(h).get("t") ?? "";
  if (!t || t.length > MAX_TOKEN || t.split(".").length !== 5 || !/^[A-Za-z0-9._-]+$/.test(t)) return "";
  return t;
}

/** Chi ha lanciato il run di una richiesta della policy (requested_by). */
export interface Requester {
  /** Le identità leggibili: "anna@example.com", "token API «ci» (#4)"... */
  names: string[];
  /** Il run viene da un trigger creato prima che si salvasse chi lo crea. */
  unknown: boolean;
}

function unescapeIdentity(v: string): string {
  return v.replace(/%(25|3B|3D|2C)/g, (_, c: string) => ({ "25": "%", "3B": ";", "3D": "=", "2C": "," })[c] ?? "");
}

/**
 * Legge requested_by, la forma stabile del server (services/identita):
 * identità separate da virgole, "persona:sub=<subject>;email=<email>",
 * "apikey:id=<ID>;nome=<nome>", "token" o "ignoto". null se manca (nessuno
 * da escludere). Una parte che non si legge si mostra com'è.
 */
export function requesterOf(s: string | undefined): Requester | null {
  if (!s) return null;
  const out: Requester = { names: [], unknown: false };
  for (const part of s.split(",")) {
    if (part === "ignoto") {
      out.unknown = true;
      continue;
    }
    if (part === "token") {
      out.names.push(tr("appr.staticToken"));
      continue;
    }
    const i = part.indexOf(":");
    const kind = i < 0 ? "" : part.slice(0, i);
    const fields: Record<string, string> = {};
    for (const f of i < 0 ? [] : part.slice(i + 1).split(";")) {
      const j = f.indexOf("=");
      if (j > 0) fields[f.slice(0, j)] = unescapeIdentity(f.slice(j + 1));
    }
    if (kind === "persona" && (fields.email || fields.sub)) {
      out.names.push(fields.email || `${tr("appr.subject")} ${fields.sub}`);
    } else if (kind === "apikey" && (fields.nome || fields.id)) {
      out.names.push(`${tr("appr.apiToken")} «${fields.nome ?? ""}»${fields.id ? ` (#${fields.id})` : ""}`);
    } else {
      out.names.push(part);
    }
  }
  return out;
}
