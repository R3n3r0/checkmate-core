// Etichette e controlli di console per gli ingaggi/perimetro
// (docs/DESIGN-AUDIT-PRODOTTO.md §1/§6). Il controllo vero (target con
// OpzioniPerimetro, finestre con ParseFinestra, livello, legami NOME@host) è
// nel server (services/engagementstore); qui si danno solo parole da console e
// un controllo leggero prima di spedire. Regola ferma (§2.5): si maneggiano
// SOLO i nomi NOME@host dei riferimenti ai segreti, mai i valori.

import { parseTargets, MAX_TARGETS, splitWindows, windowError, MAX_WINDOWS } from "@/lib/policy";
import type { EngagementRequest, EngagementStatus } from "@/api/types";
import { tr } from "@/lib/i18n";

/** Chiavi i18n degli stati di un ingaggio: usa t(ENGAGEMENT_STATUS_KEY[s]). */
export const ENGAGEMENT_STATUS_KEY: Record<EngagementStatus, string> = {
  draft: "engagement.status.draft",
  attivo: "engagement.status.attivo",
  sospeso: "engagement.status.sospeso",
  chiuso: "engagement.status.chiuso",
};

/** Classi del badge di stato: "attivo" risalta, gli altri sono spenti. */
export const ENGAGEMENT_STATUS_VARIANT: Record<EngagementStatus, "default" | "secondary" | "outline"> = {
  draft: "outline",
  attivo: "default",
  sospeso: "secondary",
  chiuso: "secondary",
};

/**
 * La scala di intrusività (services/policy.Intrusivita), numerata come il
 * backend (ordineIntrusivita): L0 passivo, L1 attivo non distruttivo — il
 * tetto che un ingaggio può dichiarare — e L2 distruttivo, che NON è mai una
 * soglia d'ingaggio (un nodo distruttivo richiede sempre un'approvazione).
 */
export interface LivelloScala {
  n: number;
  value: string;
  /** Chiavi i18n di etichetta e aiuto: usa t(l.labelKey). */
  labelKey: string;
  helpKey: string;
  selezionabile: boolean;
}

export const SCALA_INTRUSIVITA: LivelloScala[] = [
  { n: 0, value: "passivo", labelKey: "eng.scala.passivo.label", helpKey: "eng.scala.passivo.help", selezionabile: true },
  { n: 1, value: "attivo-non-distruttivo", labelKey: "eng.scala.attivo.label", helpKey: "eng.scala.attivo.help", selezionabile: true },
  { n: 2, value: "distruttivo", labelKey: "eng.scala.distruttivo.label", helpKey: "eng.scala.distruttivo.help", selezionabile: false },
];

/** I livelli che un ingaggio può dichiarare (L0, L1): il distruttivo è escluso. */
export const LIVELLI: LivelloScala[] = SCALA_INTRUSIVITA.filter((l) => l.selezionabile);

const livelloDi = (v: string): LivelloScala | undefined => SCALA_INTRUSIVITA.find((l) => l.value === v);

/** L'etichetta estesa di un livello ("Attivo non distruttivo"). */
export const livelloLabel = (v: string): string => {
  const k = livelloDi(v)?.labelKey;
  return k ? tr(k) : v;
};
/** Il numero del livello (0/1/2), -1 se ignoto. */
export const livelloNum = (v: string): number => livelloDi(v)?.n ?? -1;
/** Il tag numerico del livello ("L0"/"L1"/"L2"), "—" se ignoto. */
export const livelloTag = (v: string): string => (livelloDi(v) ? `L${livelloDi(v)!.n}` : "—");
/** I livelli che SUPERANO la soglia v: un nodo a questi livelli richiede approvazione. */
export const soprasoglia = (v: string): LivelloScala[] => {
  const n = livelloNum(v);
  return SCALA_INTRUSIVITA.filter((l) => l.n > n);
};

/** Chiave i18n dell'aiuto sulla sintassi dei riferimenti ai segreti. */
export const SECRET_REF_HELP = "eng.secretHelp";

const SECRET_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
// Un host come un bersaglio semplice: nome DNS o IP, senza "*", schema o porta.
const SECRET_HOST_RE = /^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$/;

/**
 * Legge i riferimenti ai segreti della textarea, uno per riga, come il server
 * (OpzioniSegreti): i validi normalizzati e senza doppioni, e gli errori con il
 * numero di riga. Non tocca MAI un valore: solo nomi e host.
 */
export function parseSecretRefs(text: string): { refs: string[]; errors: { line: number; error: string }[] } {
  const ok = new Set<string>();
  const errors: { line: number; error: string }[] = [];
  text.split(/\r?\n/).forEach((riga, i) => {
    const v = riga.trim();
    if (!v) return;
    const at = v.indexOf("@");
    if (at <= 0 || at === v.length - 1) {
      errors.push({ line: i + 1, error: tr("eng.secErr.format", { v }) });
      return;
    }
    const nome = v.slice(0, at);
    const host = v.slice(at + 1).toLowerCase().replace(/\.$/, "");
    if (!SECRET_NAME_RE.test(nome)) {
      errors.push({ line: i + 1, error: tr("eng.secErr.name", { nome }) });
      return;
    }
    if (!SECRET_HOST_RE.test(host) || host.includes("*")) {
      errors.push({ line: i + 1, error: tr("eng.secErr.host", { host }) });
      return;
    }
    ok.add(`${nome}@${host}`);
  });
  return { refs: [...ok], errors };
}

/** Stato del form di creazione di un ingaggio: le liste restano testo, una voce per riga. */
export interface EngagementForm {
  team: string | undefined;
  nome: string;
  descrizione: string;
  targets: string;
  finestre: string;
  livello: string;
  riferimentiSegreti: string;
}

export const EMPTY_ENGAGEMENT_FORM: EngagementForm = {
  team: undefined,
  nome: "",
  descrizione: "",
  targets: "",
  finestre: "",
  livello: "attivo-non-distruttivo",
  riferimentiSegreti: "",
};

/** Costruisce il body della richiesta dal form (voci normalizzate, senza doppioni). */
export function requestFromEngagementForm(f: EngagementForm): EngagementRequest {
  return {
    team: f.team?.trim() ? f.team.trim().toLowerCase() : undefined,
    nome: f.nome.trim(),
    descrizione: f.descrizione.trim(),
    targets: parseTargets(f.targets).targets,
    finestre: splitWindows(f.finestre),
    livello: f.livello,
    riferimenti_segreti: parseSecretRefs(f.riferimentiSegreti).refs,
  };
}

/** Il primo errore del form, se c'è: controllo leggero, il server ricontrolla. */
export function engagementFormError(f: EngagementForm): string | null {
  if (!f.nome.trim()) return tr("eng.err.name");
  if (!LIVELLI.some((l) => l.value === f.livello)) return tr("eng.err.level");
  const t = parseTargets(f.targets);
  if (t.errors.length) return tr("eng.err.perimeterLine", { line: t.errors[0].line, error: t.errors[0].error });
  if (!t.targets.length) return tr("eng.err.noTargets");
  if (t.targets.length > MAX_TARGETS) return tr("eng.err.maxTargets", { max: MAX_TARGETS, n: t.targets.length });
  const w = splitWindows(f.finestre);
  if (w.length > MAX_WINDOWS) return tr("eng.err.maxWindows", { max: MAX_WINDOWS, n: w.length });
  for (const [i, win] of w.entries()) {
    const e = windowError(win);
    if (e) return tr("eng.err.windowN", { i: i + 1, e });
  }
  const s = parseSecretRefs(f.riferimentiSegreti);
  if (s.errors.length) return tr("eng.err.secretLine", { line: s.errors[0].line, error: s.errors[0].error });
  return null;
}
