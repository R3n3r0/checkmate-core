// Etichette e controlli di console per gli ingaggi/perimetro
// (docs/DESIGN-AUDIT-PRODOTTO.md §1/§6). Il controllo vero (target con
// OpzioniPerimetro, finestre con ParseFinestra, livello, legami NOME@host) è
// nel server (services/engagementstore); qui si danno solo parole da console e
// un controllo leggero prima di spedire. Regola ferma (§2.5): si maneggiano
// SOLO i nomi NOME@host dei riferimenti ai segreti, mai i valori.

import { parseTargets, MAX_TARGETS, splitWindows, windowError, MAX_WINDOWS } from "@/lib/policy";
import type { EngagementRequest, EngagementStatus } from "@/api/types";

/** Etichetta in italiano dello stato di un ingaggio. */
export const ENGAGEMENT_STATUS_LABEL: Record<EngagementStatus, string> = {
  draft: "bozza",
  attivo: "attivo",
  sospeso: "sospeso",
  chiuso: "chiuso",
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
  label: string;
  help: string;
  selezionabile: boolean;
}

export const SCALA_INTRUSIVITA: LivelloScala[] = [
  { n: 0, value: "passivo", label: "Passivo", help: "Solo lettura ed enumerazione: nessun probe intrusivo.", selezionabile: true },
  {
    n: 1,
    value: "attivo-non-distruttivo",
    label: "Attivo non distruttivo",
    help: "Probe di injection/login ed enumerazione attiva, mai scritture esterne (tetto del prodotto).",
    selezionabile: true,
  },
  {
    n: 2,
    value: "distruttivo",
    label: "Distruttivo",
    help: "Scritture esterne: non è mai una soglia d'ingaggio; un nodo distruttivo richiede sempre un'approvazione.",
    selezionabile: false,
  },
];

/** I livelli che un ingaggio può dichiarare (L0, L1): il distruttivo è escluso. */
export const LIVELLI: LivelloScala[] = SCALA_INTRUSIVITA.filter((l) => l.selezionabile);

const livelloDi = (v: string): LivelloScala | undefined => SCALA_INTRUSIVITA.find((l) => l.value === v);

/** L'etichetta estesa di un livello ("Attivo non distruttivo"). */
export const livelloLabel = (v: string): string => livelloDi(v)?.label ?? v;
/** Il numero del livello (0/1/2), -1 se ignoto. */
export const livelloNum = (v: string): number => livelloDi(v)?.n ?? -1;
/** Il tag numerico del livello ("L0"/"L1"/"L2"), "—" se ignoto. */
export const livelloTag = (v: string): string => (livelloDi(v) ? `L${livelloDi(v)!.n}` : "—");
/** I livelli che SUPERANO la soglia v: un nodo a questi livelli richiede approvazione. */
export const soprasoglia = (v: string): LivelloScala[] => {
  const n = livelloNum(v);
  return SCALA_INTRUSIVITA.filter((l) => l.n > n);
};

/** Aiuto sulla sintassi dei riferimenti ai segreti. */
export const SECRET_REF_HELP =
  "Uno per riga, nello schema NOME@host (PLUGIN_SECRET_HOSTS): SOLO il nome della variabile e l'host a cui è legata, mai il valore. " +
  "Il plugin manda il segreto solo se segreti.Legato(nome, host) lo autorizza. Il nome deve stare anche in PLUGIN_ENV_ALLOW.";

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
      errors.push({ line: i + 1, error: `«${v}»: scrivi NOME@host (es. PORTALE_PASS@app.esempio.it)` });
      return;
    }
    const nome = v.slice(0, at);
    const host = v.slice(at + 1).toLowerCase().replace(/\.$/, "");
    if (!SECRET_NAME_RE.test(nome)) {
      errors.push({ line: i + 1, error: `«${nome}» non è un nome di variabile (lettere, cifre e _, inizio non numerico)` });
      return;
    }
    if (!SECRET_HOST_RE.test(host) || host.includes("*")) {
      errors.push({ line: i + 1, error: `«${host}» non è un host valido a cui legare il segreto` });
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
  if (!f.nome.trim()) return "Dai un nome all'ingaggio.";
  if (!LIVELLI.some((l) => l.value === f.livello)) return "Scegli il livello di intrusività.";
  const t = parseTargets(f.targets);
  if (t.errors.length) return `Perimetro, riga ${t.errors[0].line}: ${t.errors[0].error}`;
  if (!t.targets.length) return "Scrivi almeno un bersaglio nel perimetro, uno per riga.";
  if (t.targets.length > MAX_TARGETS) return `Al massimo ${MAX_TARGETS} bersagli (sono ${t.targets.length}).`;
  const w = splitWindows(f.finestre);
  if (w.length > MAX_WINDOWS) return `Al massimo ${MAX_WINDOWS} finestre (sono ${w.length}).`;
  for (const [i, win] of w.entries()) {
    const e = windowError(win);
    if (e) return `Finestra ${i + 1}: ${e}`;
  }
  const s = parseSecretRefs(f.riferimentiSegreti);
  if (s.errors.length) return `Segreti, riga ${s.errors[0].line}: ${s.errors[0].error}`;
  return null;
}
