// Lo stato del form di una regola "nega"/"approvazione" e la sua traduzione in
// richiesta per il server, con lo stesso controllo degli errori (con parole da
// console) che il server poi rifà.

import type { PolicyRule, PolicyRuleRequest, RuleOutcome } from "./rule-types";
import { POLICY_EFFECTS, POLICY_ORIGINS } from "./chips";
import { MAX_WINDOWS, splitWindows, windowError } from "./windows";
import { isScope, requestFromScopeForm, scopeFormFromRule } from "./scope";
import { TEAM_RE } from "./shared";

/** Stato del form di una regola: le liste di testo restano stringhe finché si scrive. */
export interface PolicyRuleForm {
  name: string;
  description: string;
  team: string;
  exceptTeams: string;
  secrets: string;
  effects: string[];
  origins: string[];
  /** Le finestre, una per riga. */
  windows: string;
  outsideWindows: boolean;
  includeShared: boolean;
  enabled: boolean;
  outcome: RuleOutcome;
}

export const EMPTY_RULE_FORM: PolicyRuleForm = {
  name: "",
  description: "",
  team: "*",
  exceptTeams: "",
  secrets: "",
  effects: [],
  origins: [],
  windows: "",
  outsideWindows: false,
  includeShared: false,
  enabled: true,
  outcome: "nega",
};

export function formFromRule(r: PolicyRule): PolicyRuleForm {
  return {
    name: r.name,
    description: r.description ?? "",
    team: r.team,
    exceptTeams: (r.except_teams ?? []).join(", "),
    secrets: (r.secrets ?? []).join(", "),
    effects: [...(r.effects ?? [])],
    origins: [...(r.origins ?? [])],
    windows: (r.windows ?? []).join("\n"),
    outsideWindows: !!r.outside_windows,
    includeShared: r.include_shared,
    enabled: r.enabled,
    outcome: r.outcome === "approvazione" ? "approvazione" : "nega",
  };
}

/** "a, b,,c " → ["a", "b", "c"]. */
export function splitList(s: string): string[] {
  return s
    .split(",")
    .map((x) => x.trim())
    .filter(Boolean);
}

/** Tiene i valori scelti nell'ordine di quelli noti, come li salva il server. */
function ordered(values: string[], known: { value: string }[]): string[] {
  return known.map((k) => k.value).filter((v) => values.includes(v));
}

export function requestFromForm(f: PolicyRuleForm): PolicyRuleRequest {
  const team = f.team.trim() === "*" ? "*" : f.team.trim().toLowerCase();
  return {
    name: f.name.trim(),
    description: f.description.trim(),
    team,
    except_teams: splitList(f.exceptTeams).map((t) => t.toLowerCase()),
    secrets: splitList(f.secrets),
    effects: ordered(f.effects, POLICY_EFFECTS),
    origins: ordered(f.origins, POLICY_ORIGINS),
    windows: splitWindows(f.windows),
    // Senza finestre il server la rifiuta.
    outside_windows: f.outsideWindows && splitWindows(f.windows).length > 0,
    // Con un team preciso non avrebbe effetto: il server la rifiuta.
    include_shared: team === "*" && f.includeShared,
    outcome: f.outcome === "approvazione" ? "approvazione" : "nega",
    enabled: f.enabled,
  };
}

/**
 * Il corpo della PUT che cambia solo l'abilitazione di una regola. Un ambito
 * manda i bersagli come sono salvati: se uno non si legge più è il server a
 * dirlo, invece di toglierlo in silenzio.
 */
export function withEnabled(r: PolicyRule, enabled: boolean): PolicyRuleRequest {
  if (isScope(r)) return { ...requestFromScopeForm(scopeFormFromRule(r)), targets: [...(r.targets ?? [])], enabled };
  return { ...requestFromForm(formFromRule(r)), enabled };
}

const SECRET_RE = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;

/** Il primo errore del form, se c'è: lo stesso controllo del server, con parole da console. */
export function ruleFormError(f: PolicyRuleForm): string | null {
  const req = requestFromForm(f);
  if (!req.name) return "Dai un nome alla regola.";
  if (req.team !== "*" && !TEAM_RE.test(req.team)) return "Team: «*» per tutti, oppure il nome di un team (minuscole, cifre, - e _).";
  const badTeam = req.except_teams.find((t) => !TEAM_RE.test(t));
  if (badTeam) return `Eccetto: «${badTeam}» non è un nome di team valido.`;
  const badSecret = req.secrets.find((s) => !SECRET_RE.test(s));
  if (badSecret) return `Segreti: «${badSecret}» non è un nome di variabile (lettere, cifre e _).`;
  if (!req.secrets.length && !req.effects.length && !req.origins.length) return "Scegli almeno una condizione fra effetti, origini e segreti.";
  if (req.windows.length > MAX_WINDOWS) return `Al massimo ${MAX_WINDOWS} finestre per regola (sono ${req.windows.length}).`;
  for (const [i, w] of req.windows.entries()) {
    const e = windowError(w);
    if (e) return `Finestra ${i + 1}: ${e}`;
  }
  return null;
}
