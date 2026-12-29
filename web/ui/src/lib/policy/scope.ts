// Ambiti autorizzati (passo 6): il form, i chip di team e bersagli, e la
// lettura dei bersagli della textarea come validaAmbiti del server.

import type { PolicyRule, PolicyRuleRequest } from "./rule-types";
import type { RuleChip } from "./chips";
import { TEAM_RE } from "./shared";
import { parseTarget } from "./targets";

/** MaxAmbiti del server: le voci di un ambito. */
export const MAX_TARGETS = 256;
/** Quanti bersagli di un ambito si vedono come chip prima di "+N". */
export const TARGET_CHIPS = 6;

/** Dice se la regola è un ambito autorizzato (una regola "consenti" con bersagli). */
export const isScope = (r: Pick<PolicyRule, "outcome">) => r.outcome === "consenti";

/** Team e bersagli di un ambito come chip: i primi max, poi "+N" con gli altri nel titolo. */
export function scopeChips(r: Pick<PolicyRule, "team" | "targets">, max = TARGET_CHIPS): RuleChip[] {
  const out: RuleChip[] = [
    r.team === "*"
      ? { kind: "team", label: "tutti i team", title: "Ambito di tutta l'azienda: vale per i workflow di ogni team" }
      : { kind: "team", label: `team ${r.team}`, title: `Bersagli che i workflow del team ${r.team} possono raggiungere` },
  ];
  const t = r.targets ?? [];
  for (const v of t.slice(0, max)) out.push({ kind: "target", label: v, title: targetTitle(v) });
  if (t.length > max) out.push({ kind: "more", label: `+${t.length - max}`, title: t.slice(max).join("\n") });
  return out;
}

const targetTitle = (v: string) =>
  v.startsWith("*.") ? `I sottodomini di ${v.slice(2)}, non ${v.slice(2)} stesso` : v.includes("/") ? `Gli indirizzi della rete ${v}` : `Esattamente ${v}`;

/** Stato del form di un ambito: i bersagli restano il testo della textarea, uno per riga. */
export interface ScopeForm {
  name: string;
  description: string;
  team: string;
  targets: string;
  enabled: boolean;
}

export const EMPTY_SCOPE_FORM: ScopeForm = { name: "", description: "", team: "", targets: "", enabled: true };

export function scopeFormFromRule(r: PolicyRule): ScopeForm {
  return { name: r.name, description: r.description ?? "", team: r.team, targets: (r.targets ?? []).join("\n"), enabled: r.enabled };
}

export function requestFromScopeForm(f: ScopeForm): PolicyRuleRequest {
  return {
    name: f.name.trim(),
    description: f.description.trim(),
    team: f.team.trim() === "*" ? "*" : f.team.trim().toLowerCase(),
    except_teams: [],
    secrets: [],
    effects: [],
    origins: [],
    windows: [],
    outside_windows: false,
    include_shared: false,
    outcome: "consenti",
    targets: parseTargets(f.targets).targets,
    enabled: f.enabled,
  };
}

/** Il primo errore del form di un ambito, se c'è. */
export function scopeFormError(f: ScopeForm): string | null {
  const req = requestFromScopeForm(f);
  if (!req.name) return "Dai un nome all'ambito.";
  if (req.team !== "*" && !TEAM_RE.test(req.team)) return "Team: «*» per tutta l'azienda, oppure il nome di un team (minuscole, cifre, - e _).";
  const p = parseTargets(f.targets);
  if (p.errors.length) return `Bersagli, riga ${p.errors[0].line}: ${p.errors[0].error}`;
  if (!p.targets.length) return "Scrivi almeno un bersaglio, uno per riga.";
  if (p.targets.length > MAX_TARGETS) return `Al massimo ${MAX_TARGETS} bersagli per ambito (sono ${p.targets.length}): dividili in più ambiti.`;
  return null;
}

/**
 * Legge i bersagli della textarea, uno per riga, come validaAmbiti del
 * server: i validi normalizzati, senza doppioni e in ordine, e gli errori con
 * il numero di riga. Le righe vuote non contano.
 */
export function parseTargets(text: string): { targets: string[]; errors: { line: number; error: string }[] } {
  const ok = new Set<string>();
  const errors: { line: number; error: string }[] = [];
  text.split(/\r?\n/).forEach((riga, i) => {
    if (!riga.trim()) return;
    const r = parseTarget(riga);
    if ("error" in r) errors.push({ line: i + 1, error: r.error });
    else ok.add(r.value);
  });
  return { targets: [...ok].sort(), errors };
}
