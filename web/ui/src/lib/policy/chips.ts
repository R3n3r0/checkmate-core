// Catalogo di effetti e origini, gli esiti offerti dal form, e le condizioni di
// una regola come chip da leggere in ordine.

import type { PolicyRule, RuleOutcome } from "./rule-types";

/** Effetti a cui una regola può riferirsi, nell'ordine del server (none escluso). */
export const POLICY_EFFECTS: { value: string; label: string }[] = [
  { value: "net:public", label: "rete pubblica" },
  { value: "net:private", label: "rete privata" },
  { value: "intrusive", label: "intrusivo" },
  { value: "reads:all-data", label: "legge i dati di tutti" },
  { value: "writes:external", label: "scrive fuori" },
  { value: "secrets", label: "legge segreti" },
];

/** Origini di un lancio, nell'ordine del server. */
export const POLICY_ORIGINS: { value: string; label: string }[] = [
  { value: "manuale", label: "manuale" },
  { value: "cron", label: "cron" },
  { value: "asset-trigger", label: "asset trigger" },
  { value: "api", label: "API" },
  { value: "agente", label: "agente" },
];

const labelOf = (list: { value: string; label: string }[], v: string) => list.find((x) => x.value === v)?.label ?? v;

export type ChipKind = "outcome" | "team" | "except" | "effect" | "origin" | "secret" | "window" | "shared" | "target" | "more";

/** Gli esiti offerti dal form, con la spiegazione. */
export const RULE_OUTCOMES: { value: RuleOutcome; label: string; help: string }[] = [
  { value: "nega", label: "nega", help: "il nodo non parte e il run fallisce con il motivo" },
  {
    value: "approvazione",
    label: "chiede un'approvazione",
    help: "il nodo aspetta: il run va in attesa con una richiesta nella pagina Approvazioni, che decide un operator o un admin diverso da chi ha lanciato il run (72 ore, poi il nodo fallisce). Le chiamate dell'agente con quell'esito sono negate.",
  },
];

export interface RuleChip {
  kind: ChipKind;
  label: string;
  title: string;
}

/** Le condizioni di una regola come chip, nell'ordine in cui si leggono. */
export function ruleChips(
  r: Pick<PolicyRule, "team" | "except_teams" | "effects" | "origins" | "secrets" | "include_shared"> & Partial<Pick<PolicyRule, "windows" | "outside_windows" | "outcome">>,
): RuleChip[] {
  const out: RuleChip[] = [];
  if (r.outcome === "approvazione") out.push({ kind: "outcome", label: "approvazione", title: "Il nodo aspetta un'approvazione invece di fallire" });
  out.push(
    r.team === "*"
      ? { kind: "team", label: "tutti i team", title: "Vale per i workflow di ogni team" }
      : { kind: "team", label: `team ${r.team}`, title: `Vale per i workflow del team ${r.team}` },
  );
  if (r.except_teams?.length) out.push({ kind: "except", label: `eccetto ${r.except_teams.join(", ")}`, title: "Questi team ne sono esclusi" });
  for (const e of r.effects ?? []) out.push({ kind: "effect", label: e, title: `Nodi con l'effetto ${e} (${labelOf(POLICY_EFFECTS, e)})` });
  for (const o of r.origins ?? []) out.push({ kind: "origin", label: `lancio ${labelOf(POLICY_ORIGINS, o)}`, title: `Lanci con origine ${o}` });
  for (const s of r.secrets ?? []) out.push({ kind: "secret", label: s, title: `Nodi che leggono il segreto ${s}` });
  const windows = r.windows ?? [];
  if (windows.length && r.outside_windows) {
    out.push({ kind: "window", label: `fuori da ${windows.join("; ")}`, title: "Vale solo quando l'ora non cade in nessuna di queste finestre" });
  } else {
    for (const w of windows) out.push({ kind: "window", label: w, title: `Vale solo quando l'ora cade in ${w}` });
  }
  if (r.include_shared) out.push({ kind: "shared", label: "anche comuni", title: "Vale anche per i workflow comuni, senza team" });
  return out;
}
