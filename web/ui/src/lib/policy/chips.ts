// Catalogo di effetti e origini, gli esiti offerti dal form, e le condizioni di
// una regola come chip da leggere in ordine.

import type { PolicyRule, RuleOutcome } from "./rule-types";
import { tr } from "@/lib/i18n";

/** Effetti a cui una regola può riferirsi, nell'ordine del server (none escluso). Etichetta via t(`pol.effect.${value}`). */
export const POLICY_EFFECTS: { value: string }[] = [
  { value: "net:public" },
  { value: "net:private" },
  { value: "intrusive" },
  { value: "reads:all-data" },
  { value: "writes:external" },
  { value: "secrets" },
];

/** Origini di un lancio, nell'ordine del server. Etichetta via t(`pol.origin.${value}`). */
export const POLICY_ORIGINS: { value: string }[] = [
  { value: "manuale" },
  { value: "cron" },
  { value: "asset-trigger" },
  { value: "api" },
  { value: "agente" },
];

const effectLabel = (v: string) => tr(`pol.effect.${v}`);
const originLabel = (v: string) => tr(`pol.origin.${v}`);

export type ChipKind = "outcome" | "team" | "except" | "effect" | "origin" | "secret" | "window" | "shared" | "target" | "more";

/** Gli esiti offerti dal form, con le chiavi i18n di etichetta e spiegazione. */
export const RULE_OUTCOMES: { value: RuleOutcome; labelKey: string; helpKey: string }[] = [
  { value: "nega", labelKey: "pol.outcome.nega.label", helpKey: "pol.outcome.nega.help" },
  { value: "approvazione", labelKey: "pol.outcome.approvazione.label", helpKey: "pol.outcome.approvazione.help" },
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
  if (r.outcome === "approvazione") out.push({ kind: "outcome", label: tr("pol.chip.approval"), title: tr("pol.chip.approvalTitle") });
  out.push(
    r.team === "*"
      ? { kind: "team", label: tr("pol.chip.allTeams"), title: tr("pol.chip.allTeamsTitle") }
      : { kind: "team", label: tr("pol.chip.team", { team: r.team }), title: tr("pol.chip.teamTitle", { team: r.team }) },
  );
  if (r.except_teams?.length) out.push({ kind: "except", label: tr("pol.chip.except", { list: r.except_teams.join(", ") }), title: tr("pol.chip.exceptTitle") });
  for (const e of r.effects ?? []) out.push({ kind: "effect", label: e, title: tr("pol.chip.effectTitle", { e, label: effectLabel(e) }) });
  for (const o of r.origins ?? []) out.push({ kind: "origin", label: tr("pol.chip.origin", { label: originLabel(o) }), title: tr("pol.chip.originTitle", { o }) });
  for (const s of r.secrets ?? []) out.push({ kind: "secret", label: s, title: tr("pol.chip.secretTitle", { s }) });
  const windows = r.windows ?? [];
  if (windows.length && r.outside_windows) {
    out.push({ kind: "window", label: tr("pol.chip.outsideWindows", { windows: windows.join("; ") }), title: tr("pol.chip.outsideWindowsTitle") });
  } else {
    for (const w of windows) out.push({ kind: "window", label: w, title: tr("pol.chip.windowTitle", { w }) });
  }
  if (r.include_shared) out.push({ kind: "shared", label: tr("pol.chip.shared"), title: tr("pol.chip.sharedTitle") });
  return out;
}
