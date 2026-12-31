// Descrizione di un trigger in una riga: i valori dei parametri e, per un
// trigger sugli asset, quali asset sceglie e dove va il loro host.

import type { Trigger, TriggerAssets } from "@/api/types";
import { CRITICALITY_KEY, isCriticality } from "@/lib/assets";
import { formatParams } from "@/lib/params";
import { tr } from "@/lib/i18n";

/** Il selettore: «asset confermati con tag dmz, criticità ≥ Alta → host». */
export function assetsSelectorText(a: TriggerAssets): string {
  const cond = [a.tag ? tr("trg.tag", { tag: a.tag }) : "", isCriticality(a.criticality) ? tr("trg.critAtLeast", { label: tr(CRITICALITY_KEY[a.criticality]) }) : ""].filter(Boolean);
  return `${tr("trg.confirmedAssets")}${cond.length ? `${tr("trg.with")}${cond.join(", ")}` : ""} → ${a.param}`;
}

/** Tutto ciò che il trigger aggiunge all'espressione cron; "" se nulla. */
export function triggerDetail(t: Pick<Trigger, "params" | "assets">): string {
  return [t.assets ? assetsSelectorText(t.assets) : "", formatParams(t.params)].filter(Boolean).join(" · ");
}
