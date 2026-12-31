// Modalità del controllo dei bersagli per team (passo 6): le modalità con le
// parole della console, le righe della sezione e il nuovo team da aggiungere.

import { TEAM_RE } from "./shared";
import { tr } from "@/lib/i18n";

export type TargetMode = "off" | "registra" | "applica";

/** Una riga di GET /api/admin/policy/modes. */
export interface TeamTargetMode {
  /** "*" (i team senza una modalità propria) o un team. */
  team: string;
  mode: string;
  updated_by?: string;
  updated_at?: string;
}

/** Le modalità nell'ordine del server, con le chiavi i18n delle parole. */
export const TARGET_MODES: { value: TargetMode; labelKey: string; hintKey: string }[] = [
  { value: "off", labelKey: "pol.mode.off.label", hintKey: "pol.mode.off.hint" },
  { value: "registra", labelKey: "pol.mode.registra.label", hintKey: "pol.mode.registra.hint" },
  { value: "applica", labelKey: "pol.mode.applica.label", hintKey: "pol.mode.applica.hint" },
];

export const targetModeLabel = (m: string) => {
  const k = TARGET_MODES.find((x) => x.value === m)?.labelKey;
  return k ? tr(k) : m;
};

/** GET /api/admin/policy/modes. */
export interface TargetModesResponse {
  items: TeamTargetMode[];
  /** Il server accetta "applica"; finché è falso (arriva con netguard) la console non lo offre. */
  applica_disponibile?: boolean;
}

/** Le modalità da offrire: senza applica se il server non l'accetta. */
export const offeredModes = (applica: boolean) => TARGET_MODES.filter((m) => applica || m.value !== "applica");

export interface ModeRow {
  team: string;
  mode: TargetMode;
  /** C'è la riga nel DB; la riga "*" si mostra anche senza, come off. */
  saved: boolean;
  /**
   * Il DB ha un valore che il server non usa così com'è: uno sconosciuto, o
   * "applica" finché non è disponibile. Per il server vale "registra".
   */
  unknown?: string;
  updated_by?: string;
  updated_at?: string;
}

/**
 * Le righe della sezione: "*" per prima (off se non c'è), poi i team in
 * ordine. Un valore sconosciuto, o "applica" senza applica disponibile,
 * vale "registra", come sul server.
 */
export function modeRows(items: TeamTargetMode[] | null | undefined, applica = false): ModeRow[] {
  const row = (m: TeamTargetMode): ModeRow => {
    const usable = offeredModes(applica).some((x) => x.value === m.mode);
    return {
      team: m.team,
      mode: usable ? (m.mode as TargetMode) : "registra",
      saved: true,
      ...(!usable && { unknown: m.mode }),
      updated_by: m.updated_by,
      updated_at: m.updated_at,
    };
  };
  const list = items ?? [];
  const star = list.find((m) => m.team === "*");
  const teams = list
    .filter((m) => m.team !== "*")
    .sort((a, b) => a.team.localeCompare(b.team))
    .map(row);
  return [star ? row(star) : { team: "*", mode: "off", saved: false }, ...teams];
}

/** Il nome del team da aggiungere, normalizzato, o l'errore. */
export function newModeTeam(name: string, rows: Pick<ModeRow, "team">[]): { team: string } | { error: string } {
  const t = name.trim().toLowerCase();
  if (!t) return { error: tr("pol.err.teamName") };
  if (t === "*" || !TEAM_RE.test(t)) return { error: tr("pol.err.teamInvalid") };
  if (rows.some((r) => r.team === t)) return { error: `Il team ${t} ha già una modalità: cambiala nella sua riga.` };
  return { team: t };
}
