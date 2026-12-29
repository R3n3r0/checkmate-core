// Dal config_schema del manifest (JSON Schema ridotto) al form: tipo di campo,
// valori di default, conversione degli input testuali e campi obbligatori.

import type { JSONSchema, JSONSchemaProp, Plugin } from "@/api/types";

export type FieldKind = "boolean" | "enum" | "number" | "integer" | "array" | "plugins" | "textarea" | "string" | "json";

export function fieldKind(p: JSONSchemaProp): FieldKind {
  if (p.type === "boolean") return "boolean";
  // Una lista di ID di plugin si sceglie fra quelli installati: scriverli a
  // mano (con @runtime) è il modo più rapido di sbagliarli.
  if (p.type === "array" && p["x-ui"] === "plugin-multiselect") return "plugins";
  // Un campo con enum ha un insieme chiuso di valori: farlo scrivere a mano
  // significa solo lasciare sbagliare (severità, canale, metodo).
  if (Array.isArray(p.enum) && p.enum.length) return "enum";
  if (p.type === "integer") return "integer";
  if (p.type === "number") return "number";
  if (p.type === "array") return "array";
  if (p.type === "object") return "json";
  // Un <input> mangia le newline: i campi su più righe (un CSV, un corpo JSON)
  // vogliono una textarea.
  if (p.format === "textarea") return "textarea";
  return "string";
}

/** Gli elementi di un array sono numerici? Decide come si interpreta "22, 80". */
export function arrayItemsNumeric(p: JSONSchemaProp): boolean {
  const t = p.items?.type;
  return t === "integer" || t === "number";
}

/**
 * Valori iniziali di un form: i default dichiarati nello schema, sovrascritti
 * da quanto già presente in `current`. Le proprietà senza default e senza
 * valore restano assenti, così la config salvata non si riempie di vuoti.
 */
export function schemaDefaults(schema: JSONSchema | undefined, current: Record<string, unknown> = {}): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, p] of Object.entries(schema?.properties ?? {})) {
    if (p.default !== undefined) out[k] = structuredCloneSafe(p.default);
  }
  for (const [k, v] of Object.entries(current)) {
    if (v !== undefined) out[k] = v;
  }
  return out;
}

function structuredCloneSafe<T>(v: T): T {
  return v !== null && typeof v === "object" ? (JSON.parse(JSON.stringify(v)) as T) : v;
}

/** Testo "a, b, c" → lista; con elementi numerici i valori non validi si scartano. */
export function parseList(text: string, numeric: boolean): (string | number)[] {
  const parts = text
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  // Il tipo degli elementi conta: una lista di email passata da Number
  // diventerebbe una lista di NaN, cioè vuota.
  return numeric ? parts.map(Number).filter((n) => !Number.isNaN(n)) : parts;
}

export function formatList(v: unknown): string {
  return Array.isArray(v) ? v.join(", ") : "";
}

/** Testo di un campo numerico → valore; vuoto vuol dire "non impostato". */
export function parseNumber(text: string, integer: boolean): number | undefined {
  if (text.trim() === "") return undefined;
  const n = Number(text);
  if (Number.isNaN(n)) return undefined;
  return integer ? Math.trunc(n) : n;
}

/** Campi obbligatori senza un valore utilizzabile. */
export function missingRequiredFields(schema: JSONSchema | undefined, value: Record<string, unknown>): string[] {
  return (schema?.required ?? []).filter((k) => {
    const v = value[k];
    return v === undefined || v === null || v === "" || (Array.isArray(v) && v.length === 0);
  });
}

/** Valore enum letto da un <select>: torna al tipo originale (numero o stringa). */
export function coerceEnum(p: JSONSchemaProp, raw: string): string | number | undefined {
  if (raw === "") return undefined;
  const hit = (p.enum ?? []).find((o) => String(o) === raw);
  return hit ?? raw;
}

/**
 * Plugin proposti da un campo plugin-multiselect: quelli delle categorie in
 * x-ui-categories (tutti, se il campo non le indica), mai i nodi built-in
 * come l'agente stesso. Ordinati per ID.
 */
export function pluginChoices(plugins: Plugin[], p: JSONSchemaProp): Plugin[] {
  const cats = p["x-ui-categories"];
  return plugins
    .filter((pl) => pl.runtime !== "builtin")
    .filter((pl) => !cats?.length || cats.includes(pl.manifest.category))
    .sort((a, b) => a.id.localeCompare(b.id));
}

/** Aggiunge o toglie un elemento da una lista, senza doppioni e mantenendo l'ordine. */
export function toggleItem(list: string[], item: string, on: boolean): string[] {
  const rest = list.filter((x) => x !== item);
  return on ? [...rest, item] : rest;
}
