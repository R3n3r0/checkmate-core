// Parametri dei workflow: le regole che la console applica prima di mandare
// definizioni e valori (le stesse di services/flow/parametri.go, così
// l'errore si vede subito) e la loro forma nei moduli, dove una lista è un
// testo con un valore per riga.

import type { ParamValues, WorkflowParam } from "@/api/types";

// Limiti di services/flow/parametri.go.
export const MAX_PARAMS = 20;
export const MAX_VALUE_BYTES = 2048;
export const MAX_LIST_ITEMS = 1000;

const NAME = /^[a-z][a-z0-9_]{0,39}$/;

/** Il segnaposto da scrivere nella config di un nodo. */
export const placeholder = (name: string): string => `{{params.${name}}}`;

/** Nomi dei parametri usati in una config (anche annidata), senza doppioni. */
export function paramRefs(config: unknown): string[] {
  const text = typeof config === "string" ? config : JSON.stringify(config ?? {});
  const out: string[] = [];
  for (const m of text.matchAll(/\{\{\s*params\.([A-Za-z0-9_]+)\s*\}\}/g)) if (!out.includes(m[1])) out.push(m[1]);
  return out;
}

/** Perché le definizioni non vanno salvate; undefined se vanno bene. */
export function paramDefsError(defs: WorkflowParam[]): string | undefined {
  if (defs.length > MAX_PARAMS) return `Al massimo ${MAX_PARAMS} parametri`;
  const seen = new Set<string>();
  for (const [i, d] of defs.entries()) {
    if (!NAME.test(d.name)) return `Parametro ${i + 1}: il nome va in minuscolo, con cifre e _, a partire da una lettera (al massimo 40)`;
    if (seen.has(d.name)) return `Parametro "${d.name}" ripetuto`;
    seen.add(d.name);
  }
  return undefined;
}

/**
 * Perché le config dei nodi non vanno salvate con questi parametri: un
 * segnaposto senza nome o un parametro non dichiarato. undefined se vanno
 * bene.
 */
export function paramRefsError(defs: WorkflowParam[], configs: unknown[]): string | undefined {
  if (configs.some((c) => /\{\{\s*params\.\s*\}\}/.test(JSON.stringify(c ?? {})))) return "Un nodo ha un segnaposto senza nome: scrivi {{params.<nome>}}";
  const missing = undeclaredRefs(defs, configs);
  if (missing.length) return `I nodi usano ${missing.map(placeholder).join(", ")}, che non è fra i parametri del workflow`;
  return undefined;
}

/** Parametri che i nodi usano ma il workflow non dichiara: il server rifiuterebbe il salvataggio. */
export function undeclaredRefs(defs: WorkflowParam[], configs: unknown[]): string[] {
  const declared = new Set(defs.map((d) => d.name));
  const out: string[] = [];
  for (const c of configs) for (const r of paramRefs(c)) if (!declared.has(r) && !out.includes(r)) out.push(r);
  return out;
}

/** Una lista scritta in un campo di testo: un valore per riga (o separati da virgole), senza vuoti né doppioni. */
export function splitList(text: string): string[] {
  const out: string[] = [];
  for (const raw of text.split(/[\n,]/)) {
    const v = raw.trim();
    if (v && !out.includes(v)) out.push(v);
  }
  return out;
}

/** Valore di un parametro come testo del modulo. */
export function valueText(v: string | string[] | undefined): string {
  if (v === undefined || v === null) return "";
  return Array.isArray(v) ? v.join("\n") : String(v);
}

/** Il modulo di un run o di un trigger, precompilato con initial o con i default. */
export function paramForm(defs: WorkflowParam[], initial?: ParamValues): Record<string, string> {
  const out: Record<string, string> = {};
  for (const d of defs) out[d.name] = valueText(initial?.[d.name] ?? (initial ? undefined : d.default));
  return out;
}

/**
 * Legge il modulo: i valori non vuoti, nella forma del tipo (lista per
 * list), e i problemi da mostrare. skip sono i parametri che il modulo non
 * chiede (quello che riceve l'host di un asset). withDefaults dice se un
 * obbligatorio vuoto è coperto dal default (vero per un trigger, che i
 * default li prende al momento del run).
 */
export function readParamForm(
  defs: WorkflowParam[],
  form: Record<string, string>,
  opts: { skip?: string[]; withDefaults?: boolean } = {},
): { values: ParamValues; errors: Record<string, string> } {
  const values: ParamValues = {};
  const errors: Record<string, string> = {};
  for (const d of defs) {
    if (opts.skip?.includes(d.name)) continue;
    const raw = form[d.name] ?? "";
    if (d.type === "list") {
      const list = splitList(raw);
      if (list.length > MAX_LIST_ITEMS) errors[d.name] = `Al massimo ${MAX_LIST_ITEMS} valori`;
      else if (list.some((v) => new TextEncoder().encode(v).length > MAX_VALUE_BYTES)) errors[d.name] = `Un valore supera ${MAX_VALUE_BYTES} byte`;
      if (list.length) values[d.name] = list;
    } else {
      const v = raw.trim();
      if (new TextEncoder().encode(v).length > MAX_VALUE_BYTES) errors[d.name] = `Testo oltre ${MAX_VALUE_BYTES} byte`;
      if (v) values[d.name] = v;
    }
    const hasDefault = d.default !== undefined && valueText(d.default) !== "";
    if (d.required && values[d.name] === undefined && !(opts.withDefaults && hasDefault)) errors[d.name] = "Obbligatorio";
  }
  return { values, errors };
}

/** I valori in una riga: domain=chess-set.eu · ports=80,443. */
export function formatParams(v: ParamValues | null | undefined): string {
  if (!v) return "";
  return Object.keys(v)
    .sort()
    .map((k) => `${k}=${Array.isArray(v[k]) ? (v[k] as string[]).join(",") : v[k]}`)
    .join(" · ");
}

/** Un parametro nuovo con un nome libero (param1, param2…). */
export function newParam(defs: WorkflowParam[]): WorkflowParam {
  let i = defs.length + 1;
  while (defs.some((d) => d.name === `param${i}`)) i++;
  return { name: `param${i}`, type: "string" };
}

/**
 * I valori come li completa il server (default, obbligatori, nomi
 * sconosciuti): per la modalità demo. Ritorna il messaggio d'errore del
 * server, o i valori.
 */
export function resolveParams(defs: WorkflowParam[], given: ParamValues | undefined): { values?: ParamValues; error?: string } {
  for (const k of Object.keys(given ?? {})) if (!defs.some((d) => d.name === k)) return { error: `il workflow non ha il parametro "${k}"` };
  const values: ParamValues = {};
  for (const d of defs) {
    const v = given?.[d.name] ?? d.default;
    const empty = v === undefined || (Array.isArray(v) ? v.length === 0 : String(v).trim() === "");
    if (empty) {
      if (d.required) return { error: `manca il parametro obbligatorio "${d.name}"` };
      continue;
    }
    values[d.name] = v!;
  }
  return { values };
}
