// Catalogo dei plugin per la finestra "Aggiungi nodo": raggruppamento per
// tipologia, ricerca con punteggio, filtro sui plugin collegabili a una porta
// e lista dei plugin usati di recente. Logica pura, senza React.

import type { Plugin, Port } from "@/api/types";
import { compatibleInputs } from "./ports";
import { readStore, writeStore } from "@/lib/storage";

export const OTHER = "altro";

export interface CategoryInfo {
  label: string;
  blurb: string;
  /** Classe Tailwind del colore, la stessa usata sui nodi del canvas. */
  color: string;
  /** Lo stesso colore come valore CSS, per l'SVG della minimappa. */
  fill: string;
}

/** Tipologie note, nell'ordine in cui si mostrano: dalla raccolta all'uscita. */
export const CATEGORIES: Record<string, CategoryInfo> = {
  scan: { label: "Scansione", blurb: "Controlli attivi su host, servizi e web", color: "text-sev-low", fill: "var(--sev-low)" },
  webappscan: { label: "Applicazioni web", blurb: "Analisi mirate di siti e applicazioni web", color: "text-sev-low", fill: "var(--sev-low)" },
  healthcheck: { label: "Verifiche di raggiungibilità", blurb: "Controllano che host e servizi rispondano", color: "text-emerald-500", fill: "oklch(0.696 0.17 162.48)" },
  inventory: { label: "Inventario", blurb: "Importano asset e baseline da cui partire", color: "text-violet-400", fill: "oklch(0.702 0.183 293.541)" },
  diff: { label: "Confronto", blurb: "Confrontano i risultati con un baseline per trovare le novità", color: "text-sev-medium", fill: "var(--sev-medium)" },
  exploit: { label: "Exploit", blurb: "Verificano attivamente se una vulnerabilità è sfruttabile", color: "text-sev-critical", fill: "var(--sev-critical)" },
  transform: { label: "Trasformazioni e analisi", blurb: "Elaborano i dati dei nodi a monte", color: "text-muted-foreground", fill: "var(--muted-foreground)" },
  llm: { label: "Intelligenza artificiale", blurb: "Un modello linguistico analizza i dati e decide cosa fare", color: "text-fuchsia-400", fill: "oklch(0.74 0.238 322.16)" },
  alert: { label: "Notifiche e integrazioni", blurb: "Inviano risultati verso l'esterno", color: "text-sev-high", fill: "var(--sev-high)" },
  [OTHER]: { label: "Altro", blurb: "Plugin di tipologia non riconosciuta", color: "text-muted-foreground", fill: "var(--muted-foreground)" },
};

const ORDER = Object.keys(CATEGORIES);

/** Chiave di tipologia di un plugin: le categorie sconosciute finiscono in "altro". */
export function categoryOf(p: Plugin): string {
  const c = p.manifest?.category ?? "";
  return c && c !== OTHER && CATEGORIES[c] ? c : OTHER;
}

export function categoryInfo(key: string): CategoryInfo {
  return CATEGORIES[key] ?? CATEGORIES[OTHER];
}

export const pluginName = (p: Plugin) => p.manifest?.name || p.name || p.id;

const byName = (a: Plugin, b: Plugin) => pluginName(a).localeCompare(pluginName(b), "it");
const catRank = (p: Plugin) => ORDER.indexOf(categoryOf(p));

export interface CategoryGroup {
  key: string;
  info: CategoryInfo;
  plugins: Plugin[];
}

/** Tipologie presenti fra i plugin installati, nell'ordine di CATEGORIES, plugin per nome. */
export function groupByCategory(plugins: Plugin[]): CategoryGroup[] {
  const by = new Map<string, Plugin[]>();
  for (const p of plugins) {
    const k = categoryOf(p);
    by.set(k, [...(by.get(k) ?? []), p]);
  }
  return ORDER.filter((k) => by.has(k)).map((k) => ({ key: k, info: CATEGORIES[k], plugins: by.get(k)!.sort(byName) }));
}

/**
 * Punteggio di un plugin per la ricerca: ogni parola deve comparire nel nome,
 * nell'ID, nella tipologia o nella descrizione; il nome pesa più dell'ID, che
 * pesa più della descrizione. 0 = escluso.
 */
export function searchScore(p: Plugin, query: string): number {
  const words = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  if (!words.length) return 1;
  const name = pluginName(p).toLowerCase();
  const id = p.id.toLowerCase();
  const cat = `${p.manifest?.category ?? ""} ${categoryInfo(categoryOf(p)).label}`.toLowerCase();
  const desc = (p.manifest?.description ?? "").toLowerCase();
  let total = 0;
  for (const w of words) {
    let s = 0;
    if (name === w) s = 100;
    else if (name.startsWith(w)) s = 80;
    else if (name.split(/[\s\-_.]+/).some((t) => t.startsWith(w))) s = 70;
    else if (name.includes(w)) s = 60;
    else if (id.startsWith(w)) s = 50;
    else if (id.includes(w)) s = 40;
    else if (cat.includes(w)) s = 25;
    else if (desc.includes(w)) s = 15;
    if (!s) return 0;
    total += s;
  }
  return total;
}

/** Plugin che corrispondono alla ricerca, dal più pertinente; a pari merito per tipologia e nome. */
export function searchPlugins(plugins: Plugin[], query: string): Plugin[] {
  return plugins
    .map((p) => ({ p, s: searchScore(p, query) }))
    .filter((x) => x.s > 0)
    .sort((a, b) => b.s - a.s || catRank(a.p) - catRank(b.p) || byName(a.p, b.p))
    .map((x) => x.p);
}

export interface Candidate {
  plugin: Plugin;
  /** Ingresso a cui si collega il nodo nuovo, se aperto da un collegamento. */
  input?: Port;
}

/**
 * Plugin che possono ricevere un'uscita del tipo dato, con il primo ingresso
 * compatibile. Prima chi ha un ingresso proprio di quel tipo, poi chi accetta
 * "any"; dentro ciascun gruppo per tipologia e nome.
 */
export function compatiblePlugins(plugins: Plugin[], outType: string): Candidate[] {
  const out: (Candidate & { exact: boolean })[] = [];
  for (const p of plugins) {
    const ins = compatibleInputs(p.manifest?.inputs, outType);
    if (!ins.length) continue;
    const exact = ins.find((i) => i.type === outType);
    out.push({ plugin: p, input: exact ?? ins[0], exact: !!exact });
  }
  return out
    .sort((a, b) => Number(b.exact) - Number(a.exact) || catRank(a.plugin) - catRank(b.plugin) || byName(a.plugin, b.plugin))
    .map(({ plugin, input }) => ({ plugin, input }));
}

/* ---------------- usati di recente ---------------- */

export const RECENT_KEY = "checkmate.recentPlugins";
export const RECENT_MAX = 6;

/** Legge la lista salvata; qualunque contenuto malformato vale lista vuota. */
export function parseRecent(raw: string): string[] {
  if (!raw) return [];
  try {
    const v: unknown = JSON.parse(raw);
    if (!Array.isArray(v)) return [];
    return [...new Set(v.filter((x): x is string => typeof x === "string" && x !== ""))].slice(0, RECENT_MAX);
  } catch {
    return [];
  }
}

/** Mette in testa il plugin appena usato, senza duplicati, fino a RECENT_MAX. */
export function pushRecent(list: string[], id: string, max = RECENT_MAX): string[] {
  return [id, ...list.filter((x) => x !== id)].slice(0, max);
}

/** I recenti ancora installati, nell'ordine d'uso. */
export function resolveRecent(list: string[], plugins: Plugin[]): Plugin[] {
  const by = new Map(plugins.map((p) => [p.id, p]));
  return list.map((id) => by.get(id)).filter((p): p is Plugin => !!p);
}

export const loadRecent = () => parseRecent(readStore(RECENT_KEY));

export function rememberRecent(id: string): string[] {
  const next = pushRecent(loadRecent(), id);
  writeStore(RECENT_KEY, JSON.stringify(next));
  return next;
}

/** Plugin compilato dentro l'host (es. l'agente LLM). */
export const isBuiltin = (p: Plugin) => p.runtime === "builtin" || p.id.endsWith("@builtin");
