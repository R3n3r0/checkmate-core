// Logica pura del dettaglio di un plugin: classificazione dei link della
// scheda Markdown, righe della tabella della config, ricerca per nome.

import type { JSONSchema, Plugin } from "@/api/types";

export type LinkKind =
  | { kind: "external"; href: string }
  /** Link fra schede, es. "tls-check.md": apre il dettaglio di quel plugin. */
  | { kind: "card"; name: string }
  | { kind: "none" };

/**
 * Solo http(s) diventa un link vero (in una scheda nuova); "nome.md" (anche
 * "./nome.md" o "nome.md#sezione") è un link a un'altra scheda; tutto il
 * resto (javascript:, mailto:, percorsi relativi, ancore) resta testo.
 */
export function classifyHref(href: string | undefined | null): LinkKind {
  const h = (href ?? "").trim();
  if (!h) return { kind: "none" };
  if (/^https?:\/\//i.test(h)) {
    try {
      const u = new URL(h);
      if (u.protocol === "http:" || u.protocol === "https:") return { kind: "external", href: u.href };
    } catch {
      return { kind: "none" };
    }
  }
  const m = /^(?:\.\/)?([a-z0-9][a-z0-9_-]*)\.md(?:#.*)?$/i.exec(h);
  if (m) return { kind: "card", name: m[1] };
  return { kind: "none" };
}

export interface SchemaRow {
  name: string;
  title?: string;
  type: string;
  required: boolean;
  /** Default già formattato per la tabella; "" se assente. */
  def: string;
  description?: string;
}

const fmt = (v: unknown): string => (v === undefined ? "" : typeof v === "string" ? v : JSON.stringify(v));

/** Righe della tabella della config: obbligatori prima, poi nell'ordine dello schema. */
export function schemaRows(schema: JSONSchema | undefined): SchemaRow[] {
  const props = schema?.properties ?? {};
  const req = new Set(schema?.required ?? []);
  const rows = Object.entries(props).map(([name, p]) => {
    let type = p.type ?? "—";
    if (p.type === "array" && p.items?.type) type = `${p.items.type}[]`;
    if (p.enum?.length) type = `${type}: ${p.enum.join(" | ")}`;
    const range = p.minimum !== undefined || p.maximum !== undefined ? ` (${p.minimum ?? "…"}–${p.maximum ?? "…"})` : "";
    return { name, title: p.title, type: type + range, required: req.has(name), def: fmt(p.default), description: p.description };
  });
  return [...rows.filter((r) => r.required), ...rows.filter((r) => !r.required)];
}

/** Il plugin installato con quel nome di manifest (il nome della scheda). */
export function findByName(plugins: Plugin[], name: string): Plugin | undefined {
  const n = name.toLowerCase();
  return plugins.find((p) => (p.manifest?.name ?? p.name).toLowerCase() === n);
}

export const prettyJSON = (v: unknown) => JSON.stringify(v ?? {}, null, 2);
