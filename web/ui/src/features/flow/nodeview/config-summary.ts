// Riassunto della config di un nodo: che cosa mostra di sé, ricavato dai dati
// senza React.

import type { JSONSchema } from "@/api/types";
import { missingRequiredFields } from "@/features/schema/schema";

/* ---------------- riassunto della config ---------------- */

/** Campi che dicono "su cosa lavora" il nodo, dal più significativo. */
export const SUMMARY_FIELDS = [
  "url",
  "urls",
  "host",
  "hosts",
  "target",
  "targets",
  "domain",
  "domains",
  "ip",
  "cidr",
  "ports",
  "port",
  "channel",
  "to",
  "recipients",
  "repo",
  "project",
  "query",
  "path",
  "file",
];

const MAX_TEXT = 140;

export interface ConfigSummary {
  /** Testo su una riga; vuoto se non c'è nulla di significativo da dire. */
  text: string;
  /** Campi obbligatori (schema.required) senza valore: il nodo non è configurato. */
  missing: string[];
}

function formatValue(v: unknown): string | null {
  if (v === undefined || v === null || typeof v === "boolean") return null;
  if (typeof v === "string") return v.trim() || null;
  if (typeof v === "number") return Number.isFinite(v) ? String(v) : null;
  if (Array.isArray(v)) {
    const parts = v.map(formatValue).filter((x): x is string => !!x);
    return parts.length ? parts.join(", ") : null;
  }
  return null;
}

const sameValue = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

/**
 * Riassunto su una riga della config di un nodo: prima i campi che indicano
 * il bersaglio (url, host, target, domain, ports, channel…), fino a due;
 * se mancano, i primi uno o due valori impostati diversi dal default dello
 * schema, con il loro titolo. Valori booleani e oggetti non si riassumono.
 */
export function configSummary(config: Record<string, unknown> | undefined, schema: JSONSchema | undefined): ConfigSummary {
  const cfg = config ?? {};
  const missing = missingRequiredFields(schema, cfg);
  const props = schema?.properties ?? {};

  const main: string[] = [];
  for (const k of SUMMARY_FIELDS) {
    if (main.length >= 2) break;
    const v = formatValue(cfg[k]);
    if (v) main.push(v);
  }

  let parts = main;
  if (!parts.length) {
    const keys = [...Object.keys(props), ...Object.keys(cfg).filter((k) => !(k in props))];
    const extra: string[] = [];
    for (const k of keys) {
      if (extra.length >= 2) break;
      const raw = cfg[k];
      if (props[k]?.default !== undefined && sameValue(raw, props[k].default)) continue;
      const v = formatValue(raw);
      if (v) extra.push(`${props[k]?.title ?? k}: ${v}`);
    }
    parts = extra;
  }

  let text = parts.join(" · ");
  if (text.length > MAX_TEXT) text = `${text.slice(0, MAX_TEXT - 1)}…`;
  return { text, missing };
}
