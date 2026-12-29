// Porte di un nodo del canvas: etichette leggibili, ingressi da tenere in
// vista e posizione del tratto verticale degli archi a gradini.

import type { Port } from "@/api/types";
import { isCompatible } from "../ports";

/* ---------------- porte ---------------- */

/**
 * Etichetta leggibile di una porta: "findings_b" → "findings (2)" quando nella
 * stessa lista c'è "findings"; gli underscore diventano spazi. Il nome vero
 * resta nel tooltip.
 */
export function portLabel(name: string, siblings: Port[] = []): string {
  const m = /^(.+)_([b-z])$/.exec(name);
  if (m && siblings.some((p) => p.name === m[1])) {
    return `${m[1].replace(/_/g, " ")} (${m[2].charCodeAt(0) - 96})`;
  }
  return name.replace(/_/g, " ");
}

export interface VisibleInputs {
  shown: Port[];
  /** Ingressi nascosti: facoltativi, scollegati e non il primo del loro tipo. */
  hidden: Port[];
}

/**
 * Ingressi da mostrare su un nodo. Restano sempre in vista quelli obbligatori,
 * quelli collegati e il primo di ogni tipo; gli altri facoltativi scollegati
 * si raccolgono in "+ N ingressi". Mentre si trascina un collegamento da
 * un'uscita (`dragType`), ricompaiono tutti quelli compatibili.
 */
export function visibleInputs(inputs: Port[], connected: ReadonlySet<string>, opts: { expanded?: boolean; dragType?: string | null } = {}): VisibleInputs {
  if (opts.expanded) return { shown: inputs, hidden: [] };
  const seenType = new Set<string>();
  const shown: Port[] = [];
  const hidden: Port[] = [];
  for (const p of inputs) {
    const first = !seenType.has(p.type);
    seenType.add(p.type);
    const keep = p.required || connected.has(p.name) || first || (!!opts.dragType && isCompatible(opts.dragType, p.type));
    (keep ? shown : hidden).push(p);
  }
  return { shown, hidden };
}

/**
 * Dove gira il tratto verticale degli archi a gradini (0 = all'uscita,
 * 1 = all'ingresso): gli archi che entrano nello stesso nodo si distribuiscono
 * fra 0,3 e 0,7 nell'ordine dei suoi ingressi, così non si sovrappongono in
 * un unico tronco. Un arco solo resta a metà.
 */
export function stepPositions(
  edges: { id: string; target: string; targetHandle?: string | null }[],
  inputsOf: (target: string) => string[],
): Map<string, number> {
  const by = new Map<string, typeof edges>();
  for (const e of edges) by.set(e.target, [...(by.get(e.target) ?? []), e]);
  const out = new Map<string, number>();
  for (const [target, es] of by) {
    const order = inputsOf(target);
    const rank = (h?: string | null) => {
      const i = order.indexOf(h ?? "");
      return i < 0 ? order.length : i;
    };
    const sorted = [...es].sort((a, b) => rank(a.targetHandle) - rank(b.targetHandle));
    sorted.forEach((e, i) => out.set(e.id, sorted.length === 1 ? 0.5 : 0.3 + (0.4 * i) / (sorted.length - 1)));
  }
  return out;
}
