// Regole di collegamento fra porte: le stesse del backend (services/flow
// validateGraph), così il canvas rifiuta subito ciò che il salvataggio
// rifiuterebbe.

import type { Port } from "@/api/types";

export const TYPE_ANY = "any";

/**
 * Bersagli non ancora filtrati dallo scope (internet-search-discovery): si
 * collegano solo a un'altra porta "unscoped", mai a una "any"
 * (plugincontract.TypeUnscoped).
 */
export const TYPE_UNSCOPED = "unscoped";

/**
 * Una porta "any" è compatibile con qualunque tipo tranne "unscoped";
 * altrimenti i tipi devono coincidere (plugincontract.PortTypesCompatible).
 */
export function isCompatible(outType: string | undefined, inType: string | undefined): boolean {
  if (!outType || !inType) return false;
  if (outType === TYPE_UNSCOPED || inType === TYPE_UNSCOPED) return outType === inType;
  return outType === inType || outType === TYPE_ANY || inType === TYPE_ANY;
}

export interface LinkLike {
  source: string;
  target: string;
  sourceHandle?: string | null;
  targetHandle?: string | null;
}

export interface NodePorts {
  id: string;
  inputs: Port[];
  outputs: Port[];
}

export type LinkCheck = { ok: true } | { ok: false; reason: string };

/** C'è un cammino da `from` a `to` seguendo gli archi? */
export function reaches(from: string, to: string, edges: LinkLike[]): boolean {
  const next = new Map<string, string[]>();
  for (const e of edges) next.set(e.source, [...(next.get(e.source) ?? []), e.target]);
  const seen = new Set<string>();
  const stack = [from];
  while (stack.length) {
    const n = stack.pop()!;
    if (n === to) return true;
    if (seen.has(n)) continue;
    seen.add(n);
    stack.push(...(next.get(n) ?? []));
  }
  return false;
}

/**
 * Verifica un nuovo collegamento: tipi compatibili, ingresso libero (un
 * ingresso riceve da un solo edge), niente anelli (l'engine esegue un DAG).
 */
export function checkLink(link: LinkLike, nodes: NodePorts[], edges: LinkLike[]): LinkCheck {
  if (link.source === link.target) return { ok: false, reason: "Un nodo non può collegarsi a sé stesso." };
  const src = nodes.find((n) => n.id === link.source);
  const dst = nodes.find((n) => n.id === link.target);
  if (!src || !dst) return { ok: false, reason: "Nodo inesistente." };
  const out = src.outputs.find((p) => p.name === link.sourceHandle);
  const inp = dst.inputs.find((p) => p.name === link.targetHandle);
  if (!out || !inp) return { ok: false, reason: "Porta inesistente." };
  if (!isCompatible(out.type, inp.type)) return { ok: false, reason: `Tipi incompatibili: ${out.type} → ${inp.type}` };
  if (edges.some((e) => e.target === link.target && e.targetHandle === link.targetHandle)) {
    return { ok: false, reason: `L'ingresso ${inp.name} è già collegato.` };
  }
  if (reaches(link.target, link.source, edges)) return { ok: false, reason: "Il collegamento creerebbe un ciclo." };
  return { ok: true };
}

/** Ingressi obbligatori rimasti scollegati: il backend rifiuta il flow. */
export function missingRequired(node: NodePorts, edges: LinkLike[]): string[] {
  return node.inputs
    .filter((p) => p.required && !edges.some((e) => e.target === node.id && e.targetHandle === p.name))
    .map((p) => p.name);
}

/** Ingressi di un plugin che possono ricevere un'uscita del tipo dato. */
export function compatibleInputs(inputs: Port[] | undefined, outType: string): Port[] {
  return (inputs ?? []).filter((p) => isCompatible(outType, p.type));
}
