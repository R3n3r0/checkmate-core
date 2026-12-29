// Disposizione del canvas: quando i nodi si sovrappongono (un workflow
// creato dall'API senza posizioni li ha tutti a 0,0) e il nodo virtuale
// "Parametri", la sorgente dei valori {{params.x}} che i nodi usano nella
// config. Il nodo Parametri e i suoi archi esistono solo nella vista: non
// stanno nello stato del canvas e quindi non arrivano mai al salvataggio.

import type { WorkflowParam } from "@/api/types";
import { paramRefs } from "@/lib/params";
import { layeredLayout } from "./graph";

/** ID del nodo virtuale dei parametri sul canvas. */
export const PARAMS_NODE_ID = "__params";
/** Maniglia d'ingresso nascosta di un nodo che riceve valori dai parametri. */
export const PARAMS_HANDLE = "__params";

// Misure di un nodo plugin (w-72) prima che React Flow lo misuri.
export const NODE_W = 288;
export const NODE_H = 120;

export interface Box {
  id: string;
  x: number;
  y: number;
  w?: number;
  h?: number;
}

/** Due nodi qualunque si sovrappongono? Con meno di due nodi, no. */
export function overlapping(boxes: Box[]): boolean {
  for (let i = 0; i < boxes.length; i++) {
    const a = boxes[i];
    for (let j = i + 1; j < boxes.length; j++) {
      const b = boxes[j];
      const aw = a.w ?? NODE_W;
      const ah = a.h ?? NODE_H;
      const bw = b.w ?? NODE_W;
      const bh = b.h ?? NODE_H;
      if (a.x < b.x + bw && b.x < a.x + aw && a.y < b.y + bh && b.y < a.y + ah) return true;
    }
  }
  return false;
}

/** Collegamento virtuale: il nodo target usa {{params.param}} nella config. */
export interface ParamLink {
  param: string;
  target: string;
}

/** Quali nodi usano quali parametri dichiarati, nell'ordine dei parametri. */
export function paramLinks(defs: WorkflowParam[], nodes: { id: string; config: unknown }[]): ParamLink[] {
  const out: ParamLink[] = [];
  const refs = new Map(nodes.map((n) => [n.id, paramRefs(n.config)]));
  for (const d of defs) for (const n of nodes) if (refs.get(n.id)?.includes(d.name)) out.push({ param: d.name, target: n.id });
  return out;
}

/** ID dell'arco virtuale fra il nodo Parametri e un nodo. */
export const paramEdgeId = (l: ParamLink) => `${PARAMS_NODE_ID}:${l.param}:${l.target}`;

/**
 * Posizioni a livelli per i nodi del canvas e, se ci sono collegamenti ai
 * parametri, per il nodo Parametri, che finisce nella prima colonna. ids
 * dà l'ordine di partenza dentro le colonne.
 */
export function layoutFlow(
  ids: string[],
  edges: [string, string][],
  links: ParamLink[],
  heights: Map<string, number>,
): Map<string, { x: number; y: number }> {
  const withParams = links.length > 0;
  const all = withParams ? [PARAMS_NODE_ID, ...ids] : ids;
  const es: [string, string][] = [...edges, ...links.map((l) => [PARAMS_NODE_ID, l.target] as [string, string])];
  return layeredLayout(all, es, { colWidth: 400, gap: 48, heights });
}

/** Dove mettere il nodo Parametri se le posizioni dei nodi sono già buone: a sinistra di tutti. */
export function paramsNodeSpot(boxes: Box[]): { x: number; y: number } {
  if (!boxes.length) return { x: 40, y: 40 };
  const minX = Math.min(...boxes.map((b) => b.x));
  const minY = Math.min(...boxes.map((b) => b.y));
  return { x: minX - 400, y: minY };
}
