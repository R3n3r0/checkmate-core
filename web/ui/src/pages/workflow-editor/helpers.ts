// Costanti e funzioni pure dell'editor dei workflow, condivise fra il
// componente e i suoi sotto-pannelli co-locati.

import { MarkerType } from "@xyflow/react";
import type { Edge, Node } from "@xyflow/react";
import { readStore } from "@/lib/storage";
import { categoryInfo } from "@/features/flow/catalog";
import type { PluginNode } from "@/features/flow/convert";
import type { ParamsNode } from "@/features/flow/ParamsNodeView";
import { PluginNodeView } from "@/features/flow/PluginNodeView";
import { ParamsNodeView } from "@/features/flow/ParamsNodeView";
import type { Port } from "@/api/types";

export const nodeTypes = { plugin: PluginNodeView, params: ParamsNodeView };

/** Un nodo sul canvas: un plugin, o il nodo virtuale dei parametri. */
export type FlowNode = PluginNode | ParamsNode;

export const GRID: [number, number] = [20, 20];

export const AGENT_ID = "agent@builtin";

let seq = 0;
export const newKey = () => `k${Date.now().toString(36)}${(seq++).toString(36)}`;

/* ---------------- minimappa ---------------- */

export const MINIMAP_KEY = "checkmate.minimap";

/** Minimappa visibile? La scelta resta nel browser; senza, nascosta sugli schermi piccoli. */
export function initialMinimap(): boolean {
  const v = readStore(MINIMAP_KEY);
  if (v === "on") return true;
  if (v === "off") return false;
  try {
    return window.matchMedia("(min-width: 1280px)").matches;
  } catch {
    return false;
  }
}

export const minimapColor = (n: Node) => (n.type === "params" ? "var(--primary)" : categoryInfo((n.data as PluginNode["data"]).category).fill);
export const minimapStroke = (n: Node) => {
  const st = (n.data as PluginNode["data"]).run?.status;
  return st === "FAILED" ? "var(--sev-critical)" : st === "SUCCESS" ? "oklch(0.696 0.17 162.48)" : "transparent";
};

/** Freccia di fine arco, così la direzione del flusso si vede sempre, non solo dopo un run. */
const arrow = (color: string) => ({ type: MarkerType.ArrowClosed, width: 15, height: 15, color });

/** Stile degli archi: findings nel colore d'accento, il resto neutro; l'ultimo run li accende o li spegne. */
export function edgeStyle(isFindings: boolean, outcome: "carried" | "skipped" | null): Pick<Edge, "animated" | "style" | "markerEnd"> {
  const base = isFindings ? "var(--primary)" : "var(--muted-foreground)";
  if (outcome === "carried") return { animated: true, style: { stroke: base, strokeWidth: 2.2, opacity: 1 }, markerEnd: arrow(base) };
  if (outcome === "skipped") return { animated: false, style: { stroke: "var(--muted-foreground)", strokeWidth: 1.4, strokeDasharray: "4 4", opacity: 0.35 }, markerEnd: arrow("var(--muted-foreground)") };
  return { animated: false, style: { stroke: base, strokeWidth: 1.8, opacity: isFindings ? 0.8 : 0.7 }, markerEnd: arrow(base) };
}

/** Uscita da cui è partito un collegamento lasciato cadere nel vuoto. */
export interface Pending {
  nodeId: string;
  port: Port;
  at: { x: number; y: number };
}

/** Il tasto premuto arriva mentre si scrive in un campo? Allora non è una scorciatoia. */
export function typing(t: EventTarget | null): boolean {
  const el = t as HTMLElement | null;
  if (!el?.tagName) return false;
  return el.isContentEditable || ["INPUT", "TEXTAREA", "SELECT"].includes(el.tagName) || !!el.closest("[role=dialog],[role=menu],[role=listbox]");
}
