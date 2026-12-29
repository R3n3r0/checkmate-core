// Il render "graph" di un plugin: nodi e archi, oppure le relazioni della
// porta convenzionale "relations" (docs/plugin-dev/03-findings.md). Qui solo
// la lettura tollerante e il layout, senza React Flow: il render arriva da un
// plugin che può non essere fidato, e va ridotto a dati puliti e limitati.

import { layeredLayout } from "@/features/flow/graph";

/** Tetti del grafo disegnato: gli stessi di findingkit.RenderGrafo. */
export const MAX_NODES = 500;
export const MAX_EDGES = 2000;
const MAX_LABEL = 120;

export interface GraphNode {
  id: string;
  label: string;
  kind?: string;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  type?: string;
}

export interface ResultGraphData {
  nodes: GraphNode[];
  edges: GraphEdge[];
  /** Vero se il plugin o la console hanno tagliato nodi o archi. */
  truncated: boolean;
}

function str(v: unknown): string | undefined {
  return typeof v === "string" && v.trim() !== "" ? v.trim() : undefined;
}

function clip(s: string): string {
  // I caratteri di controllo non devono arrivare al DOM come testo strano.
  const clean = Array.from(s, (c) => (c.charCodeAt(0) < 32 || c.charCodeAt(0) === 127 ? " " : c)).join("");
  return clean.length > MAX_LABEL ? clean.slice(0, MAX_LABEL - 1) + "…" : clean;
}

/** Un'impronta lunga si legge meglio accorciata, se manca un'etichetta. */
function shortId(id: string): string {
  return /^[0-9a-f]{32}$/.test(id) ? id.slice(0, 8) + "…" : id;
}

/**
 * Legge il render di un nodo con UI "graph". Accetta
 * `{nodes: [{id, label, kind}], edges: [{source, target, type}]}` o
 * `{relations: [{src, dst, type, src_label, dst_label, src_kind, dst_kind}]}`.
 * Ritorna null se non c'è nulla da disegnare: la console ripiega sul JSON.
 */
export function graphFromRender(render: unknown): ResultGraphData | null {
  if (render == null || typeof render !== "object" || Array.isArray(render)) return null;
  const r = render as Record<string, unknown>;
  const nodes = new Map<string, GraphNode>();
  const edges: GraphEdge[] = [];
  const seen = new Set<string>();
  let truncated = r.truncated === true;

  const addNode = (id: string, label?: string, kind?: string): boolean => {
    const cur = nodes.get(id);
    if (cur) {
      if (cur.label === shortId(id) && label) cur.label = clip(label);
      if (!cur.kind && kind) cur.kind = clip(kind);
      return true;
    }
    if (nodes.size >= MAX_NODES) {
      truncated = true;
      return false;
    }
    nodes.set(id, { id, label: label ? clip(label) : shortId(id), kind: kind ? clip(kind) : undefined });
    return true;
  };
  const addEdge = (source: string, target: string, type?: string) => {
    const key = `${source}\u0000${type ?? ""}\u0000${target}`;
    if (seen.has(key)) return;
    if (edges.length >= MAX_EDGES) {
      truncated = true;
      return;
    }
    seen.add(key);
    edges.push({ id: `e${edges.length}`, source, target, type: type ? clip(type) : undefined });
  };

  if (Array.isArray(r.nodes)) {
    for (const n of r.nodes) {
      if (n == null || typeof n !== "object") continue;
      const o = n as Record<string, unknown>;
      const id = str(o.id);
      if (id) addNode(id, str(o.label), str(o.kind));
    }
    for (const e of Array.isArray(r.edges) ? r.edges : []) {
      if (e == null || typeof e !== "object") continue;
      const o = e as Record<string, unknown>;
      const s = str(o.source);
      const t = str(o.target);
      // Un arco verso un nodo che non c'è (tagliato o mai dichiarato) non si disegna.
      if (s && t && nodes.has(s) && nodes.has(t)) addEdge(s, t, str(o.type));
    }
  } else if (Array.isArray(r.relations)) {
    for (const rel of r.relations) {
      if (rel == null || typeof rel !== "object") continue;
      const o = rel as Record<string, unknown>;
      const s = str(o.src);
      const t = str(o.dst);
      if (!s || !t) continue;
      if (addNode(s, str(o.src_label), str(o.src_kind)) && addNode(t, str(o.dst_label), str(o.dst_kind))) {
        addEdge(s, t, str(o.type));
      }
    }
  } else {
    return null;
  }
  if (!nodes.size) return null;
  return { nodes: [...nodes.values()], edges, truncated };
}

/** Posizioni a livelli, da sinistra a destra, come il layout dei flow. */
export function layoutGraph(g: ResultGraphData): Map<string, { x: number; y: number }> {
  return layeredLayout(
    g.nodes.map((n) => n.id),
    g.edges.map((e) => [e.source, e.target] as [string, string]),
    { colWidth: 240, rowHeight: 40, gap: 18 },
  );
}

/** Classi del nodo per tipo: pochi colori, gli stessi in tema chiaro e scuro. */
export function kindTone(kind?: string): string {
  switch (kind) {
    case "asset":
    case "host":
      return "border-sky-500/60 bg-sky-500/10";
    case "service":
    case "endpoint":
    case "operation":
      return "border-emerald-500/60 bg-emerald-500/10";
    case "workload":
    case "image":
    case "node":
      return "border-violet-500/60 bg-violet-500/10";
    case "identity":
    case "role":
      return "border-amber-500/60 bg-amber-500/10";
    case "finding":
    case "vulnerability":
      return "border-red-500/60 bg-red-500/10";
    default:
      return "border-border bg-card";
  }
}
