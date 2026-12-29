// Conversione fra la forma dell'API (WorkflowResponse / WorkflowSaveRequest)
// e i nodi/edge di React Flow.
//
// Gli edge della richiesta referenziano i nodi per chiave lato client (key),
// quelli della risposta per ID del database. Sul canvas l'ID di un nodo è la
// sua chiave: "n<ID>" per i nodi caricati dal server, "k…" per quelli nuovi;
// le maniglie (handle) si chiamano come le porte. Al salvataggio i nodi già
// salvati portano anche il loro ID, così il server li aggiorna sul posto e
// storico e finding restano legati a loro.

import type { Edge, Node } from "@xyflow/react";
import type { NodeRun, Plugin, Port, Workflow, WorkflowSaveRequest } from "@/api/types";
import { arr } from "@/api/normalize";
import type { NodePolicyPreview } from "@/lib/policy";

export interface NodeRunState {
  status: NodeRun["status"];
  /** Tutti i giri del nodo: più di uno se sta dentro un ciclo. */
  giri: NodeRun[];
  error?: string;
  /** Tutti i giri vengono dal run ripreso: il nodo non è stato rieseguito. */
  reused?: boolean;
}

export interface PluginNodeData extends Record<string, unknown> {
  name: string;
  pluginId: string;
  category: string;
  config: Record<string, unknown>;
  inputs: Port[];
  outputs: Port[];
  collects: boolean;
  /** Il plugin non è (più) installato: il nodo resta, ma va sistemato. */
  missingPlugin?: boolean;
  // Stato derivato, calcolato dall'editor a ogni render e mai salvato.
  run?: NodeRunState;
  missing?: string[];
  /** Riassunto su una riga della config (vedi nodeview.configSummary). */
  summary?: { text: string; missing: string[] };
  /** Ingressi che hanno un collegamento. */
  connectedIn?: string[];
  /** Uscite che hanno un collegamento: in evidenza sul nodo, le altre attenuate. */
  connectedOut?: string[];
  /** Parametri del workflow usati nella config: il nodo li riceve dal nodo Parametri. */
  paramRefs?: string[];
  /** Né collegamenti in ingresso né parametri: il nodo usa solo la sua config. */
  noInput?: boolean;
  /** La policy lo fermerebbe se il workflow salvato partisse ora, o lo fermerebbe in "applica" (solo_registra) (GET /api/workflows/:id/policy). */
  policy?: Pick<NodePolicyPreview, "esito" | "regola" | "motivo" | "solo_registra">;
}

export type PluginNode = Node<PluginNodeData, "plugin">;

export function nodeDataFromPlugin(p: Plugin | undefined, pluginId: string, name: string, config: Record<string, unknown>): PluginNodeData {
  const m = p?.manifest;
  return {
    name,
    pluginId,
    category: m?.category ?? "",
    config,
    inputs: (m?.inputs ?? []).map((i) => ({ name: i.name, type: i.type, required: !!i.required, description: i.description })),
    outputs: (m?.outputs ?? []).map((o) => ({ name: o.name, type: o.type, description: o.description })),
    collects: !!m?.collects,
    missingPlugin: !p,
  };
}

const keyOf = (id: number) => `n${id}`;

/** ID del database di un nodo del canvas, se viene dal server ("n<ID>"). */
export function savedIdOf(key: string): number | undefined {
  const m = /^n(\d+)$/.exec(key);
  if (!m) return undefined;
  const id = Number(m[1]);
  return Number.isSafeInteger(id) && id > 0 ? id : undefined;
}

/** Workflow dell'API → nodi ed edge del canvas. */
export function workflowToFlow(wf: Workflow, plugins: Plugin[]): { nodes: PluginNode[]; edges: Edge[] } {
  // nodes ed edges possono arrivare null (slice nil in Go): niente crash.
  const wfNodes = arr(wf.nodes);
  const byId = new Map(arr(plugins).map((p) => [p.id, p]));
  const known = new Set(wfNodes.map((n) => n.id));
  const nodes: PluginNode[] = wfNodes.map((n) => ({
    id: keyOf(n.id),
    type: "plugin",
    position: { x: n.pos_x || 0, y: n.pos_y || 0 },
    data: nodeDataFromPlugin(byId.get(n.plugin_id), n.plugin_id, n.name, n.config && typeof n.config === "object" ? n.config : {}),
  }));
  const edges: Edge[] = arr(wf.edges)
    .filter((e) => known.has(e.from_node_id) && known.has(e.to_node_id))
    .map((e) => ({
      id: `e${e.id}`,
      source: keyOf(e.from_node_id),
      sourceHandle: e.from_port,
      target: keyOf(e.to_node_id),
      targetHandle: e.to_port,
    }));
  return { nodes, edges };
}

/** Canvas → corpo di POST/PUT /api/workflows. Le posizioni sono intere (PosX/PosY int). */
export function flowToRequest(name: string, nodes: PluginNode[], edges: Edge[], enabled?: boolean): WorkflowSaveRequest {
  const ids = new Set(nodes.map((n) => n.id));
  const req: WorkflowSaveRequest = {
    name,
    nodes: nodes.map((n) => {
      const id = savedIdOf(n.id);
      return {
        ...(id !== undefined ? { id } : {}),
        key: n.id,
        name: n.data.name,
        plugin_id: n.data.pluginId,
        config: n.data.config ?? {},
        pos_x: Math.round(n.position.x),
        pos_y: Math.round(n.position.y),
      };
    }),
    edges: edges
      .filter((e) => ids.has(e.source) && ids.has(e.target) && e.sourceHandle && e.targetHandle)
      .map((e) => ({
        from_key: e.source,
        from_port: e.sourceHandle!,
        to_key: e.target,
        to_port: e.targetHandle!,
      })),
  };
  if (enabled !== undefined) req.enabled = enabled;
  return req;
}

/**
 * Dopo un salvataggio il server risponde con i nodi nello stesso ordine di
 * quelli inviati (con l'ID conservato o nuovo): si ricava la corrispondenza
 * ID del database → chiave del canvas, che serve per attribuire i node_runs
 * ai nodi.
 */
export function mapSavedIds(sent: PluginNode[], saved: Workflow): Map<number, string> {
  const m = new Map<number, string>();
  arr(saved.nodes).forEach((n, i) => {
    const local = sent[i];
    if (local && local.data.pluginId === n.plugin_id) m.set(n.id, local.id);
  });
  return m;
}

/**
 * Raggruppa i node_runs per nodo del canvas. Un nodo dentro un ciclo viene
 * eseguito più volte: si tengono tutti i giri, e lo stato del nodo è il
 * peggiore (FAILED vince, poi WAITING, SKIPPED solo se tutti i giri sono
 * stati saltati).
 */
export function groupNodeRuns(runs: NodeRun[], idToKey: Map<number, string>): Map<string, NodeRunState> {
  const out = new Map<string, NodeRunState>();
  for (const nr of arr(runs)) {
    const k = idToKey.get(nr.node_id);
    if (!k) continue;
    const acc = out.get(k) ?? { status: nr.status, giri: [] };
    acc.giri.push(nr);
    acc.status = acc.giri.some((g) => g.status === "FAILED")
      ? "FAILED"
      : acc.giri.some((g) => g.status === "WAITING")
        ? "WAITING"
        : acc.giri.every((g) => g.status === "SKIPPED")
          ? "SKIPPED"
          : "SUCCESS";
    acc.error = nr.error || acc.error;
    acc.reused = acc.giri.every((g) => g.reused);
    out.set(k, acc);
  }
  return out;
}
