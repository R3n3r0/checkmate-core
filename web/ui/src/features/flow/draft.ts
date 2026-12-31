// Bozza di nl-workflow-builder → nodi ed edge del canvas.
//
// Le chiavi dei nodi della bozza le sceglie il modello ("n1", "n2"…): sul
// canvas "n<numero>" vuol dire «nodo già salvato con quell'ID» (vedi
// convert.savedIdOf), e il salvataggio proverebbe ad aggiornare nodi di un
// altro workflow. Ogni nodo riceve quindi una chiave nuova, e gli edge
// seguono la corrispondenza.

import type { Edge } from "@xyflow/react";
import type { Plugin, WorkflowDraft } from "@/api/types";
import { arr } from "@/api/normalize";
import { nodeDataFromPlugin, type PluginNode } from "./convert";
import { tr } from "@/lib/i18n";

/** Lunghezze accettate dal server (nlbuilder.MaxRichiesta). */
export const MIN_PROMPT = 10;
export const MAX_PROMPT = 4000;

/** Problema della descrizione prima di mandarla, o null. */
export function promptProblem(p: string): string | null {
  const n = [...p.trim()].length;
  if (n === 0) return tr("draft.describeWhat");
  if (n < MIN_PROMPT) return tr("draft.tooShort");
  if (n > MAX_PROMPT) return tr("draft.tooLong", { max: MAX_PROMPT, n });
  return null;
}

export function draftToFlow(draft: WorkflowDraft, plugins: Plugin[], newKey: () => string): { nodes: PluginNode[]; edges: Edge[] } {
  const byId = new Map(arr(plugins).map((p) => [p.id, p]));
  const keys = new Map<string, string>();
  const nodes: PluginNode[] = arr(draft.nodes).map((n) => {
    const key = newKey();
    keys.set(n.key, key);
    const config = n.config && typeof n.config === "object" && !Array.isArray(n.config) ? structuredClone(n.config) : {};
    return {
      id: key,
      type: "plugin",
      position: { x: Number.isFinite(n.pos_x) ? n.pos_x : 0, y: Number.isFinite(n.pos_y) ? n.pos_y : 0 },
      data: nodeDataFromPlugin(byId.get(n.plugin_id), n.plugin_id, n.name || n.plugin_id, config),
    };
  });
  const edges: Edge[] = [];
  for (const e of arr(draft.edges)) {
    const source = keys.get(e.from_key);
    const target = keys.get(e.to_key);
    if (!source || !target || !e.from_port || !e.to_port) continue;
    edges.push({ id: `e${newKey()}`, source, sourceHandle: e.from_port, target, targetHandle: e.to_port });
  }
  return { nodes, edges };
}

/** Riassunto di una riga per ogni nodo della bozza: "nome (plugin)". */
export function draftNodeLines(draft: WorkflowDraft, plugins: Plugin[]): string[] {
  const names = new Map(arr(plugins).map((p) => [p.id, p.name]));
  return arr(draft.nodes).map((n) => `${n.name || n.plugin_id} · ${names.get(n.plugin_id) ?? n.plugin_id}`);
}

/** Collegamenti della bozza in forma leggibile: "Nodo A.porta → Nodo B.porta". */
export function draftEdgeLines(draft: WorkflowDraft): string[] {
  const names = new Map(arr(draft.nodes).map((n) => [n.key, n.name || n.plugin_id]));
  return arr(draft.edges).map((e) => `${names.get(e.from_key) ?? e.from_key}.${e.from_port} → ${names.get(e.to_key) ?? e.to_key}.${e.to_port}`);
}
