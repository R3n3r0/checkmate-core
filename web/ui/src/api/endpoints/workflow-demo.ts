// Helper demo condivisi dei workflow: materializzazione del grafo salvato e
// registrazione delle versioni. Interno, non ri-esportato dal barrel.

import { clone, demo, nextId, nowIso } from "./state";
import { toExport } from "./playbook";
import type { Workflow, WorkflowSaveRequest } from "../types";

// In demo il grafo salvato viene convertito nella forma di risposta come
// farebbe il database: i nodi rimandati con il loro ID (e lo stesso plugin)
// lo conservano, gli altri ne ricevono uno nuovo.
export function demoMaterialize(id: number, req: WorkflowSaveRequest, enabled: boolean, prev?: Workflow): Workflow {
  const keyToId = new Map<string, number>();
  const old = new Map((prev?.nodes ?? []).map((n) => [n.id, n]));
  const kept = new Set<number>();
  const nodes = req.nodes.map((n) => {
    const reuse = n.id !== undefined && old.get(n.id)?.plugin_id === n.plugin_id && !kept.has(n.id);
    const nid = reuse ? n.id! : nextId();
    kept.add(nid);
    keyToId.set(n.key, nid);
    return { id: nid, name: n.name, plugin_id: n.plugin_id, config: n.config ?? {}, pos_x: n.pos_x, pos_y: n.pos_y };
  });
  const edges = req.edges.map((e) => ({
    id: nextId(),
    from_node_id: keyToId.get(e.from_key) ?? 0,
    from_port: e.from_port,
    to_node_id: keyToId.get(e.to_key) ?? 0,
    to_port: e.to_port,
  }));
  return { id, name: req.name, enabled, params: clone(req.params ?? []), nodes, edges };
}

export function demoRevision(wf: Workflow) {
  const list = (demo.revisions[wf.id] ??= []);
  list.push({ version: (list.at(-1)?.version ?? 0) + 1, created_at: nowIso(), actor: "demo", workflow: toExport(wf) });
}
