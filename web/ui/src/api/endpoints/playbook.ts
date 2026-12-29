import { api, ApiError } from "../client";
import { isDemo } from "../mode";
import { normExport, normRevision, normRevisions, normWorkflow } from "../normalize";
import { clone, demo } from "./state";
import { createWorkflow, updateWorkflow } from "./workflow";
import { WORKFLOW_EXPORT_FORMAT } from "../types";
import type { Workflow, WorkflowExport, WorkflowRevision, WorkflowRevisionDetail } from "../types";

/* ---------------- playbook: export, import, versioni ---------------- */

/** Il workflow nella forma esportata: chiavi al posto degli ID. */
export function toExport(wf: Workflow): WorkflowExport {
  const key = (id: number) => `n${id}`;
  return {
    format: WORKFLOW_EXPORT_FORMAT,
    name: wf.name,
    params: clone(wf.params),
    nodes: wf.nodes.map((n) => ({ key: key(n.id), name: n.name, plugin_id: n.plugin_id, config: clone(n.config ?? {}), pos_x: n.pos_x, pos_y: n.pos_y })),
    edges: wf.edges.map((e) => ({ from_key: key(e.from_node_id), from_port: e.from_port, to_key: key(e.to_node_id), to_port: e.to_port })),
  };
}

/** Il workflow salvato come playbook JSON, da scaricare o da importare altrove. */
export async function exportWorkflow(id: number): Promise<WorkflowExport> {
  if (isDemo()) {
    const w = demo.workflows.find((x) => x.id === id);
    if (!w) throw new ApiError(404, "Workflow not found");
    return toExport(w);
  }
  return normExport(await api<WorkflowExport>(`/api/workflows/${id}/export`));
}

/** Crea un workflow da un playbook esportato. 400 con il motivo se non è valido. */
export async function importWorkflow(x: WorkflowExport): Promise<Workflow> {
  if (isDemo()) {
    if (x?.format !== WORKFLOW_EXPORT_FORMAT) throw new ApiError(400, `formato non supportato: serve "${WORKFLOW_EXPORT_FORMAT}"`);
    return createWorkflow({ name: x.name, params: x.params, nodes: x.nodes, edges: x.edges });
  }
  return normWorkflow(await api<Workflow>("/api/workflows/import", { method: "POST", json: x }));
}

/** Versioni salvate del workflow, dalla più recente. */
export async function listRevisions(id: number): Promise<WorkflowRevision[]> {
  if (isDemo()) {
    return [...(demo.revisions[id] ?? [])].reverse().map((r) => ({ version: r.version, created_at: r.created_at, actor: r.actor, name: r.workflow.name, node_count: r.workflow.nodes.length }));
  }
  return normRevisions(await api<WorkflowRevision[]>(`/api/workflows/${id}/revisions`));
}

export async function getRevision(id: number, version: number): Promise<WorkflowRevisionDetail> {
  if (isDemo()) {
    const r = demo.revisions[id]?.find((x) => x.version === version);
    if (!r) throw new ApiError(404, "versione non trovata");
    return clone(r);
  }
  return normRevision(await api<WorkflowRevisionDetail>(`/api/workflows/${id}/revisions/${version}`));
}

/** Riporta il workflow a una versione: il server ne crea una nuova uguale a quella. */
export async function restoreRevision(id: number, version: number): Promise<Workflow> {
  if (isDemo()) {
    const r = await getRevision(id, version);
    const i = demo.workflows.findIndex((w) => w.id === id);
    if (i < 0) throw new ApiError(404, "Workflow not found");
    return updateWorkflow(id, { name: r.workflow.name, enabled: demo.workflows[i].enabled, params: r.workflow.params, nodes: r.workflow.nodes, edges: r.workflow.edges });
  }
  return normWorkflow(await api<Workflow>(`/api/workflows/${id}/revisions/${version}/restore`, { method: "POST" }));
}
