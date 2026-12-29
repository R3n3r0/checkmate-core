import { api, ApiError, qs } from "../client";
import { isDemo } from "../mode";
import { arr, normWorkflow } from "../normalize";
import { clone, demo, nextId, nowIso, sleep } from "./state";
import { demoMaterialize, demoRevision } from "./workflow-demo";
import type { WorkflowPolicyPreview } from "@/lib/policy";
import type { Workflow, WorkflowDraft, WorkflowSaveRequest, WorkflowSummary } from "../types";

/* ---------------- workflow ---------------- */

export async function listWorkflows(): Promise<WorkflowSummary[]> {
  if (isDemo()) {
    return demo.workflows.map((w) => ({
      id: w.id,
      name: w.name,
      enabled: w.enabled,
      node_count: w.nodes.length,
      param_count: w.params.length,
      created_at: nowIso(),
      updated_at: nowIso(),
    }));
  }
  return arr(await api<WorkflowSummary[]>("/api/workflows"));
}

export async function getWorkflow(id: number): Promise<Workflow> {
  if (isDemo()) {
    const w = demo.workflows.find((x) => x.id === id);
    if (!w) throw new ApiError(404, "Workflow not found");
    return clone(w);
  }
  return normWorkflow(await api<Workflow>(`/api/workflows/${id}`));
}

/**
 * Cosa deciderebbe la policy su ogni nodo se il workflow salvato partisse ora.
 * In demo non ci sono regole: nessun nodo verrebbe fermato.
 */
export async function workflowPolicy(id: number, origine = "manuale", ingaggioId?: number): Promise<WorkflowPolicyPreview> {
  if (isDemo()) return { workflow_id: id, origine, items: [] };
  const r = await api<WorkflowPolicyPreview>(`/api/workflows/${id}/policy${qs({ origine, ingaggio_id: ingaggioId })}`);
  return { ...r, items: arr(r.items) };
}

export async function createWorkflow(req: WorkflowSaveRequest): Promise<Workflow> {
  if (isDemo()) {
    const wf = demoMaterialize(nextId(), req, true);
    demo.workflows.push(wf);
    demoRevision(wf);
    return clone(wf);
  }
  return normWorkflow(await api<Workflow>("/api/workflows", { method: "POST", json: req }));
}

export async function updateWorkflow(id: number, req: WorkflowSaveRequest): Promise<Workflow> {
  if (isDemo()) {
    const i = demo.workflows.findIndex((w) => w.id === id);
    if (i < 0) throw new ApiError(404, "Workflow not found");
    const wf = demoMaterialize(id, req, req.enabled ?? demo.workflows[i].enabled, demo.workflows[i]);
    demo.workflows[i] = wf;
    demoRevision(wf);
    return clone(wf);
  }
  return normWorkflow(await api<Workflow>(`/api/workflows/${id}`, { method: "PUT", json: req }));
}

/**
 * Bozza di workflow da una descrizione (nl-workflow-builder): il server la
 * genera con il modello LLM e la valida, ma non la salva né la esegue.
 */
export async function draftWorkflow(prompt: string): Promise<WorkflowDraft> {
  if (isDemo()) {
    await sleep(600);
    return {
      name: "Bozza demo: porte e notifica",
      nodes: [
        { key: "n1", name: "Scansione porte", plugin_id: "port-scan@subprocess", config: { ports: "top100" }, pos_x: 0, pos_y: 0 },
        { key: "n2", name: "Notifica", plugin_id: "notify@subprocess", config: { channel: "slack", dry_run: true }, pos_x: 400, pos_y: 0 },
      ],
      edges: [{ from_key: "n1", from_port: "findings", to_key: "n2", to_port: "alert" }],
      cron: /ogni|settiman|giorn/i.test(prompt) ? "0 8 * * 1" : "",
      notes: "Modalità demo: la bozza è sempre la stessa. L'host della scansione va indicato nel nodo.",
      valid: true,
      warnings: ["In modalità demo non c'è un modello: la bozza non dipende dalla descrizione."],
      rounds: 1,
      model: "demo",
      endpoint: "",
      format: "json_schema",
    };
  }
  return api<WorkflowDraft>("/api/workflows/draft", { method: "POST", json: { prompt } });
}

/** Abilita o disabilita un workflow: cambia solo il flag, nodi ed edge restano gli stessi. */
export async function setWorkflowEnabled(id: number, enabled: boolean): Promise<Workflow> {
  if (isDemo()) {
    const wf = demo.workflows.find((w) => w.id === id);
    if (!wf) throw new ApiError(404, "Workflow not found");
    wf.enabled = enabled;
    return clone(wf);
  }
  return normWorkflow(await api<Workflow>(`/api/workflows/${id}/enabled`, { method: "PUT", json: { enabled } }));
}

export async function deleteWorkflow(id: number): Promise<void> {
  if (isDemo()) {
    demo.workflows = demo.workflows.filter((w) => w.id !== id);
    demo.triggers = demo.triggers.filter((t) => t.workflow_id !== id);
    return;
  }
  await api<void>(`/api/workflows/${id}`, { method: "DELETE" });
}
