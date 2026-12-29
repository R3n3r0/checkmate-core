import { api, ApiError } from "../client";
import { isDemo } from "../mode";
import { arr } from "../normalize";
import { demo, nextId, nowIso } from "./state";
import { resolveParams } from "@/lib/params";
import type { Trigger, TriggerRequest } from "../types";

/* ---------------- trigger ---------------- */

export async function listTriggers(workflowId: number): Promise<Trigger[]> {
  if (isDemo()) return demo.triggers.filter((t) => t.workflow_id === workflowId);
  return arr(await api<Trigger[]>(`/api/workflows/${workflowId}/triggers`));
}

/** Crea un trigger: un'espressione cron, o il body con i valori dei parametri e il selettore degli asset. */
export async function createTrigger(workflowId: number, req: string | TriggerRequest): Promise<Trigger> {
  const body: TriggerRequest = typeof req === "string" ? { cron_expr: req } : req;
  if (isDemo()) {
    const wf = demo.workflows.find((w) => w.id === workflowId);
    if (wf) {
      const given = { ...body.params, ...(body.assets ? { [body.assets.param]: "asset.example" } : {}) };
      const r = resolveParams(wf.params, given);
      if (r.error) throw new ApiError(400, r.error);
    }
    const t: Trigger = { id: nextId(), workflow_id: workflowId, type: "cron", cron_expr: body.cron_expr, enabled: true, params: body.params, assets: body.assets, created_at: nowIso() };
    demo.triggers.push(t);
    return t;
  }
  return api<Trigger>(`/api/workflows/${workflowId}/triggers`, { method: "POST", json: body });
}

export async function deleteTrigger(id: number): Promise<void> {
  if (isDemo()) {
    demo.triggers = demo.triggers.filter((t) => t.id !== id);
    return;
  }
  await api<void>(`/api/triggers/${id}`, { method: "DELETE" });
}
