import { api, ApiError } from "../client";
import { isDemo } from "../mode";
import { normWorkflow } from "../normalize";
import { importWorkflow } from "./playbook";
import { CATALOG_DEMO, CATALOG_DEMO_EXPORTS } from "./catalog-demo";
import type { CatalogEntry, CatalogListResponse, Workflow } from "../types";

/* ---------------- Workflow Hub: catalogo dei playbook ---------------- */

/** I playbook disponibili nell'Hub. In demo arrivano dal fixture. */
export async function listCatalog(): Promise<CatalogEntry[]> {
  if (isDemo()) return CATALOG_DEMO.map((e) => ({ ...e }));
  const r = await api<CatalogListResponse>("/api/catalog");
  return r.entries ?? [];
}

/** Installa un playbook del catalogo: crea il workflow e lo restituisce. */
export async function installFromCatalog(id: string): Promise<Workflow> {
  if (isDemo()) {
    const x = CATALOG_DEMO_EXPORTS[id];
    if (!x) throw new ApiError(404, "Playbook not found");
    return importWorkflow(x);
  }
  return normWorkflow(await api<Workflow>(`/api/catalog/${encodeURIComponent(id)}/install`, { method: "POST" }));
}
