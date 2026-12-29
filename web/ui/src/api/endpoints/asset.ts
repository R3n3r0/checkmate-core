import { api, ApiError, qs } from "../client";
import { isDemo } from "../mode";
import { arr, normPage } from "../normalize";
import * as mock from "../mock";
import { severityRank } from "@/lib/severity";
import { criticalityRank } from "@/lib/assets";
import { clone, demo, nextId, nowIso, sleep } from "./state";
import type { AssetMeta, AssetRequest, Page } from "../types";

/* ---------------- asset (metadati degli host) ---------------- */

// Un server di prima degli stati non manda status: i suoi asset erano tutti inseriti a mano.
const normAsset = (a: AssetMeta): AssetMeta => ({ ...a, tags: arr(a.tags), status: a.status || "confirmed" });

/** In demo open e max_severity si ricalcolano dai finding aperti, come fa il server. */
function demoAsset(a: AssetMeta): AssetMeta {
  const open = mock.MOCK_FINDINGS.filter((f) => f.status === "open" && f.host === a.host);
  const max = open.reduce((m, f) => (severityRank(f.severity) > severityRank(m) ? f.severity : m), "" as AssetMeta["max_severity"]);
  return { ...clone(a), open: open.length, max_severity: max };
}

/**
 * Tutti i metadati degli host (GET /api/assets), dal più critico: si
 * leggono le pagine fino all'ultima, come per l'inventario.
 */
export async function listAssets(): Promise<AssetMeta[]> {
  if (isDemo()) {
    await sleep(100);
    return demo.assets.map(demoAsset).sort((a, b) => criticalityRank(b.criticality) - criticalityRank(a.criticality) || (a.host < b.host ? -1 : 1));
  }
  const size = 500;
  const all: AssetMeta[] = [];
  for (let page = 1; page <= 20; page++) {
    const r = normPage(await api<Page<AssetMeta>>(`/api/assets${qs({ page, size })}`));
    all.push(...r.items.map(normAsset));
    if (r.items.length < size || all.length >= r.total) break;
  }
  return all;
}

export async function createAsset(req: AssetRequest): Promise<AssetMeta> {
  if (isDemo()) {
    if (demo.assets.some((a) => a.host === req.host.trim().toLowerCase())) throw new ApiError(409, "l'host ha già i suoi metadati");
    const row: AssetMeta = { ...req, host: req.host.trim().toLowerCase(), id: nextId(), updated_by: "demo", created_at: nowIso(), updated_at: nowIso(), open: 0, max_severity: "", status: req.status || "confirmed" };
    demo.assets.push(row);
    return demoAsset(row);
  }
  return normAsset(await api<AssetMeta>("/api/assets", { method: "POST", json: req }));
}

export async function updateAsset(id: number, req: AssetRequest): Promise<AssetMeta> {
  if (isDemo()) {
    const i = demo.assets.findIndex((a) => a.id === id);
    if (i < 0) throw new ApiError(404, "asset non trovato");
    demo.assets[i] = { ...demo.assets[i], ...req, host: req.host.trim().toLowerCase(), status: req.status || demo.assets[i].status, updated_by: "demo", updated_at: nowIso() };
    return demoAsset(demo.assets[i]);
  }
  return normAsset(await api<AssetMeta>(`/api/assets/${id}`, { method: "PUT", json: req }));
}

export async function deleteAsset(id: number): Promise<void> {
  if (isDemo()) {
    demo.assets = demo.assets.filter((a) => a.id !== id);
    return;
  }
  await api<void>(`/api/assets/${id}`, { method: "DELETE" });
}
