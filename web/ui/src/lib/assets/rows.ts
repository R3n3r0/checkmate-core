// La vista della pagina Asset: unisce gli host con finding aperti a quelli che
// hanno solo i metadati, li ordina come la dashboard, li filtra con le regole
// del server e prepara il body della PUT che cambia solo lo stato.

import type { AssetMeta, AssetRequest, AssetStatus, Criticality, HostSummary, Severity } from "@/api/types";
import { severityRank } from "@/lib/severity";
import { criticalityRank } from "./criticality";
import { NO_VALUE } from "./metadata";

/** Una riga della pagina Asset: un host con i suoi finding aperti e i suoi metadati. */
export interface AssetRow {
  host: string;
  /** ID dei metadati, 0 se l'host non ne ha ancora. */
  id: number;
  owner: string;
  tags: string[];
  criticality: Criticality | "";
  notes: string;
  /** Team dell'asset; "" comune (o host senza metadati). */
  team: string;
  updated_by: string;
  updated_at: string;
  open: number;
  max_severity: Severity | "";
  by_severity: Partial<Record<Severity, number>>;
  /** Stato nell'inventario; "" per un host con finding ma senza riga negli asset. */
  status: AssetStatus | "";
  source: string;
  last_seen: string;
}

/**
 * Unisce gli host con finding aperti (GET /api/findings/hosts) ai metadati
 * (GET /api/assets): un host compare una volta sola, anche se ha solo i
 * metadati o solo i finding. Il gruppo dei finding senza host non è un
 * host e resta fuori. L'ordine è quello della dashboard: prima la
 * criticità, poi la gravità massima, poi il numero di finding, poi il nome.
 */
export function mergeAssetRows(hosts: HostSummary[], assets: AssetMeta[]): AssetRow[] {
  const rows = new Map<string, AssetRow>();
  for (const a of assets) {
    rows.set(a.host, {
      host: a.host,
      id: a.id,
      owner: a.owner,
      tags: a.tags ?? [],
      criticality: a.criticality,
      notes: a.notes,
      team: a.team ?? "",
      updated_by: a.updated_by,
      updated_at: a.updated_at,
      open: a.open,
      max_severity: a.open > 0 ? a.max_severity : "",
      by_severity: {},
      status: a.status || "confirmed",
      source: a.source ?? "",
      last_seen: a.last_seen ?? "",
    });
  }
  for (const h of hosts) {
    if (!h.host) continue;
    const prev = rows.get(h.host);
    rows.set(h.host, {
      host: h.host,
      id: prev?.id ?? h.asset_id ?? 0,
      owner: prev?.owner ?? h.owner ?? "",
      tags: prev?.tags ?? h.tags ?? [],
      criticality: prev?.criticality ?? h.criticality ?? "",
      notes: prev?.notes ?? "",
      team: prev?.team ?? "",
      updated_by: prev?.updated_by ?? "",
      updated_at: prev?.updated_at ?? "",
      open: h.open,
      max_severity: h.max_severity,
      by_severity: h.by_severity,
      status: prev?.status ?? "",
      source: prev?.source ?? "",
      last_seen: prev?.last_seen ?? "",
    });
  }
  return [...rows.values()].sort(compareAssetRows);
}

export function compareAssetRows(a: Pick<AssetRow, "criticality" | "max_severity" | "open" | "host">, b: typeof a): number {
  return (
    criticalityRank(b.criticality) - criticalityRank(a.criticality) ||
    severityRank(b.max_severity) - severityRank(a.max_severity) ||
    b.open - a.open ||
    (a.host < b.host ? -1 : a.host > b.host ? 1 : 0)
  );
}

/** Filtri della pagina Asset; vuoto non filtra, NO_VALUE seleziona chi non ha il campo. */
export interface AssetRowFilter {
  search?: string;
  tag?: string;
  owner?: string;
  criticality?: string;
  /** Stato esatto; NO_VALUE gli host fuori dall'inventario (solo finding). */
  status?: string;
}

/** Applica i filtri della pagina Asset, con le regole del server (criticità minima). */
export function filterAssetRows(rows: AssetRow[], f: AssetRowFilter): AssetRow[] {
  const q = (f.search ?? "").trim().toLowerCase();
  return rows.filter((r) => {
    if (q && !`${r.host} ${r.owner} ${r.notes}`.toLowerCase().includes(q)) return false;
    if (f.tag && !r.tags.includes(f.tag)) return false;
    if (f.owner === NO_VALUE ? r.owner !== "" : f.owner && r.owner !== f.owner) return false;
    if (f.criticality === NO_VALUE ? r.criticality !== "" : f.criticality && criticalityRank(r.criticality) < criticalityRank(f.criticality)) return false;
    if (f.status === NO_VALUE ? r.status !== "" : f.status && r.status !== f.status) return false;
    return true;
  });
}

/** Tag e proprietari presenti, in ordine alfabetico: le voci dei filtri. */
export function assetFacets(items: { owner?: string; tags?: string[] }[]): { tags: string[]; owners: string[] } {
  const tags = new Set<string>();
  const owners = new Set<string>();
  for (const i of items) {
    for (const t of i.tags ?? []) tags.add(t);
    if (i.owner) owners.add(i.owner);
  }
  const sort = (s: Set<string>) => [...s].sort((a, b) => a.localeCompare(b, "it"));
  return { tags: sort(tags), owners: sort(owners) };
}

/** Quanti host scoperti aspettano una decisione. */
export const countDiscovered = (rows: Pick<AssetRow, "status">[]): number => rows.filter((r) => r.status === "discovered").length;

/**
 * Il body della PUT che cambia solo lo stato: la PUT sostituisce tutti i
 * campi, quindi gli altri si rimandano come sono.
 */
export function statusRequest(r: Pick<AssetRow, "host" | "owner" | "tags" | "criticality" | "notes">, status: AssetStatus): AssetRequest {
  return { host: r.host, owner: r.owner, tags: r.tags, criticality: r.criticality, notes: r.notes, status };
}
