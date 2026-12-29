/* ---------- asset (metadati degli host) ---------- */

import type { Criticality, Severity } from "./common";

/**
 * Stato di un asset nell'inventario: confermato (l'unico su cui girano i
 * trigger sugli asset), scoperto da un run e da confermare, escluso.
 */
export type AssetStatus = "confirmed" | "discovered" | "excluded";

/** Una riga di GET /api/assets. */
export interface AssetMeta {
  id: number;
  host: string;
  owner: string;
  tags: string[];
  criticality: Criticality | "";
  notes: string;
  /** Team che vede e gestisce l'asset; "" o assente: comune. */
  team?: string;
  updated_by: string;
  created_at: string;
  updated_at: string;
  /** Finding aperti dell'host e loro gravità massima ("" se nessuno). */
  open: number;
  max_severity: Severity | "";
  /** Assente con un server di prima degli stati: vale confirmed (vedi normAsset). */
  status: AssetStatus;
  /** Chi l'ha trovato la prima volta, per un host scoperto. */
  source?: string;
  first_seen?: string;
  last_seen?: string;
}

/** Body di POST e PUT /api/assets: la PUT sostituisce tutti i campi tranne status, che vuoto resta com'è. */
export interface AssetRequest {
  host: string;
  owner: string;
  tags: string[];
  criticality: Criticality | "";
  notes: string;
  status?: AssetStatus;
  /** Assente: alla creazione il team di default, alla modifica invariato. */
  team?: string;
}
