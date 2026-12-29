// Stati di un asset nell'inventario: ordine, etichette e guardia di tipo.

import type { AssetStatus } from "@/api/types";

/** Stati di un asset nell'inventario, nell'ordine in cui si mostrano. */
export const ASSET_STATUSES: AssetStatus[] = ["discovered", "confirmed", "excluded"];

export const ASSET_STATUS_LABEL: Record<AssetStatus, string> = {
  confirmed: "Confermato",
  discovered: "Scoperto",
  excluded: "Escluso",
};

export function isAssetStatus(s: unknown): s is AssetStatus {
  return typeof s === "string" && (ASSET_STATUSES as string[]).includes(s);
}
