// Stati di un asset nell'inventario: ordine, etichette e guardia di tipo.

import type { AssetStatus } from "@/api/types";

/** Stati di un asset nell'inventario, nell'ordine in cui si mostrano. */
export const ASSET_STATUSES: AssetStatus[] = ["discovered", "confirmed", "excluded"];

/** Chiavi i18n degli stati di asset: usa t(ASSET_STATUS_KEY[s]). */
export const ASSET_STATUS_KEY: Record<AssetStatus, string> = {
  confirmed: "asset.status.confirmed",
  discovered: "asset.status.discovered",
  excluded: "asset.status.excluded",
};

export function isAssetStatus(s: unknown): s is AssetStatus {
  return typeof s === "string" && (ASSET_STATUSES as string[]).includes(s);
}
