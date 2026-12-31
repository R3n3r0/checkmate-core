import { Ban, Check, Undo2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { useApiMutation } from "@/hooks/api";
import { updateAsset } from "@/api/endpoints";
import type { AssetStatus } from "@/api/types";
import { ASSET_STATUS_KEY, statusRequest, type AssetRow } from "@/lib/assets";
import { tr, useT } from "@/lib/i18n";

/** Conferma o esclude uno scoperto, ripristina un escluso: una PUT con gli altri campi com'erano. */
export function StatusActions({ row }: { row: AssetRow }) {
  const t = useT();
  const set = useApiMutation((status: AssetStatus) => updateAsset(row.id, statusRequest(row, status)), {
    invalidate: ["assets", "findings", "dashboard"],
    success: (a) => tr("ha.statusMsg", { host: a.host, status: tr(ASSET_STATUS_KEY[a.status]).toLowerCase() }),
  });
  if (row.status === "discovered")
    return (
      <>
        <Button variant="ghost" size="icon" className="size-8 text-emerald-500" disabled={set.isPending} onClick={() => set.mutate("confirmed")} aria-label={t("ha.confirmAria", { host: row.host })} title={t("ha.confirmTip")}>
          <Check />
        </Button>
        <Button variant="ghost" size="icon" className="size-8 text-muted-foreground" disabled={set.isPending} onClick={() => set.mutate("excluded")} aria-label={t("ha.excludeAria", { host: row.host })} title={t("ha.excludeTip")}>
          <Ban />
        </Button>
      </>
    );
  if (row.status === "excluded")
    return (
      <Button variant="ghost" size="icon" className="size-8 text-muted-foreground" disabled={set.isPending} onClick={() => set.mutate("confirmed")} aria-label={t("ha.restoreAria", { host: row.host })} title={t("ha.restoreTip")}>
        <Undo2 />
      </Button>
    );
  return null;
}
