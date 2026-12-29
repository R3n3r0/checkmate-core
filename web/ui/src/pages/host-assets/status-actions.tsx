import { Ban, Check, Undo2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { useApiMutation } from "@/hooks/api";
import { updateAsset } from "@/api/endpoints";
import type { AssetStatus } from "@/api/types";
import { ASSET_STATUS_LABEL, statusRequest, type AssetRow } from "@/lib/assets";

/** Conferma o esclude uno scoperto, ripristina un escluso: una PUT con gli altri campi com'erano. */
export function StatusActions({ row }: { row: AssetRow }) {
  const set = useApiMutation((status: AssetStatus) => updateAsset(row.id, statusRequest(row, status)), {
    invalidate: ["assets", "findings", "dashboard"],
    success: (a) => `${a.host}: ${ASSET_STATUS_LABEL[a.status].toLowerCase()}`,
  });
  if (row.status === "discovered")
    return (
      <>
        <Button variant="ghost" size="icon" className="size-8 text-emerald-500" disabled={set.isPending} onClick={() => set.mutate("confirmed")} aria-label={`Conferma ${row.host}`} title="Conferma: è nostro, entra nei trigger sugli asset">
          <Check />
        </Button>
        <Button variant="ghost" size="icon" className="size-8 text-muted-foreground" disabled={set.isPending} onClick={() => set.mutate("excluded")} aria-label={`Escludi ${row.host}`} title="Escludi: non è nostro o non va scansionato">
          <Ban />
        </Button>
      </>
    );
  if (row.status === "excluded")
    return (
      <Button variant="ghost" size="icon" className="size-8 text-muted-foreground" disabled={set.isPending} onClick={() => set.mutate("confirmed")} aria-label={`Riporta ${row.host} nell'inventario`} title="Riporta nell'inventario (confermato)">
        <Undo2 />
      </Button>
    );
  return null;
}
