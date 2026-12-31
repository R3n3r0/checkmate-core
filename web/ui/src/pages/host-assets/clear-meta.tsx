import { useState } from "react";
import { Trash2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { useApiMutation } from "@/hooks/api";
import { deleteAsset } from "@/api/endpoints";
import type { AssetRow } from "@/lib/assets";
import { tr, useT } from "@/lib/i18n";

export function ClearMeta({ row }: { row: AssetRow }) {
  const t = useT();
  const [open, setOpen] = useState(false);
  const del = useApiMutation((id: number) => deleteAsset(id), { invalidate: ["assets", "findings", "dashboard"], success: tr("ha.metaCleared", { host: row.host }) });
  return (
    <>
      <Button variant="ghost" size="icon" className="size-8 text-muted-foreground hover:text-sev-critical" onClick={() => setOpen(true)} aria-label={t("ha.clearMetaAria")}>
        <Trash2 />
      </Button>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="sm:max-w-sm">
          <DialogHeader>
            <DialogTitle>{t("ha.clearMetaTitle", { host: row.host })}</DialogTitle>
            <DialogDescription>{t("ha.clearMetaDesc")}</DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button variant="ghost" onClick={() => setOpen(false)}>
              {t("common.cancel")}
            </Button>
            <Button
              variant="destructive"
              disabled={del.isPending}
              onClick={() => {
                del.mutate(row.id);
                setOpen(false);
              }}
            >
              {t("ha.clear")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}
