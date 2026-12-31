// Conferma di eliminazione di un workflow: cancella anche i trigger e lo
// storico delle esecuzioni.

import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import type { WorkflowSummary } from "@/api/types";
import { useT } from "@/lib/i18n";

export function DeleteDialog({ wf, onClose, onConfirm }: { wf: WorkflowSummary | null; onClose: () => void; onConfirm: () => void }) {
  const t = useT();
  return (
    <Dialog open={!!wf} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="sm:max-w-sm">
        <DialogHeader>
          <DialogTitle>{t("wf.deleteTitle", { name: wf?.name ?? "" })}</DialogTitle>
          <DialogDescription>{t("wf.deleteDesc")}</DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button variant="ghost" onClick={onClose}>
            {t("common.cancel")}
          </Button>
          <Button variant="destructive" onClick={onConfirm}>
            {t("common.delete")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
