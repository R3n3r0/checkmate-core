// Conferma di eliminazione di un workflow: cancella anche i trigger e lo
// storico delle esecuzioni.

import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import type { WorkflowSummary } from "@/api/types";

export function DeleteDialog({ wf, onClose, onConfirm }: { wf: WorkflowSummary | null; onClose: () => void; onConfirm: () => void }) {
  return (
    <Dialog open={!!wf} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="sm:max-w-sm">
        <DialogHeader>
          <DialogTitle>Eliminare «{wf?.name}»?</DialogTitle>
          <DialogDescription>Vengono eliminati anche i trigger e lo storico delle esecuzioni.</DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button variant="ghost" onClick={onClose}>
            Annulla
          </Button>
          <Button variant="destructive" onClick={onConfirm}>
            Elimina
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
