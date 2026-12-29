// Conferma di disinstallazione: i workflow che usano il plugin non potranno
// più essere eseguiti finché non viene reinstallato.

import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import type { Plugin } from "@/api/types";

export function UninstallDialog({ plugin, onClose, onConfirm }: { plugin: Plugin | null; onClose: () => void; onConfirm: () => void }) {
  return (
    <Dialog open={!!plugin} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="sm:max-w-sm">
        <DialogHeader>
          <DialogTitle>Disinstallare {plugin?.id}?</DialogTitle>
          <DialogDescription>I workflow che lo usano non potranno più essere eseguiti finché non viene reinstallato.</DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button variant="ghost" onClick={onClose}>
            Annulla
          </Button>
          <Button variant="destructive" onClick={onConfirm}>
            Disinstalla
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
