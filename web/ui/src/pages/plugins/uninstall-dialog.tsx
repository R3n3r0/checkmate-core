// Conferma di disinstallazione: i workflow che usano il plugin non potranno
// più essere eseguiti finché non viene reinstallato.

import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import type { Plugin } from "@/api/types";
import { useT } from "@/lib/i18n";

export function UninstallDialog({ plugin, onClose, onConfirm }: { plugin: Plugin | null; onClose: () => void; onConfirm: () => void }) {
  const t = useT();
  return (
    <Dialog open={!!plugin} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="sm:max-w-sm">
        <DialogHeader>
          <DialogTitle>{t("pl.uninstallTitle", { id: plugin?.id ?? "" })}</DialogTitle>
          <DialogDescription>{t("pl.uninstallDesc")}</DialogDescription>
        </DialogHeader>
        <DialogFooter>
          <Button variant="ghost" onClick={onClose}>
            {t("common.cancel")}
          </Button>
          <Button variant="destructive" onClick={onConfirm}>
            {t("pl.uninstall")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
