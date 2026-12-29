import { useState } from "react";
import { Trash2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { useApiMutation } from "@/hooks/api";
import { deleteAsset } from "@/api/endpoints";
import type { AssetRow } from "@/lib/assets";

export function ClearMeta({ row }: { row: AssetRow }) {
  const [open, setOpen] = useState(false);
  const del = useApiMutation((id: number) => deleteAsset(id), { invalidate: ["assets", "findings", "dashboard"], success: `Metadati di ${row.host} cancellati` });
  return (
    <>
      <Button variant="ghost" size="icon" className="size-8 text-muted-foreground hover:text-sev-critical" onClick={() => setOpen(true)} aria-label="Cancella i metadati">
        <Trash2 />
      </Button>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent className="sm:max-w-sm">
          <DialogHeader>
            <DialogTitle>Cancellare i metadati di {row.host}?</DialogTitle>
            <DialogDescription>Proprietario, tag, criticità e note spariscono; i finding dell'host restano.</DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button variant="ghost" onClick={() => setOpen(false)}>
              Annulla
            </Button>
            <Button
              variant="destructive"
              disabled={del.isPending}
              onClick={() => {
                del.mutate(row.id);
                setOpen(false);
              }}
            >
              Cancella
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}
