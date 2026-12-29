// Finestra "Aggiungi nodo": prima la tipologia, poi il plugin con la sua
// descrizione e le porte. La ricerca in alto pesca fra tutti i plugin. Aperta
// da un collegamento lasciato cadere nel vuoto salta le tipologie e mostra
// solo i plugin che possono ricevere quell'uscita ("Collega a…").

import { useRef } from "react";
import { Dialog, DialogContent } from "@/components/ui/dialog";
import type { Plugin, Port } from "@/api/types";
import { Body } from "./add-node-dialog/Body";
import type { ConnectFrom } from "./add-node-dialog/types";

export type { ConnectFrom } from "./add-node-dialog/types";

export function AddNodeDialog({
  open,
  onOpenChange,
  plugins,
  from,
  onPick,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  plugins: Plugin[];
  from: ConnectFrom | null;
  onPick: (p: Plugin, input?: Port, config?: Record<string, unknown>) => void;
}) {
  const inputRef = useRef<HTMLInputElement>(null);
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        className="flex h-dvh max-h-dvh w-full max-w-none flex-col gap-0 rounded-none p-0 sm:h-[min(680px,88dvh)] sm:max-w-2xl sm:rounded-lg"
        onOpenAutoFocus={(e) => {
          e.preventDefault();
          inputRef.current?.focus();
        }}
      >
        {/* Il corpo si smonta alla chiusura: ogni apertura riparte da capo. */}
        <Body plugins={plugins} from={from} onPick={onPick} inputRef={inputRef} />
      </DialogContent>
    </Dialog>
  );
}
