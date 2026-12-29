// Dettaglio di un plugin: intestazione, porte, esempi d'uso (con la config
// applicabile), tabella della config e scheda Markdown completa. Si apre
// dalla finestra "Aggiungi nodo", dalla pagina Plugin e dall'ispettore.

import { Sheet, SheetContent } from "@/components/ui/sheet";
import type { Plugin } from "@/api/types";
import { Body } from "./plugin-detail/Body";

export function PluginDetail({
  pluginId,
  plugins,
  onClose,
  onUseExample,
  useLabel = "Usa questa configurazione",
  onClosed,
}: {
  pluginId: string | null;
  plugins: Plugin[];
  onClose: () => void;
  /** Se c'è, ogni esempio con una config ha il pulsante per applicarla. */
  onUseExample?: (p: Plugin, config: Record<string, unknown>) => void;
  useLabel?: string;
  /** Dopo la chiusura, al posto del ritorno del focus di Radix (es. su un campo). */
  onClosed?: () => void;
}) {
  return (
    <Sheet open={!!pluginId} onOpenChange={(o) => !o && onClose()}>
      <SheetContent
        side="right"
        className="w-full gap-0 p-0 sm:max-w-2xl"
        onCloseAutoFocus={(e) => {
          if (!onClosed) return;
          e.preventDefault();
          onClosed();
        }}
      >
        {/* Il corpo riparte da capo per ogni plugin aperto da fuori. */}
        {pluginId && <Body key={pluginId} startId={pluginId} plugins={plugins} onUseExample={onUseExample} useLabel={useLabel} />}
      </SheetContent>
    </Sheet>
  );
}
