// Pannello collassabile "Come si usa" in fondo al riepilogo workflow: suggerimenti d'uso dell'editor.

import { ChevronRight } from "lucide-react";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";

export function UsageHints() {
  return (
    <Collapsible className="rounded-md border">
      <CollapsibleTrigger className="group flex w-full items-center gap-1.5 px-2 py-1.5 text-left font-medium hover:bg-accent focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none">
        <ChevronRight className="size-3.5 text-muted-foreground transition-transform group-data-[state=open]:rotate-90" />
        Come si usa
      </CollapsibleTrigger>
      <CollapsibleContent>
        <ul className="list-disc space-y-1 px-2 pt-1 pb-2 pl-6 text-muted-foreground">
          <li>Seleziona un nodo per configurarlo.</li>
          <li>
            Aggiungi un nodo con <b>+ Aggiungi nodo</b> o il tasto <kbd className="rounded border px-1">A</kbd>: scegli la tipologia, poi il plugin.
          </li>
          <li>Collega un'uscita (destra) a un ingresso (sinistra) dello stesso tipo; <code>any</code> va bene con tutto.</li>
          <li>Lascia cadere un collegamento nel vuoto per scegliere cosa metterci dopo.</li>
          <li>
            <kbd className="rounded border px-1">Canc</kbd> o <kbd className="rounded border px-1">⌫</kbd> elimina nodi e collegamenti selezionati.
          </li>
        </ul>
      </CollapsibleContent>
    </Collapsible>
  );
}
