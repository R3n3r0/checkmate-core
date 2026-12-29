// Sezione "Parametri" del riepilogo workflow: elenco dei parametri o invito a crearne.

import { SlidersHorizontal } from "lucide-react";
import { Button } from "@/components/ui/button";
import { placeholder, valueText } from "@/lib/params";
import type { WorkflowParam } from "@/api/types";
import { Section } from "./section";

export function ParamsSection({ params, readOnly, onEditParams }: { params: WorkflowParam[]; readOnly?: string; onEditParams: () => void }) {
  return (
    <Section
      title="Parametri"
      action={
        <Button variant="ghost" size="sm" className="h-6 px-1.5 text-[11px]" onClick={onEditParams}>
          <SlidersHorizontal className="size-3" /> {readOnly ? "Vedi" : "Modifica"}
        </Button>
      }
    >
      {!params.length ? (
        <p className="text-muted-foreground">
          Nessuno: il flow gira sempre sugli stessi bersagli. Con dei parametri lo stesso flow serve per più bersagli, che si scelgono a ogni run o nel trigger.
        </p>
      ) : (
        <ul className="space-y-1">
          {params.map((p) => (
            <li key={p.name} className="flex items-baseline gap-2">
              <code className="shrink-0">{placeholder(p.name)}</code>
              <span className="min-w-0 flex-1 truncate text-muted-foreground" title={p.description}>
                {p.title || (p.type === "list" ? "lista" : "testo")}
                {p.required && " · obbligatorio"}
                {p.target && " · bersaglio"}
                {valueText(p.default) && ` · default ${valueText(p.default).replace(/\n/g, ",")}`}
              </span>
            </li>
          ))}
        </ul>
      )}
    </Section>
  );
}
