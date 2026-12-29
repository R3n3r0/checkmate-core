// Un singolo campo del form: gestisce il riferimento a un parametro del
// workflow, il caso booleano e il caso generale con etichetta e controllo.

import type { JSONSchemaProp } from "@/api/types";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Switch } from "@/components/ui/switch";
import { fieldKind } from "@/features/schema/schema";
import { FieldLabel, Hint } from "./field-label";
import { FieldControl } from "./field-control";

/** Un segnaposto intero di un parametro del workflow, anche ancora senza nome. */
const PARAM_REF = /^\{\{\s*params\.[A-Za-z0-9_]*\s*\}\}$/;

export function SchemaField({
  id,
  name,
  p,
  required,
  raw,
  set,
}: {
  id: string;
  name: string;
  p: JSONSchemaProp;
  required: boolean;
  raw: unknown;
  set: (v: unknown) => void;
}) {
  const kind = fieldKind(p);
  const cur = raw ?? p.default;
  // Un campo che non è un testo può prendere il valore da un parametro
  // del workflow: lì vale solo il segnaposto intero, scritto a mano.
  const textual = kind === "string" || kind === "textarea";
  const ref = typeof raw === "string" && PARAM_REF.test(raw);
  if (!textual && ref) {
    return (
      <div className="space-y-1.5">
        <FieldLabel id={id} p={p} k={name} required={required} />
        <div className="flex gap-2">
          <Input id={id} className="font-mono" value={raw as string} onChange={(e) => set(e.target.value || undefined)} />
          <Button type="button" variant="ghost" size="sm" onClick={() => set(undefined)} title="Torna a un valore scritto nel nodo">
            Valore fisso
          </Button>
        </div>
        <Hint>Dal parametro del workflow, a ogni run.</Hint>
      </div>
    );
  }
  const useParam = !textual && (
    <button type="button" className="text-[11px] text-primary hover:underline" onClick={() => set("{{params.}}")} title="Prendi il valore da un parametro del workflow">
      usa un parametro
    </button>
  );

  if (kind === "boolean") {
    return (
      <div className="flex items-start justify-between gap-3 rounded-md border p-3">
        <div className="space-y-1">
          <FieldLabel id={id} p={p} k={name} required={required} />
          <Hint>{p.description}</Hint>
          {useParam}
        </div>
        <Switch id={id} checked={!!cur} onCheckedChange={(c) => set(c)} />
      </div>
    );
  }

  return (
    <div className="space-y-1.5">
      <FieldLabel id={id} p={p} k={name} required={required} />
      <FieldControl id={id} kind={kind} p={p} required={required} raw={raw} cur={cur} set={set} />
      <Hint>{p.description || (kind === "array" ? "lista separata da virgole" : undefined)}</Hint>
      {useParam}
    </div>
  );
}
