// Form generato dal config_schema del manifest: string, number, integer,
// boolean, array, enum, textarea; default, required e descrizioni.

import { useId } from "react";
import type { JSONSchema } from "@/api/types";
import { SchemaField } from "@/components/schema-form/schema-field";

export function SchemaForm({
  schema,
  value,
  onChange,
}: {
  schema?: JSONSchema;
  value: Record<string, unknown>;
  onChange: (v: Record<string, unknown>) => void;
}) {
  const base = useId();
  const props = schema?.properties ?? {};
  const required = schema?.required ?? [];
  const keys = Object.keys(props);
  if (!keys.length) {
    return <p className="text-xs text-muted-foreground">Nessun parametro: questo nodo consuma solo dati in ingresso.</p>;
  }
  const set = (k: string, v: unknown) => {
    const next = { ...value };
    if (v === undefined) delete next[k];
    else next[k] = v;
    onChange(next);
  };

  return (
    <form className="space-y-4" onSubmit={(e) => e.preventDefault()}>
      {keys.map((k) => (
        <SchemaField
          key={k}
          id={`${base}-${k}`}
          name={k}
          p={props[k]}
          required={required.includes(k)}
          raw={value[k]}
          set={(v) => set(k, v)}
        />
      ))}
    </form>
  );
}
