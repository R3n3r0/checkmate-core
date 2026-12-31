// Il controllo di un campo in base al tipo: enum, numero, lista, plugin,
// JSON, textarea (con import da file) o il testo semplice di default.

import { Upload } from "lucide-react";
import type { FieldKind } from "@/features/schema/schema";
import type { JSONSchemaProp } from "@/api/types";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { arrayItemsNumeric, coerceEnum, parseNumber } from "@/features/schema/schema";
import { ListInput } from "./list-input";
import { PluginMultiSelect } from "./plugin-multiselect";
import { JsonInput } from "./json-input";
import { tr } from "@/lib/i18n";

const NONE = "__none__";

export function FieldControl({
  id,
  kind,
  p,
  required,
  raw,
  cur,
  set,
}: {
  id: string;
  kind: FieldKind;
  p: JSONSchemaProp;
  required: boolean;
  raw: unknown;
  cur: unknown;
  set: (v: unknown) => void;
}) {
  switch (kind) {
    case "enum": {
      const cv = cur === undefined || cur === null ? "" : String(cur);
      return (
        <Select value={cv || NONE} onValueChange={(v) => set(v === NONE ? undefined : coerceEnum(p, v))}>
          <SelectTrigger id={id} className="w-full">
            <SelectValue placeholder="—" />
          </SelectTrigger>
          <SelectContent>
            {!required && p.default == null && <SelectItem value={NONE}>—</SelectItem>}
            {(p.enum ?? []).map((o) => (
              <SelectItem key={String(o)} value={String(o)}>
                {String(o)}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      );
    }
    case "integer":
    case "number":
      return (
        <Input
          id={id}
          type="number"
          inputMode="numeric"
          step={kind === "integer" ? 1 : "any"}
          min={p.minimum}
          max={p.maximum}
          value={typeof raw === "number" ? String(raw) : ""}
          placeholder={p.default != null ? String(p.default) : ""}
          onChange={(e) => set(parseNumber(e.target.value, kind === "integer"))}
        />
      );
    case "array":
      return <ListInput id={id} value={cur} numeric={arrayItemsNumeric(p)} onChange={(v) => set(v)} />;
    case "plugins":
      return <PluginMultiSelect id={id} value={cur} p={p} onChange={(v) => set(v)} />;
    case "json":
      return <JsonInput id={id} value={cur} onChange={(v) => set(v)} />;
    case "textarea":
      // Importare un CSV vuol dire, quasi sempre, avere un file: il
      // contenuto finisce nella config del nodo e viene salvato col flow.
      return (
        <div className="space-y-1.5">
          <Textarea
            id={id}
            rows={6}
            className="font-mono text-xs"
            value={typeof cur === "string" ? cur : ""}
            placeholder={p.placeholder}
            onChange={(e) => set(e.target.value)}
          />
          <label className="inline-flex cursor-pointer items-center gap-1.5 text-xs text-primary hover:underline">
            <Upload className="size-3" /> {tr("form.loadFromFile")}
            <input
              type="file"
              className="hidden"
              accept=".csv,.txt,.json,.tsv,text/*"
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (!f) return;
                void f.text().then((t) => set(t));
                e.target.value = "";
              }}
            />
          </label>
        </div>
      );
    default:
      return (
        <Input
          id={id}
          value={typeof raw === "string" ? raw : ""}
          placeholder={p.default != null ? String(p.default) : p.placeholder}
          onChange={(e) => set(e.target.value === "" ? undefined : e.target.value)}
        />
      );
  }
}
