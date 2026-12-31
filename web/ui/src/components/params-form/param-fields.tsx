// I campi dei valori di un workflow: un testo per string, un'area con un
// valore per riga per list. Usato dal dialogo di run e altrove.

import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import type { WorkflowParam } from "@/api/types";
import { useT } from "@/lib/i18n";

/** I campi dei valori: un testo per string, un'area con un valore per riga per list. */
export function ParamFields({
  defs,
  form,
  errors,
  onChange,
  skip,
  hint,
}: {
  defs: WorkflowParam[];
  form: Record<string, string>;
  errors?: Record<string, string>;
  onChange: (name: string, value: string) => void;
  skip?: string[];
  /** Testo sotto un campo vuoto, per esempio «vuoto: vale il default». */
  hint?: (d: WorkflowParam) => string | undefined;
}) {
  const t = useT();
  return (
    <div className="space-y-3">
      {defs
        .filter((d) => !skip?.includes(d.name))
        .map((d) => {
          const id = `param-${d.name}`;
          const err = errors?.[d.name];
          const h = hint?.(d);
          return (
            <div key={d.name} className="space-y-1">
              <Label htmlFor={id} className="text-xs">
                {d.title || d.name}
                {d.required && <span className="text-sev-critical"> *</span>}
                <code className="ml-1 font-normal text-muted-foreground">{d.name}</code>
              </Label>
              {d.type === "list" ? (
                <Textarea id={id} className="min-h-16 font-mono text-sm" placeholder={t("form.listPerLine")} value={form[d.name] ?? ""} aria-invalid={!!err} onChange={(e) => onChange(d.name, e.target.value)} />
              ) : (
                <Input id={id} className="font-mono" value={form[d.name] ?? ""} aria-invalid={!!err} onChange={(e) => onChange(d.name, e.target.value)} />
              )}
              {err ? (
                <p className="text-xs text-sev-critical">{err}</p>
              ) : d.description || h ? (
                <p className="text-xs text-muted-foreground">{[d.description, h].filter(Boolean).join(" · ")}</p>
              ) : null}
            </div>
          );
        })}
    </div>
  );
}
