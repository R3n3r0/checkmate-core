// Un campo "una voce per riga" con anteprima: le voci valide come chip e gli
// errori di sintassi inline, riga per riga. Il chiamante calcola items/errors
// (parseTargets, splitWindows+windowError, parseSecretRefs): qui solo resa.

import type { ReactNode } from "react";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { useT } from "@/lib/i18n";

export interface RigaErrore {
  line: number;
  error: string;
}

export function ElencoInput({
  id,
  label,
  value,
  onChange,
  placeholder,
  help,
  items,
  errors,
  minClass = "max-h-64 min-h-24",
}: {
  id: string;
  label: string;
  value: string;
  onChange: (v: string) => void;
  placeholder: string;
  help: ReactNode;
  items: string[];
  errors: RigaErrore[];
  minClass?: string;
}) {
  const t = useT();
  return (
    <div className="space-y-1">
      <Label htmlFor={id}>{label}</Label>
      <Textarea
        id={id}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        className={`${minClass} font-mono text-xs md:text-xs`}
        spellCheck={false}
        aria-invalid={errors.length > 0}
      />
      {items.length > 0 && (
        <div className="flex flex-wrap gap-1">
          {items.map((v) => (
            <span key={v} className="rounded border bg-muted/40 px-1.5 py-0.5 font-mono text-[11px]">
              {v}
            </span>
          ))}
        </div>
      )}
      {errors.length > 0 && (
        <ul className="space-y-0.5 text-[11px] text-sev-critical">
          {errors.slice(0, 5).map((e) => (
            <li key={e.line}>{t("eng.lineN", { line: e.line, error: e.error })}</li>
          ))}
          {errors.length > 5 && <li>{t("eng.moreErrors", { n: errors.length - 5 })}</li>}
        </ul>
      )}
      <p className="text-[11px] text-muted-foreground">{help}</p>
    </div>
  );
}
