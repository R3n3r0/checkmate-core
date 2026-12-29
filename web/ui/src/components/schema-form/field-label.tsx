// Etichetta e nota di un campo del form generato dal config_schema.

import type { JSONSchemaProp } from "@/api/types";
import { Label } from "@/components/ui/label";

export function FieldLabel({ id, p, k, required }: { id: string; p: JSONSchemaProp; k: string; required: boolean }) {
  return (
    <Label htmlFor={id} className="text-xs font-medium">
      {p.title || k}
      {required && <span className="text-sev-critical">*</span>}
    </Label>
  );
}

export function Hint({ children }: { children?: React.ReactNode }) {
  if (!children) return null;
  return <p className="text-[11px] leading-snug text-muted-foreground">{children}</p>;
}
