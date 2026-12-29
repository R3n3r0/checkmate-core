// Eventi che fanno scattare la notifica: su apertura della richiesta e/o un
// promemoria un certo numero di minuti prima della scadenza.

import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import type { FieldProps } from "./types";

export function EventFields({ cfg, set, errors, canEdit }: FieldProps) {
  return (
    <div className="grid gap-4 md:grid-cols-2">
      <div className="flex items-start gap-3">
        <Switch id="an-onopen" checked={cfg.on_open} onCheckedChange={(v) => set("on_open", v)} disabled={!canEdit} />
        <div className="space-y-1">
          <Label htmlFor="an-onopen">Su apertura</Label>
          <p className="text-[11px] text-muted-foreground">Notifica appena la richiesta viene aperta.</p>
        </div>
      </div>
      <div className="flex items-start gap-3">
        <Switch id="an-reminder" checked={cfg.reminder} onCheckedChange={(v) => set("reminder", v)} disabled={!canEdit} />
        <div className="space-y-1 flex-1">
          <Label htmlFor="an-reminder">Promemoria prima della scadenza</Label>
          {cfg.reminder && (
            <div className="flex items-center gap-2">
              <Input
                id="an-rbm"
                inputMode="numeric"
                value={String(cfg.reminder_before_minutes ?? 60)}
                onChange={(e) => set("reminder_before_minutes", Number(e.target.value) || 0)}
                disabled={!canEdit}
                className="w-24 font-mono"
                aria-invalid={!!errors.reminder_before_minutes}
              />
              <span className="text-xs text-muted-foreground">minuti prima</span>
            </div>
          )}
          {errors.reminder_before_minutes && <p className="text-[11px] text-sev-critical">{errors.reminder_before_minutes}</p>}
        </div>
      </div>
    </div>
  );
}
