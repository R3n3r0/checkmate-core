// Campi di destinazione dipendenti dal canale: la URL (webhook/Slack/Teams,
// via variabile d'ambiente o, solo per webhook, in chiaro) e la routing key
// di PagerDuty. I segreti si indicano col nome della variabile d'ambiente.

import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { channelFields } from "@/lib/approvalsNotify";
import type { FieldProps } from "./types";

export function DestinationFields({ cfg, set, errors, canEdit }: FieldProps) {
  const fields = channelFields(cfg.channel);
  return (
    <>
      {fields.url && (
        <div className="grid gap-4 md:grid-cols-2">
          <div className="space-y-1.5">
            <Label htmlFor="an-urlenv">Variabile d'ambiente con la URL</Label>
            <Input
              id="an-urlenv"
              value={cfg.url_env ?? ""}
              onChange={(e) => set("url_env", e.target.value)}
              placeholder="es. SLACK_WEBHOOK_URL"
              disabled={!canEdit}
              autoComplete="off"
              className="font-mono"
              aria-invalid={!!errors.url}
            />
            <p className="text-[11px] text-muted-foreground">
              Il server legge la URL da questa variabile. {cfg.channel !== "webhook" && "Per Slack e Teams la URL è il segreto: va sempre qui."}
            </p>
          </div>
          {fields.urlPlain && (
            <div className="space-y-1.5">
              <Label htmlFor="an-url">oppure URL (solo webhook)</Label>
              <Input id="an-url" value={cfg.url ?? ""} onChange={(e) => set("url", e.target.value)} placeholder="https://…" disabled={!canEdit} autoComplete="off" className="font-mono" />
              <p className="text-[11px] text-muted-foreground">Solo se la URL non è un segreto. https (http ammesso verso host interni).</p>
            </div>
          )}
          {errors.url && <p className="text-[11px] text-sev-critical md:col-span-2">{errors.url}</p>}
        </div>
      )}

      {fields.routingKey && (
        <div className="space-y-1.5">
          <Label htmlFor="an-rk">Variabile con la routing key PagerDuty</Label>
          <Input
            id="an-rk"
            value={cfg.routing_key_env ?? ""}
            onChange={(e) => set("routing_key_env", e.target.value)}
            placeholder="es. PAGERDUTY_ROUTING_KEY"
            disabled={!canEdit}
            autoComplete="off"
            className="font-mono"
            aria-invalid={!!errors.routing_key_env}
          />
          <p className="text-[11px] text-muted-foreground">Events API v2. La integration key si legge da questa variabile; dedup_key stabile per richiesta.</p>
          {errors.routing_key_env && <p className="text-[11px] text-sev-critical">{errors.routing_key_env}</p>}
        </div>
      )}
    </>
  );
}
