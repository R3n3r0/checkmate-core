// Impostazioni → "Scadenze SLA": entro quanti giorni dalla prima osservazione
// va corretto un finding, per gravità. Le stesse scadenze danno la colonna «In
// ritardo» dei finding, il contatore della Dashboard e il nodo sla-breaches.
// Modificarle è riservato agli amministratori; gli altri ruoli le vedono in
// sola lettura.

import { useState } from "react";
import { Loader2, RotateCcw, Save } from "lucide-react";
import { useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ErrorState } from "@/components/states";
import { SeverityDot } from "@/components/badges";
import { usePermissions, useSlaSettings } from "@/hooks/api";
import * as ep from "@/api/endpoints";
import type { SlaSettings } from "@/api/types";
import { denyReasonKey } from "@/lib/permissions";
import { errorText, formatDate } from "@/lib/format";
import { SEVERITIES, SEVERITY_KEY } from "@/lib/severity";
import { describePolicy, formFromPolicy, policyFromForm, samePolicy, slaFormErrors, type SlaForm } from "@/lib/sla";
import { tr, useT } from "@/lib/i18n";

export function SlaSettingsCard() {
  const t = useT();
  const q = useSlaSettings();
  return (
    <Card className="lg:col-span-2">
      <CardHeader>
        <CardTitle className="text-sm">{t("sla.title")}</CardTitle>
        <CardDescription>{t("sla.desc")}</CardDescription>
      </CardHeader>
      <CardContent>
        {q.isError ? (
          <ErrorState error={q.error} onRetry={() => void q.refetch()} />
        ) : !q.data ? (
          <div className="flex items-center gap-2 text-sm text-muted-foreground">
            <Loader2 className="size-4 animate-spin" /> {t("common.loading")}
          </div>
        ) : (
          // La key azzera il form quando il server restituisce un salvataggio nuovo.
          <SlaFormView key={q.data.updated_at ?? "default"} data={q.data} />
        )}
      </CardContent>
    </Card>
  );
}

function SlaFormView({ data }: { data: SlaSettings }) {
  const t = useT();
  const perms = usePermissions();
  const canEdit = perms.manageSettings;
  const qc = useQueryClient();
  const [form, setForm] = useState<SlaForm>(() => formFromPolicy(data.policy));
  const [busy, setBusy] = useState(false);

  const errors = slaFormErrors(form, data.max_days);
  const policy = policyFromForm(form, data.max_days);
  const changed = policy != null && !samePolicy(policy, data.policy);

  async function run(fn: () => Promise<SlaSettings>, ok: string) {
    setBusy(true);
    try {
      await fn();
      // Le scadenze cambiano i finding in ritardo e il contatore della Dashboard.
      await qc.invalidateQueries({ predicate: (x) => ["sla-settings", "findings", "finding", "dashboard"].some((k) => x.queryKey.includes(k)) });
      toast.success(ok);
    } catch (e) {
      toast.error(errorText(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <form
      className="space-y-4"
      onSubmit={(e) => {
        e.preventDefault();
        if (canEdit && policy) void run(() => ep.saveSlaSettings(policy), tr("sla.saved"));
      }}
    >
      <div className="rounded-md border px-3 py-2 text-xs">
        <div>
          {t("sla.inUse")} <b>{data.custom ? t("sla.fromConsole") : t("sla.default")}</b> · {describePolicy(data.policy)}
        </div>
        {data.updated_at && (
          <div className="mt-1 text-muted-foreground">
            {t("sla.lastMod", { date: formatDate(data.updated_at) })}
            {data.updated_by ? t("sla.by", { by: data.updated_by }) : ""}
          </div>
        )}
      </div>

      <div className="grid gap-3 sm:grid-cols-3 lg:grid-cols-5">
        {SEVERITIES.map((s) => (
          <div key={s} className="space-y-1.5">
            <Label htmlFor={`sla-${s}`} className="flex items-center gap-1.5">
              <SeverityDot severity={s} /> {t(SEVERITY_KEY[s])}
            </Label>
            <div className="flex items-center gap-2">
              <Input
                id={`sla-${s}`}
                inputMode="numeric"
                value={form[s]}
                onChange={(e) => setForm((f) => ({ ...f, [s]: e.target.value }))}
                disabled={!canEdit}
                aria-invalid={!!errors[s]}
                aria-describedby={`sla-${s}-hint`}
                className="w-24 font-mono tabular-nums"
              />
              <span className="text-xs text-muted-foreground">{t("sla.daysUnit")}</span>
            </div>
            <p id={`sla-${s}-hint`} className={errors[s] ? "text-[11px] text-sev-critical" : "text-[11px] text-muted-foreground"}>
              {errors[s] ?? (form[s].trim() === "0" ? t("sla.noDeadlineShort") : t("sla.defaultValue", { v: data.default[s] > 0 ? t("sla.daysN", { n: data.default[s] }) : t("common.none") }))}
            </p>
          </div>
        ))}
      </div>
      <p className="text-[11px] text-muted-foreground">{t("sla.deadlineNote")}</p>

      {canEdit ? (
        <div className="flex flex-wrap gap-2">
          <Button type="submit" disabled={busy || !changed}>
            {busy ? <Loader2 className="animate-spin" /> : <Save />} {t("sla.save")}
          </Button>
          <Button type="button" variant="outline" disabled={busy || !data.custom} onClick={() => void run(ep.resetSlaSettings, tr("sla.resetDone"))}>
            <RotateCcw /> {t("sla.resetDefaults")}
          </Button>
        </div>
      ) : (
        <p className="text-xs text-muted-foreground">{(() => { const k = denyReasonKey(perms, "manageSettings"); return k ? t(k) : ""; })()}.</p>
      )}
    </form>
  );
}
