// Impostazioni → "Notifica approvazioni (policy)": manda fuori dal sistema,
// lato server, un avviso quando la policy apre una richiesta di approvazione
// (e, se acceso, un promemoria prima della scadenza). Webhook, Slack, Teams,
// PagerDuty o email. I segreti non si incollano qui: si indica il NOME della
// variabile d'ambiente da cui il server li legge. Modificare e provare è
// riservato agli amministratori; gli altri ruoli vedono i valori in sola
// lettura.

import { useState } from "react";
import { Loader2, Save, Send, RotateCcw } from "lucide-react";
import { useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { ErrorState } from "@/components/states";
import { usePermissions, useApprovalsNotifySettings } from "@/hooks/api";
import * as ep from "@/api/endpoints";
import type { ApprovalsNotifyConfig, ApprovalsNotifySettings, ApprovalsNotifyTestResult, NotifyChannel } from "@/api/types";
import { denyReasonKey } from "@/lib/permissions";
import { errorText } from "@/lib/format";
import { tr, useT } from "@/lib/i18n";
import { NOTIFY_CHANNELS, notifyErrors, notifyValid, parseRecipients, toRequest } from "@/lib/approvalsNotify";
import { StatusSummary } from "@/components/approvals-notify/status-summary";
import { DestinationFields } from "@/components/approvals-notify/destination-fields";
import { EmailFields } from "@/components/approvals-notify/email-fields";
import { EventFields } from "@/components/approvals-notify/event-fields";
import { TestResult } from "@/components/approvals-notify/test-result";

export function ApprovalsNotifyCard() {
  const t = useT();
  const q = useApprovalsNotifySettings();
  return (
    <Card className="lg:col-span-2">
      <CardHeader>
        <CardTitle className="text-sm">{t("an.title")}</CardTitle>
        <CardDescription>{t("an.desc")}</CardDescription>
      </CardHeader>
      <CardContent>
        {q.isError ? (
          <ErrorState error={q.error} onRetry={() => void q.refetch()} />
        ) : !q.data ? (
          <div className="flex items-center gap-2 text-sm text-muted-foreground">
            <Loader2 className="size-4 animate-spin" /> {t("common.loading")}
          </div>
        ) : (
          <NotifyForm key={q.data.updated_at ?? "default"} data={q.data} />
        )}
      </CardContent>
    </Card>
  );
}

function NotifyForm({ data }: { data: ApprovalsNotifySettings }) {
  const t = useT();
  const perms = usePermissions();
  const canEdit = perms.manageSettings;
  const qc = useQueryClient();
  const [cfg, setCfg] = useState<ApprovalsNotifyConfig>(() => ({ ...data.config }));
  const [toText, setToText] = useState((data.config.to ?? []).join("\n"));
  const [busy, setBusy] = useState(false);
  const [testing, setTesting] = useState(false);
  const [test, setTest] = useState<ApprovalsNotifyTestResult | null>(null);

  function set<K extends keyof ApprovalsNotifyConfig>(k: K, v: ApprovalsNotifyConfig[K]) {
    setCfg((c) => ({ ...c, [k]: v }));
    setTest(null);
  }
  function current(): ApprovalsNotifyConfig {
    return toRequest({ ...cfg, to: parseRecipients(toText) });
  }
  const errors = notifyErrors({ ...cfg, to: parseRecipients(toText) });
  const valid = notifyValid({ ...cfg, to: parseRecipients(toText) });

  async function save() {
    setBusy(true);
    try {
      await ep.saveApprovalsNotify(current());
      setTest(null);
      await qc.invalidateQueries({ predicate: (x) => x.queryKey.includes("approvals-notify-settings") });
      toast.success(tr("an.saved"));
    } catch (e) {
      toast.error(errorText(e));
    } finally {
      setBusy(false);
    }
  }

  async function reset() {
    setBusy(true);
    try {
      await ep.resetApprovalsNotify();
      await qc.invalidateQueries({ predicate: (x) => x.queryKey.includes("approvals-notify-settings") });
      toast.success(tr("an.resetDone"));
    } catch (e) {
      toast.error(errorText(e));
    } finally {
      setBusy(false);
    }
  }

  async function probe() {
    setTesting(true);
    setTest(null);
    try {
      setTest(await ep.testApprovalsNotify(current()));
    } catch (e) {
      setTest({ ok: false, channel: cfg.channel, destination: "", latency_ms: 0, error: errorText(e) });
    } finally {
      setTesting(false);
    }
  }

  return (
    <form
      className="space-y-4"
      onSubmit={(e) => {
        e.preventDefault();
        if (canEdit && valid) void save();
      }}
    >
      <StatusSummary data={data} />

      <div className="flex items-start gap-3">
        <Switch id="an-enabled" checked={cfg.enabled} onCheckedChange={(v) => set("enabled", v)} disabled={!canEdit} />
        <div className="space-y-1">
          <Label htmlFor="an-enabled">{t("an.enable")}</Label>
          <p className="text-[11px] text-muted-foreground">{t("an.enableHint")}</p>
        </div>
      </div>

      <div className="grid gap-4 md:grid-cols-2">
        <div className="space-y-1.5">
          <Label htmlFor="an-channel">{t("an.channel")}</Label>
          <Select value={cfg.channel} onValueChange={(v) => set("channel", v as NotifyChannel)} disabled={!canEdit}>
            <SelectTrigger id="an-channel" className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {NOTIFY_CHANNELS.map((c) => (
                <SelectItem key={c.value} value={c.value}>
                  {c.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      </div>

      <DestinationFields cfg={cfg} set={set} errors={errors} canEdit={canEdit} />

      <EmailFields cfg={cfg} set={set} errors={errors} canEdit={canEdit} toText={toText} setToText={setToText} />

      <EventFields cfg={cfg} set={set} errors={errors} canEdit={canEdit} />

      {test && <TestResult test={test} />}

      {canEdit ? (
        <div className="flex flex-wrap gap-2">
          <Button type="button" variant="outline" onClick={() => void probe()} disabled={testing || busy || !valid}>
            {testing ? <Loader2 className="animate-spin" /> : <Send />} {t("an.testNotify")}
          </Button>
          <Button type="submit" disabled={busy || testing || !valid}>
            {busy ? <Loader2 className="animate-spin" /> : <Save />} {t("an.save")}
          </Button>
          <Button type="button" variant="outline" disabled={busy || !data.custom} onClick={() => void reset()}>
            <RotateCcw /> {t("an.resetOff")}
          </Button>
        </div>
      ) : (
        <p className="text-xs text-muted-foreground">{(() => { const k = denyReasonKey(perms, "manageSettings"); return k ? t(k) : ""; })()}.</p>
      )}
    </form>
  );
}
