// "Report pianificati" della pagina Finding: «Ricevi questo report via email
// ogni settimana». Crea, con le API dei workflow e dei trigger, il workflow
// findings-report → notify(email) con i filtri correnti e il suo trigger cron.
// Serve il ruolo operator o admin (il server lo verifica comunque).

import { useMemo, useState } from "react";
import { useNavigate } from "react-router";
import { useQueryClient } from "@tanstack/react-query";
import { CalendarClock, Loader2, Mail } from "lucide-react";
import { toast } from "sonner";
import * as ep from "@/api/endpoints";
import type { FindingFilters } from "@/api/types";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { usePermissions, usePlugins } from "@/hooks/api";
import { denyReasonKey } from "@/lib/permissions";
import { errorText } from "@/lib/format";
import { tr, useT } from "@/lib/i18n";
import {
  REPORT_NODE_ID,
  buildReportWorkflow,
  defaultForm,
  findNotify,
  formProblems,
  reportConfigFromFilters,
  compareDaysOf,
  type ReportScheduleForm,
} from "@/lib/reportSchedule";
import { ReportAlerts } from "@/components/report-schedule/report-alerts";
import { ScheduleFields } from "@/components/report-schedule/schedule-fields";
import { SmtpSection } from "@/components/report-schedule/smtp-section";

/** Il bottone della pagina Finding, con il dialog. */
export function ReportScheduleButton({ filters }: { filters: FindingFilters }) {
  const t = useT();
  const perms = usePermissions();
  const [open, setOpen] = useState(false);
  const reasonKey = denyReasonKey(perms, "write");
  const reason = reasonKey ? t(reasonKey) : undefined;
  const button = (
    <Button variant="outline" size="sm" disabled={!perms.write} onClick={() => setOpen(true)}>
      <CalendarClock /> {t("rep.scheduled")}
    </Button>
  );
  return (
    <>
      {reason ? (
        <Tooltip>
          <TooltipTrigger asChild>
            <span>{button}</span>
          </TooltipTrigger>
          <TooltipContent>{reason}</TooltipContent>
        </Tooltip>
      ) : (
        button
      )}
      {open && <ReportScheduleDialog filters={filters} open={open} onOpenChange={setOpen} />}
    </>
  );
}

export function ReportScheduleDialog({ filters, open, onOpenChange }: { filters: FindingFilters; open: boolean; onOpenChange: (o: boolean) => void }) {
  const t = useT();
  const plugins = usePlugins();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const [form, setForm] = useState<ReportScheduleForm>(defaultForm);
  const [touched, setTouched] = useState(false);
  const [busy, setBusy] = useState(false);
  const set = <K extends keyof ReportScheduleForm>(k: K, v: ReportScheduleForm[K]) => setForm((f) => ({ ...f, [k]: v }));

  const notify = findNotify(plugins.data);
  const hasReport = !!plugins.data?.some((p) => p.id === REPORT_NODE_ID);
  const notifyAttachment = !!notify?.manifest?.inputs?.some((i) => i.name === "attachment");
  const problems = formProblems(form);
  const show = (k: keyof ReportScheduleForm) => (touched ? problems[k] : undefined);
  const { ignored } = useMemo(() => reportConfigFromFilters(filters, compareDaysOf(form)), [filters, form]);

  async function submit() {
    setTouched(true);
    if (Object.keys(problems).length || !notify || !hasReport) return;
    const { request, cron } = buildReportWorkflow(filters, form, notify.id, notifyAttachment);
    setBusy(true);
    try {
      const wf = await ep.createWorkflow(request);
      try {
        await ep.createTrigger(wf.id, cron);
      } catch (e) {
        // Senza trigger il workflow non partirebbe mai: meglio non lasciarlo.
        await ep.deleteWorkflow(wf.id).catch(() => undefined);
        throw e;
      }
      await qc.invalidateQueries({ predicate: (q) => ["workflows", "triggers"].some((k) => q.queryKey.includes(k)) });
      toast.success(tr("rep.scheduledToast", { name: wf.name, cron }));
      onOpenChange(false);
      navigate(`/workflows/${wf.id}`);
    } catch (e) {
      toast.error(tr("rep.failed", { err: errorText(e) }));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={(o) => !busy && onOpenChange(o)}>
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-lg">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <Mail className="size-4" /> {t("rep.title")}
          </DialogTitle>
          <DialogDescription>{t("rep.desc")}</DialogDescription>
        </DialogHeader>

        <form
          className="space-y-4"
          onSubmit={(e) => {
            e.preventDefault();
            void submit();
          }}
        >
          <ReportAlerts pluginsLoaded={!!plugins.data} notify={!!notify} hasReport={hasReport} notifyAttachment={notifyAttachment} ignored={ignored} />

          <ScheduleFields form={form} set={set} setForm={setForm} show={show} notifyAttachment={notifyAttachment} />

          <SmtpSection form={form} set={set} show={show} />

          <DialogFooter>
            <Button type="button" variant="ghost" disabled={busy} onClick={() => onOpenChange(false)}>
              {t("rep.cancel")}
            </Button>
            <Button type="submit" disabled={busy || !notify || !hasReport}>
              {busy ? <Loader2 className="animate-spin" /> : <CalendarClock />} {t("rep.schedule")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
