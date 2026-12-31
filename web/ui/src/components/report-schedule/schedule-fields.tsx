import { type Dispatch, type SetStateAction } from "react";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { CRON_PRESETS, type ReportScheduleForm } from "@/lib/reportSchedule";
import { Field } from "./field";
import type { SetField, ShowError } from "./types";
import { useT } from "@/lib/i18n";

/** I campi principali: destinatari, frequenza/cron, nome, allegato e titolo. */
export function ScheduleFields({
  form,
  set,
  setForm,
  show,
  notifyAttachment,
}: {
  form: ReportScheduleForm;
  set: SetField;
  setForm: Dispatch<SetStateAction<ReportScheduleForm>>;
  show: ShowError;
  notifyAttachment: boolean;
}) {
  const t = useT();
  return (
    <>
      <Field id="rs-to" label={t("rep.recipients")} error={show("recipients")} hint={t("rep.recipientsHint")}>
        <Textarea id="rs-to" rows={2} placeholder="security@example.com" value={form.recipients} onChange={(e) => set("recipients", e.target.value)} />
      </Field>

      <div className="grid gap-4 sm:grid-cols-2">
        <Field id="rs-freq" label={t("rep.frequency")} hint={t("rep.freqHint")}>
          <Select
            value={form.preset}
            onValueChange={(v) => {
              const p = CRON_PRESETS.find((x) => x.key === v);
              setForm((f) => ({ ...f, preset: v as ReportScheduleForm["preset"], cron: p?.cron ?? f.cron }));
            }}
          >
            <SelectTrigger id="rs-freq" className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {CRON_PRESETS.map((p) => (
                <SelectItem key={p.key} value={p.key}>
                  {t(p.labelKey)}
                </SelectItem>
              ))}
              <SelectItem value="custom">{t("rep.customCron")}</SelectItem>
            </SelectContent>
          </Select>
        </Field>
        <Field id="rs-cron" label={t("rep.cron")} error={show("cron")}>
          <Input id="rs-cron" className="font-mono" value={form.cron} disabled={form.preset !== "custom"} onChange={(e) => set("cron", e.target.value)} />
        </Field>
      </div>

      <div className="grid gap-4 sm:grid-cols-2">
        <Field id="rs-name" label={t("rep.wfName")} error={show("name")}>
          <Input id="rs-name" value={form.name} onChange={(e) => set("name", e.target.value)} />
        </Field>
        <Field id="rs-att" label={t("rep.attachment")}>
          <Select value={form.attachment} onValueChange={(v) => set("attachment", v as ReportScheduleForm["attachment"])} disabled={!notifyAttachment}>
            <SelectTrigger id="rs-att" className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="pdf">PDF</SelectItem>
              <SelectItem value="html">HTML</SelectItem>
              <SelectItem value="csv">CSV</SelectItem>
              <SelectItem value="none">{t("rep.attNone")}</SelectItem>
            </SelectContent>
          </Select>
        </Field>
      </div>

      <Field id="rs-title" label={t("rep.reportTitle")}>
        <Input id="rs-title" value={form.title} maxLength={200} onChange={(e) => set("title", e.target.value)} />
      </Field>
    </>
  );
}
