import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { type ReportScheduleForm } from "@/lib/reportSchedule";
import { Field } from "./field";
import type { SetField, ShowError } from "./types";
import { useT } from "@/lib/i18n";

/** Il pannello collassabile con la configurazione del server SMTP. */
export function SmtpSection({ form, set, show }: { form: ReportScheduleForm; set: SetField; show: ShowError }) {
  const t = useT();
  return (
    <Collapsible defaultOpen>
      <CollapsibleTrigger className="text-sm font-medium hover:underline">{t("rep.smtpServer")}</CollapsibleTrigger>
      <CollapsibleContent className="mt-3 space-y-4">
        <div className="grid gap-4 sm:grid-cols-[1fr_6rem]">
          <Field id="rs-host" label={t("rep.host")} error={show("smtpHost")}>
            <Input id="rs-host" placeholder="smtp.example.com" value={form.smtpHost} onChange={(e) => set("smtpHost", e.target.value)} />
          </Field>
          <Field id="rs-port" label={t("rep.port")} error={show("smtpPort")}>
            <Input id="rs-port" inputMode="numeric" value={form.smtpPort} onChange={(e) => set("smtpPort", e.target.value)} />
          </Field>
        </div>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field id="rs-from" label={t("rep.from")} error={show("from")}>
            <Input id="rs-from" placeholder="scanner@example.com" value={form.from} onChange={(e) => set("from", e.target.value)} />
          </Field>
          <Field id="rs-tls" label={t("rep.tls")}>
            <Select value={form.tls} onValueChange={(v) => set("tls", v as ReportScheduleForm["tls"])}>
              <SelectTrigger id="rs-tls" className="w-full">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="starttls">STARTTLS</SelectItem>
                <SelectItem value="implicit">{t("rep.tlsImplicit")}</SelectItem>
                <SelectItem value="none">{t("rep.tlsNoneLab")}</SelectItem>
              </SelectContent>
            </Select>
          </Field>
        </div>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field id="rs-user" label={t("rep.user")}>
            <Input id="rs-user" value={form.smtpUser} onChange={(e) => set("smtpUser", e.target.value)} />
          </Field>
          <Field id="rs-pw" label={t("rep.pwEnv")} error={show("smtpPasswordEnv")} hint={t("rep.pwEnvHint")}>
            <Input id="rs-pw" className="font-mono" value={form.smtpPasswordEnv} onChange={(e) => set("smtpPasswordEnv", e.target.value)} />
          </Field>
        </div>
      </CollapsibleContent>
    </Collapsible>
  );
}
