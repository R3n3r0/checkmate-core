// I campi di form condivisi fra il triage del dettaglio e quello in blocco:
// contenitore con etichetta, motivo/scadenza e assegnatario.
import { type ReactNode } from "react";
import { UserPlus } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import type { TriageState } from "@/api/types";
import { MAX_ASSIGNEE, MAX_REASON, isoDay, maxExpiryDay } from "@/lib/triage";
import { useT } from "@/lib/i18n";
import { useMe } from "./use-me";

export function Field({ label, htmlFor, children, hint }: { label: string; htmlFor?: string; children: ReactNode; hint?: string }) {
  return (
    <div className="space-y-1.5">
      <Label htmlFor={htmlFor} className="text-xs">
        {label}
      </Label>
      {children}
      {hint && <p className="text-[11px] text-muted-foreground">{hint}</p>}
    </div>
  );
}

/** Motivo e, per il rischio accettato, la scadenza: i campi comuni ai form. */
export function ReasonFields({
  state,
  reason,
  setReason,
  expires,
  setExpires,
  idPrefix,
}: {
  state: TriageState;
  reason: string;
  setReason: (s: string) => void;
  expires: string;
  setExpires: (s: string) => void;
  idPrefix: string;
}) {
  const t = useT();
  const required = state === "accepted_risk" || state === "false_positive";
  return (
    <>
      <Field label={required ? t("tf.reasonRequired") : t("tf.noteOptional")} htmlFor={`${idPrefix}-reason`}>
        <Textarea
          id={`${idPrefix}-reason`}
          value={reason}
          maxLength={MAX_REASON}
          onChange={(e) => setReason(e.target.value)}
          placeholder={state === "false_positive" ? t("tf.reasonFalsePh") : state === "accepted_risk" ? t("tf.reasonAcceptedPh") : ""}
          className="min-h-16 text-sm"
        />
      </Field>
      {state === "accepted_risk" && (
        <Field label={t("tf.acceptedUntil")} htmlFor={`${idPrefix}-expires`} hint={t("tf.acceptedUntilHint")}>
          <Input
            id={`${idPrefix}-expires`}
            type="date"
            value={expires}
            min={isoDay(Date.now())}
            max={maxExpiryDay()}
            onChange={(e) => setExpires(e.target.value)}
            className="w-44"
          />
        </Field>
      )}
    </>
  );
}

/** Assegnatario come testo libero, con la scorciatoia «a me». */
export function AssigneeField({ value, onChange, id }: { value: string; onChange: (s: string) => void; id: string }) {
  const t = useT();
  const me = useMe();
  return (
    <Field label={t("tf.assignee")} htmlFor={id}>
      <div className="flex gap-2">
        <Input id={id} value={value} maxLength={MAX_ASSIGNEE} onChange={(e) => onChange(e.target.value)} placeholder={t("tf.assigneeNonePh")} />
        {me && (
          <Button type="button" variant="outline" size="sm" className="h-9 shrink-0" onClick={() => onChange(me)} title={t("tf.assignToMeTip", { me })}>
            <UserPlus /> {t("tf.assignToMe")}
          </Button>
        )}
      </div>
    </Field>
  );
}
