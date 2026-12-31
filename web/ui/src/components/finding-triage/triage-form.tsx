// Il form del triage nel dettaglio di un finding: stato, motivo/scadenza,
// assegnatario e il salvataggio verso il server.
import { useState } from "react";
import { Loader2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { useApiMutation } from "@/hooks/api";
import * as ep from "@/api/endpoints";
import type { FindingDetail, TriageRequest, TriageState } from "@/api/types";
import { TRIAGE_KEY, TRIAGE_STATES, defaultExpiryDay, isoDay, onlyOpen, triageBody, triageFormError } from "@/lib/triage";
import { tr, useT } from "@/lib/i18n";
import { Field, ReasonFields, AssigneeField } from "./fields";
import { INVALIDATE } from "./use-me";

/** Il form del triage nel dettaglio di un finding. */
export function TriageForm({ f }: { f: FindingDetail }) {
  const t = useT();
  const current = f.triage_state ?? "none";
  const [state, setState] = useState<TriageState>(current);
  const [reason, setReason] = useState(f.triage_reason ?? "");
  const [expires, setExpires] = useState(f.triage_expires_at ? isoDay(Date.parse(f.triage_expires_at)) : defaultExpiryDay());
  const [assignee, setAssignee] = useState(f.assignee ?? "");
  const save = useApiMutation((req: TriageRequest) => ep.triageFinding(f.id, req), { invalidate: INVALIDATE, success: tr("tf.saved") });

  const req: TriageRequest = { ...triageBody(state, reason, expires), assignee: assignee.trim() };
  const error = triageFormError(req);
  const blocked = f.status === "resolved" && onlyOpen(state) && state !== current;
  return (
    <form
      className="space-y-3"
      onSubmit={(e) => {
        e.preventDefault();
        if (!error && !blocked) save.mutate(req);
      }}
    >
      <Field label={t("tf.state")} htmlFor="triage-state">
        <Select value={state} onValueChange={(v) => setState(v as TriageState)}>
          <SelectTrigger id="triage-state" className="w-full">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {TRIAGE_STATES.map((s) => (
              <SelectItem key={s} value={s} disabled={f.status === "resolved" && onlyOpen(s) && s !== current}>
                {t(TRIAGE_KEY[s])}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </Field>
      <ReasonFields state={state} reason={reason} setReason={setReason} expires={expires} setExpires={setExpires} idPrefix="triage" />
      <AssigneeField value={assignee} onChange={setAssignee} id="triage-assignee" />
      {error && <p className="text-xs text-destructive">{error}</p>}
      <Button type="submit" size="sm" disabled={save.isPending || !!error || blocked}>
        {save.isPending && <Loader2 className="animate-spin" />} {t("tf.saveTriage")}
      </Button>
    </form>
  );
}
