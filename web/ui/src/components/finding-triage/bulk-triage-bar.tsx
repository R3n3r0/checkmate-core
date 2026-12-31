// Barra delle azioni sui finding selezionati e il dialog per motivo,
// scadenza o assegnatario delle modifiche in blocco.
import { useState } from "react";
import { Ban, ClipboardCheck, Loader2, ShieldCheck, UserPlus, X } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { useApiMutation } from "@/hooks/api";
import * as ep from "@/api/endpoints";
import type { BulkTriageResult, TriageRequest } from "@/api/types";
import { MAX_BULK, defaultExpiryDay, triageBody, triageFormError } from "@/lib/triage";
import { tr, useT } from "@/lib/i18n";
import { ReasonFields, AssigneeField } from "./fields";
import { INVALIDATE } from "./use-me";

type BulkMode = "accept" | "false_positive" | "assign" | null;

/** Riepilogo di una modifica in blocco per il toast. */
export function bulkSummary(r: BulkTriageResult): string {
  const parts = [tr("bulk.updated", { n: r.updated })];
  if (r.unchanged) parts.push(tr("bulk.unchanged", { n: r.unchanged }));
  if (r.errors.length) parts.push(tr("bulk.rejected", { n: r.errors.length, err: r.errors[0].error }));
  return parts.join(", ");
}

/**
 * Barra delle azioni sui finding selezionati: prendi in carico, accetta il
 * rischio, falso positivo, assegna. Le ultime tre aprono un dialog per motivo,
 * scadenza o assegnatario.
 */
export function BulkTriageBar({ ids, onClear }: { ids: number[]; onClear: () => void }) {
  const t = useT();
  const [mode, setMode] = useState<BulkMode>(null);
  const [reason, setReason] = useState("");
  const [expires, setExpires] = useState(defaultExpiryDay());
  const [assignee, setAssignee] = useState("");
  const run = useApiMutation((req: TriageRequest) => ep.bulkTriage({ ...req, ids }), { invalidate: INVALIDATE });
  const tooMany = ids.length > MAX_BULK;

  const submit = (req: TriageRequest) =>
    run.mutate(req, {
      onSuccess: (r) => {
        if (r.errors.length) toast.warning(bulkSummary(r));
        else toast.success(bulkSummary(r));
        setMode(null);
        setReason("");
        onClear();
      },
    });

  const dialogReq: TriageRequest | null =
    mode === "accept" ? triageBody("accepted_risk", reason, expires) : mode === "false_positive" ? triageBody("false_positive", reason, "") : mode === "assign" ? { assignee: assignee.trim() } : null;
  const error = dialogReq ? triageFormError(dialogReq) : undefined;

  return (
    <>
      <div className="flex flex-wrap items-center gap-2 border-b bg-primary/5 px-3 py-2" role="toolbar" aria-label={t("bulk.toolbarAria")}>
        <span className="text-sm font-medium tabular-nums">{t("bulk.selected", { n: ids.length })}</span>
        {tooMany && <span className="text-xs text-destructive">{t("bulk.tooMany", { max: MAX_BULK })}</span>}
        <div className="ml-auto flex flex-wrap gap-1.5">
          <Button size="sm" variant="outline" disabled={run.isPending || tooMany} onClick={() => submit({ state: "acknowledged" })}>
            <ClipboardCheck /> {t("bulk.acknowledge")}
          </Button>
          <Button size="sm" variant="outline" disabled={run.isPending || tooMany} onClick={() => setMode("accept")}>
            <ShieldCheck /> {t("bulk.acceptRisk")}
          </Button>
          <Button size="sm" variant="outline" disabled={run.isPending || tooMany} onClick={() => setMode("false_positive")}>
            <Ban /> {t("bulk.falsePositive")}
          </Button>
          <Button size="sm" variant="outline" disabled={run.isPending || tooMany} onClick={() => setMode("assign")}>
            <UserPlus /> {t("bulk.assign")}
          </Button>
          <Button size="sm" variant="ghost" onClick={onClear} aria-label={t("bulk.deselectAll")}>
            <X /> {t("bulk.deselect")}
          </Button>
        </div>
      </div>
      <Dialog open={mode != null} onOpenChange={(o) => !o && setMode(null)}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{mode === "accept" ? t("bulk.dlgAccept") : mode === "false_positive" ? t("bulk.dlgFalse") : t("bulk.dlgAssign")}</DialogTitle>
            <DialogDescription>
              {t("bulk.countFindings", { n: ids.length })}{" "}
              {mode === "accept" ? t("bulk.descAccept") : mode === "false_positive" ? t("bulk.descFalse") : t("bulk.descAssign")}
            </DialogDescription>
          </DialogHeader>
          <form
            className="space-y-3"
            onSubmit={(e) => {
              e.preventDefault();
              if (dialogReq && !error) submit(dialogReq);
            }}
          >
            {mode === "assign" ? (
              <AssigneeField value={assignee} onChange={setAssignee} id="bulk-assignee" />
            ) : mode ? (
              <ReasonFields
                state={mode === "accept" ? "accepted_risk" : "false_positive"}
                reason={reason}
                setReason={setReason}
                expires={expires}
                setExpires={setExpires}
                idPrefix="bulk"
              />
            ) : null}
            {error && <p className="text-xs text-destructive">{error}</p>}
            <DialogFooter>
              <Button type="submit" disabled={run.isPending || !!error}>
                {run.isPending && <Loader2 className="animate-spin" />} {t("bulk.apply")}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </>
  );
}
