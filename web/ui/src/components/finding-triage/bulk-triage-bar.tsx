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
import { ReasonFields, AssigneeField } from "./fields";
import { INVALIDATE } from "./use-me";

type BulkMode = "accept" | "false_positive" | "assign" | null;

/** Riepilogo di una modifica in blocco per il toast. */
export function bulkSummary(r: BulkTriageResult): string {
  const parts = [`${r.updated} aggiornati`];
  if (r.unchanged) parts.push(`${r.unchanged} già così`);
  if (r.errors.length) parts.push(`${r.errors.length} rifiutati (${r.errors[0].error})`);
  return parts.join(", ");
}

/**
 * Barra delle azioni sui finding selezionati: prendi in carico, accetta il
 * rischio, falso positivo, assegna. Le ultime tre aprono un dialog per motivo,
 * scadenza o assegnatario.
 */
export function BulkTriageBar({ ids, onClear }: { ids: number[]; onClear: () => void }) {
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
      <div className="flex flex-wrap items-center gap-2 border-b bg-primary/5 px-3 py-2" role="toolbar" aria-label="Azioni sui finding selezionati">
        <span className="text-sm font-medium tabular-nums">{ids.length} selezionati</span>
        {tooMany && <span className="text-xs text-destructive">al massimo {MAX_BULK} per volta</span>}
        <div className="ml-auto flex flex-wrap gap-1.5">
          <Button size="sm" variant="outline" disabled={run.isPending || tooMany} onClick={() => submit({ state: "acknowledged" })}>
            <ClipboardCheck /> Prendi in carico
          </Button>
          <Button size="sm" variant="outline" disabled={run.isPending || tooMany} onClick={() => setMode("accept")}>
            <ShieldCheck /> Accetta rischio
          </Button>
          <Button size="sm" variant="outline" disabled={run.isPending || tooMany} onClick={() => setMode("false_positive")}>
            <Ban /> Falso positivo
          </Button>
          <Button size="sm" variant="outline" disabled={run.isPending || tooMany} onClick={() => setMode("assign")}>
            <UserPlus /> Assegna
          </Button>
          <Button size="sm" variant="ghost" onClick={onClear} aria-label="Deseleziona tutto">
            <X /> Deseleziona
          </Button>
        </div>
      </div>
      <Dialog open={mode != null} onOpenChange={(o) => !o && setMode(null)}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>{mode === "accept" ? "Accetta il rischio" : mode === "false_positive" ? "Segna come falso positivo" : "Assegna"}</DialogTitle>
            <DialogDescription>
              {ids.length} finding.{" "}
              {mode === "accept"
                ? "Escono dai conteggi degli aperti e dalle scadenze SLA fino alla scadenza, anche se un run li risolve e poi li ritrova."
                : mode === "false_positive"
                  ? "Escono dai conteggi degli aperti e dalle scadenze SLA; restano visibili con il filtro «Ogni triage»."
                  : "Vuoto toglie l'assegnatario."}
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
                {run.isPending && <Loader2 className="animate-spin" />} Applica
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </>
  );
}
