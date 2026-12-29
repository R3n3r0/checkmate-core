// Triage dei finding nella console: il pannello del dettaglio (stato,
// assegnatario, commenti e storia) e la barra delle azioni in blocco della
// pagina Finding. Scrivere è per operator e admin; il viewer vede tutto in
// sola lettura. Le regole stanno in lib/triage.ts e, quelle vere, nel server.

import { ClipboardCheck } from "lucide-react";
import { TriageBadge } from "@/components/badges";
import { usePermissions } from "@/hooks/api";
import type { FindingDetail } from "@/api/types";
import { denyReason } from "@/lib/permissions";
import { formatDate, timeAgo } from "@/lib/format";
import { expiryText } from "@/lib/triage";
import { Comments } from "./finding-triage/comments";
import { History } from "./finding-triage/history";
import { TriageForm } from "./finding-triage/triage-form";

export { useMe } from "./finding-triage/use-me";
export { BulkTriageBar, bulkSummary } from "./finding-triage/bulk-triage-bar";

/** La sezione triage del dettaglio di un finding: stato attuale, form, commenti e storia. */
export function TriagePanel({ f }: { f: FindingDetail }) {
  const perms = usePermissions();
  const state = f.triage_state ?? "none";
  return (
    <div className="space-y-6">
      <section className="space-y-3">
        <h3 className="flex items-center gap-1.5 text-xs font-medium uppercase tracking-wider text-muted-foreground">
          <ClipboardCheck className="size-3.5" /> Triage
        </h3>
        <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-xs">
          <dt className="text-muted-foreground">Stato</dt>
          <dd>
            <TriageBadge state={state} showNone />
          </dd>
          {f.triage_reason && (
            <>
              <dt className="text-muted-foreground">Motivo</dt>
              <dd className="whitespace-pre-wrap break-words">{f.triage_reason}</dd>
            </>
          )}
          {state === "accepted_risk" && (
            <>
              <dt className="text-muted-foreground">Scadenza</dt>
              <dd>{expiryText(f.triage_expires_at)}</dd>
            </>
          )}
          <dt className="text-muted-foreground">Assegnatario</dt>
          <dd className="truncate">{f.assignee || "—"}</dd>
          {f.triage_updated_at && (
            <>
              <dt className="text-muted-foreground">Ultima modifica</dt>
              <dd title={formatDate(f.triage_updated_at)}>
                {f.triage_updated_by || "—"} · {timeAgo(f.triage_updated_at)}
              </dd>
            </>
          )}
        </dl>
        {perms.write ? (
          // La key riparte dal finding salvato dopo ogni modifica.
          <TriageForm key={`${f.id}-${f.triage_updated_at ?? ""}`} f={f} />
        ) : (
          <p className="text-xs text-muted-foreground">{denyReason(perms, "write")}</p>
        )}
      </section>
      <Comments f={f} canWrite={perms.write} why={denyReason(perms, "write")} />
      <History id={f.id} />
    </div>
  );
}
