import { Link } from "react-router";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { ErrorState, RowsSkeleton } from "@/components/states";
import { useApproval } from "@/hooks/api";
import { APPROVAL_LABEL, VIA_LABEL, expiresIn, expiresSoon, prettySummary, whoDecides } from "@/lib/approvals";
import { formatDate, timeAgo } from "@/lib/format";
import { cn } from "@/lib/utils";
import { ApprovalBadge } from "./approval-badge";
import { DecisionPanel } from "./decision-panel";
import { RequesterNote } from "./requester-note";

export function ApprovalSheet({ id, onClose }: { id: number | null; onClose: () => void }) {
  const q = useApproval(id);
  const a = q.data;
  return (
    <Sheet open={id != null} onOpenChange={(o) => !o && onClose()}>
      <SheetContent className="w-full overflow-y-auto sm:max-w-lg">
        <SheetHeader>
          <SheetTitle>{a ? a.title : "Richiesta di approvazione"}</SheetTitle>
          <SheetDescription>{a ? `Richiesta #${a.id} · ${a.workflow_name || `workflow ${a.workflow_id}`}` : ""}</SheetDescription>
        </SheetHeader>
        <div className="space-y-4 px-4 pb-6 text-sm">
          {q.error ? (
            <ErrorState error={q.error} onRetry={() => q.refetch()} />
          ) : !a ? (
            <RowsSkeleton rows={4} />
          ) : (
            <>
              <div className="flex flex-wrap items-center gap-2">
                <ApprovalBadge status={a.status} />
                {a.status === "pending" && (
                  <span className={cn("text-xs", expiresSoon(a.expires_at) ? "text-sev-high" : "text-muted-foreground")} title={formatDate(a.expires_at)}>
                    scade {expiresIn(a.expires_at)}
                  </span>
                )}
                <Link className="ml-auto text-xs text-primary hover:underline" to={`/workflows/${a.workflow_id}`} title={`Il run #${a.run_id} è nello storico del workflow`}>
                  Workflow · run #{a.run_id}
                </Link>
              </div>
              {a.message && <p className="whitespace-pre-wrap">{a.message}</p>}
              {a.kind === "policy" && (
                <p className="rounded-md border border-sev-medium/40 bg-sev-medium/10 p-2 text-xs">
                  Chiesta dalla policy{a.rule ? <> (regola <span className="font-mono">{a.rule}</span>)</> : null} prima che il nodo parta
                  {a.iteration ? <>, giro {a.iteration}</> : null}: approvata, il nodo parte; rifiutata o scaduta, il nodo fallisce. Vale solo per questo run e per questa config e questi bersagli.
                  <RequesterNote requestedBy={a.requested_by} />
                </p>
              )}
              <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-xs">
                <dt className="text-muted-foreground">Decide</dt>
                <dd>{whoDecides(a)}</dd>
                <dt className="text-muted-foreground">Alla scadenza</dt>
                <dd>{a.on_timeout === "fail" ? "il nodo fallisce e il run è FAILED" : "vale come un rifiuto"}</dd>
                <dt className="text-muted-foreground">Aperta</dt>
                <dd title={formatDate(a.created_at)}>{timeAgo(a.created_at)}</dd>
                <dt className="text-muted-foreground">Link firmati</dt>
                <dd>{a.signed_links ? "sì: si decide anche dall'email, senza login" : "no"}</dd>
              </dl>
              {a.summary && (
                <div>
                  <div className="mb-1 text-xs font-medium text-muted-foreground">Dati da approvare</div>
                  <pre className="max-h-72 overflow-auto rounded-md border bg-muted/40 p-2 font-mono text-[11px] whitespace-pre-wrap">{prettySummary(a.summary)}</pre>
                </div>
              )}
              {a.status !== "pending" && (
                <div className="rounded-md border bg-muted/40 p-3 text-xs">
                  <div>
                    {APPROVAL_LABEL[a.status]} {a.decided_by ? `da ${a.decided_by}` : ""} {VIA_LABEL[a.decided_via ?? ""] ?? ""}
                    {a.decided_at && <span title={formatDate(a.decided_at)}> · {timeAgo(a.decided_at)}</span>}
                  </div>
                  {a.comment && <p className="mt-1 whitespace-pre-wrap text-muted-foreground">«{a.comment}»</p>}
                </div>
              )}
              <DecisionPanel a={a} onDone={onClose} />
            </>
          )}
        </div>
      </SheetContent>
    </Sheet>
  );
}
