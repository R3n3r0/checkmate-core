import { Link } from "react-router";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { ErrorState, RowsSkeleton } from "@/components/states";
import { useApproval } from "@/hooks/api";
import { APPROVAL_STATUS_KEY, VIA_KEY, expiresIn, expiresSoon, prettySummary, whoDecides } from "@/lib/approvals";
import { formatDate, timeAgo } from "@/lib/format";
import { cn } from "@/lib/utils";
import { useT } from "@/lib/i18n";
import { ApprovalBadge } from "./approval-badge";
import { DecisionPanel } from "./decision-panel";
import { RequesterNote } from "./requester-note";

export function ApprovalSheet({ id, onClose }: { id: number | null; onClose: () => void }) {
  const t = useT();
  const q = useApproval(id);
  const a = q.data;
  return (
    <Sheet open={id != null} onOpenChange={(o) => !o && onClose()}>
      <SheetContent className="w-full overflow-y-auto sm:max-w-lg">
        <SheetHeader>
          <SheetTitle>{a ? a.title : t("apr.requestFallback")}</SheetTitle>
          <SheetDescription>{a ? t("apr.requestN", { id: a.id, wf: a.workflow_name || t("apr.workflowFallback", { id: a.workflow_id }) }) : ""}</SheetDescription>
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
                    {t("apr.expiresWord")} {expiresIn(a.expires_at)}
                  </span>
                )}
                <Link className="ml-auto text-xs text-primary hover:underline" to={`/workflows/${a.workflow_id}`} title={t("apr.runInHistory", { id: a.run_id })}>
                  {t("apr.workflowRun", { id: a.run_id })}
                </Link>
              </div>
              {a.message && <p className="whitespace-pre-wrap">{a.message}</p>}
              {a.kind === "policy" && (
                <p className="rounded-md border border-sev-medium/40 bg-sev-medium/10 p-2 text-xs">
                  {t("apr.policyAskedPre")}{a.rule ? <> (regola <span className="font-mono">{a.rule}</span>)</> : null}
                  {a.iteration ? t("apr.policyIteration", { n: a.iteration }) : null}{t("apr.policyAskedPost")}
                  <RequesterNote requestedBy={a.requested_by} />
                </p>
              )}
              <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-xs">
                <dt className="text-muted-foreground">{t("apr.decides")}</dt>
                <dd>{whoDecides(a)}</dd>
                <dt className="text-muted-foreground">{t("apr.onTimeout")}</dt>
                <dd>{a.on_timeout === "fail" ? t("apr.timeoutFail") : t("apr.timeoutReject")}</dd>
                <dt className="text-muted-foreground">{t("apr.opened")}</dt>
                <dd title={formatDate(a.created_at)}>{timeAgo(a.created_at)}</dd>
                <dt className="text-muted-foreground">{t("apr.signedLinks")}</dt>
                <dd>{a.signed_links ? t("apr.signedYes") : t("apr.signedNo")}</dd>
              </dl>
              {a.summary && (
                <div>
                  <div className="mb-1 text-xs font-medium text-muted-foreground">{t("apr.dataToApprove")}</div>
                  <pre className="max-h-72 overflow-auto rounded-md border bg-muted/40 p-2 font-mono text-[11px] whitespace-pre-wrap">{prettySummary(a.summary)}</pre>
                </div>
              )}
              {a.status !== "pending" && (
                <div className="rounded-md border bg-muted/40 p-3 text-xs">
                  <div>
                    {APPROVAL_STATUS_KEY[a.status] ? t(APPROVAL_STATUS_KEY[a.status]) : a.status} {a.decided_by ? t("apr.by", { by: a.decided_by }) : ""} {VIA_KEY[a.decided_via ?? ""] ? t(VIA_KEY[a.decided_via ?? ""]) : ""}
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
