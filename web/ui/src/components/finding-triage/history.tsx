// La storia del triage di un finding: linea del tempo delle decisioni.
import { TriageBadge } from "@/components/badges";
import { ErrorState } from "@/components/states";
import { useTriageHistory } from "@/hooks/api";
import { CAUSE_KEY } from "@/lib/triage";
import { formatDate, timeAgo } from "@/lib/format";
import { cn } from "@/lib/utils";
import { useT } from "@/lib/i18n";

export function History({ id }: { id: number }) {
  const t = useT();
  const q = useTriageHistory(id);
  return (
    <section className="space-y-3">
      <h3 className="text-xs font-medium uppercase tracking-wider text-muted-foreground">{t("th.title")}</h3>
      {q.error ? (
        <ErrorState error={q.error} onRetry={() => q.refetch()} />
      ) : !q.data ? (
        <p className="text-xs text-muted-foreground">{t("common.loading")}</p>
      ) : !q.data.length ? (
        <p className="text-xs text-muted-foreground">{t("th.noDecisions")}</p>
      ) : (
        <ol className="relative ml-1.5 space-y-4 border-l pl-5">
          {q.data.map((e) => (
            <li key={e.id} className="relative">
              <span className={cn("absolute top-1 -left-[26px] size-2.5 rounded-full ring-4 ring-background", e.actor === "sistema" ? "bg-muted-foreground" : "bg-primary")} />
              <div className="flex flex-wrap items-center gap-1.5 text-sm">
                {e.from_state !== e.to_state ? (
                  <>
                    <TriageBadge state={e.from_state} showNone />
                    <span className="text-muted-foreground">→</span>
                    <TriageBadge state={e.to_state} showNone />
                  </>
                ) : (
                  <span className="font-medium">{t("th.assigneeChanged")}</span>
                )}
                {CAUSE_KEY[e.cause] && (
                  <span className="text-xs text-muted-foreground">
                    {e.run_id ? t("th.causeRun", { cause: t(CAUSE_KEY[e.cause]), id: e.run_id }) : t("th.cause", { cause: t(CAUSE_KEY[e.cause]) })}
                  </span>
                )}
              </div>
              {e.from_assignee !== e.to_assignee && (
                <div className="text-xs text-muted-foreground">
                  {t("th.assigneeLine", { from: e.from_assignee || t("th.nobody"), to: e.to_assignee || t("th.nobody") })}
                </div>
              )}
              {e.reason && <p className="mt-0.5 text-xs whitespace-pre-wrap break-words">{e.reason}</p>}
              {e.to_state === "accepted_risk" && e.expires_at && <div className="text-xs text-muted-foreground">{t("th.expiry", { date: formatDate(e.expires_at) })}</div>}
              <div className="text-xs text-muted-foreground" title={formatDate(e.created_at)}>
                {e.actor || "—"} · {timeAgo(e.created_at)}
              </div>
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}
