// Dettaglio di un finding in un pannello laterale: metadati, triage, evidenze,
// riferimenti e storia degli eventi.

import { ExternalLink } from "lucide-react";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { CriticalityBadge, FindingStatusBadge, OverdueBadge, OwnerTagChips, SeverityBadge, TriageBadge } from "@/components/badges";
import { ErrorState, RowsSkeleton } from "@/components/states";
import { JsonViewer } from "@/components/JsonViewer";
import { TriagePanel } from "@/components/FindingTriage";
import { useFinding } from "@/hooks/api";
import type { FindingEventType } from "@/api/types";
import { hostLabel } from "@/lib/hosts";
import { isCriticality } from "@/lib/assets";
import { formatDate, timeAgo } from "@/lib/format";
import { dueInfo } from "@/lib/sla";
import { cn } from "@/lib/utils";
import { useT } from "@/lib/i18n";

const EVENT_STYLE: Record<FindingEventType, { key: string; cls: string }> = {
  new: { key: "fnd.event.new", cls: "bg-sev-high" },
  resolved: { key: "fnd.event.resolved", cls: "bg-emerald-500" },
  changed: { key: "fnd.event.changed", cls: "bg-sev-low" },
  reopened: { key: "fnd.event.reopened", cls: "bg-sev-critical" },
};

export function FindingSheet({ id, onClose }: { id: number | null; onClose: () => void }) {
  const t = useT();
  const q = useFinding(id);
  const f = q.data;
  return (
    <Sheet open={id != null} onOpenChange={(o) => !o && onClose()}>
      <SheetContent className="w-full gap-0 overflow-y-auto sm:max-w-xl">
        <SheetHeader className="border-b">
          <div className="flex flex-wrap items-center gap-2 pr-6">
            {f && <SeverityBadge severity={f.severity} />}
            {f && <FindingStatusBadge status={f.status} />}
            {f && <TriageBadge state={f.triage_state} />}
            {f?.overdue && <OverdueBadge />}
            {f && <span className="font-mono text-xs text-muted-foreground">{f.kind} · {f.key}</span>}
          </div>
          <SheetTitle className="text-base leading-snug">{f?.title ?? t("nav.findings")}</SheetTitle>
          <SheetDescription className="font-mono">
            {f ? `${f.asset}${f.port ? `:${f.port}/${f.protocol ?? "tcp"}` : ""}` : " "}
          </SheetDescription>
        </SheetHeader>
        {q.error && <ErrorState error={q.error} className="m-4" />}
        {!f && !q.error && (
          <div className="p-4">
            <RowsSkeleton rows={5} />
          </div>
        )}
        {f && (
          <div className="space-y-6 p-4">
            {f.detail && <p className="text-sm leading-relaxed">{f.detail}</p>}

            <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-xs">
              <dt className="text-muted-foreground">{t("fnd.host")}</dt>
              <dd className="truncate font-mono" title={f.host ? t("fnd.assetOnHost", { asset: f.asset, host: f.host }) : t("fnd.assetNotHost")}>
                {hostLabel(f.host)}
              </dd>
              {f.host && (
                <>
                  <dt className="text-muted-foreground">{t("fnd.owner")}</dt>
                  <dd className="truncate">{f.owner || "—"}</dd>
                  <dt className="text-muted-foreground">{t("fnd.hostCriticality")}</dt>
                  <dd>{isCriticality(f.criticality) ? <CriticalityBadge criticality={f.criticality} /> : "—"}</dd>
                  <dt className="text-muted-foreground">{t("fnd.hostTags")}</dt>
                  <dd>{f.tags?.length ? <OwnerTagChips tags={f.tags} /> : "—"}</dd>
                </>
              )}
              <dt className="text-muted-foreground">{t("fnd.firstSeen")}</dt>
              <dd>{formatDate(f.first_seen)}</dd>
              <dt className="text-muted-foreground">{t("fnd.lastSeen")}</dt>
              <dd>{formatDate(f.last_seen)}</dd>
              <dt className="text-muted-foreground">{t("fnd.resolved")}</dt>
              <dd>{formatDate(f.resolved_at)}</dd>
              <dt className="text-muted-foreground">{t("fnd.slaDeadline")}</dt>
              <dd className={cn(f.overdue && "font-medium text-sev-critical")}>
                {f.due_at ? `${formatDate(f.due_at)}${dueInfo(f) ? ` · ${dueInfo(f)!.text}` : ""}` : t("common.none")}
              </dd>
              <dt className="text-muted-foreground">{t("fnd.workflowRun")}</dt>
              <dd className="font-mono">
                #{f.workflow_id} / #{f.last_run_id}
              </dd>
              <dt className="text-muted-foreground">{t("fnd.fingerprint")}</dt>
              <dd className="truncate font-mono" title={f.fingerprint}>
                {f.fingerprint}
              </dd>
            </dl>

            <TriagePanel f={f} />

            <section className="space-y-2">
              <h3 className="text-xs font-medium uppercase tracking-wider text-muted-foreground">{t("fnd.evidence")}</h3>
              {f.evidence && Object.keys(f.evidence).length ? <JsonViewer value={f.evidence} /> : <p className="text-xs text-muted-foreground">{t("fnd.noEvidence")}</p>}
            </section>

            {!!f.references?.length && (
              <section className="space-y-2">
                <h3 className="text-xs font-medium uppercase tracking-wider text-muted-foreground">{t("fnd.references")}</h3>
                <ul className="space-y-1">
                  {f.references.map((r) => (
                    <li key={r}>
                      <a href={/^https?:\/\//i.test(r) ? r : undefined} target="_blank" rel="noreferrer noopener" className="inline-flex items-center gap-1 break-all text-sm text-primary hover:underline">
                        {r} <ExternalLink className="size-3 shrink-0" />
                      </a>
                    </li>
                  ))}
                </ul>
              </section>
            )}

            <section className="space-y-3">
              <h3 className="text-xs font-medium uppercase tracking-wider text-muted-foreground">{t("fnd.history")}</h3>
              {!f.events?.length ? (
                <p className="text-xs text-muted-foreground">{t("fnd.noEvents")}</p>
              ) : (
                <ol className="relative ml-1.5 space-y-4 border-l pl-5">
                  {[...f.events]
                    .sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at))
                    .map((e) => {
                      const s = EVENT_STYLE[e.type] ?? { key: "", cls: "bg-muted-foreground" };
                      return (
                        <li key={e.id} className="relative">
                          <span className={cn("absolute top-1 -left-[26px] size-2.5 rounded-full ring-4 ring-background", s.cls)} />
                          <div className="flex flex-wrap items-center gap-2 text-sm">
                            <b className="font-medium">{s.key ? t(s.key) : e.type}</b>
                            <SeverityBadge severity={e.severity} />
                            <span className="font-mono text-xs text-muted-foreground">{t("fnd.runN", { id: e.run_id })}</span>
                          </div>
                          <div className="text-xs text-muted-foreground" title={formatDate(e.created_at)}>
                            {timeAgo(e.created_at)}
                          </div>
                        </li>
                      );
                    })}
                </ol>
              )}
            </section>
          </div>
        )}
      </SheetContent>
    </Sheet>
  );
}
