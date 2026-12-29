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

const EVENT_LABEL: Record<FindingEventType, { label: string; cls: string }> = {
  new: { label: "Comparso", cls: "bg-sev-high" },
  resolved: { label: "Risolto", cls: "bg-emerald-500" },
  changed: { label: "Cambiato", cls: "bg-sev-low" },
  reopened: { label: "Riaperto", cls: "bg-sev-critical" },
};

export function FindingSheet({ id, onClose }: { id: number | null; onClose: () => void }) {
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
          <SheetTitle className="text-base leading-snug">{f?.title ?? "Finding"}</SheetTitle>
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
              <dt className="text-muted-foreground">Host</dt>
              <dd className="truncate font-mono" title={f.host ? `Asset ${f.asset} sull'host ${f.host}` : "L'asset non è un host"}>
                {hostLabel(f.host)}
              </dd>
              {f.host && (
                <>
                  <dt className="text-muted-foreground">Proprietario</dt>
                  <dd className="truncate">{f.owner || "—"}</dd>
                  <dt className="text-muted-foreground">Criticità host</dt>
                  <dd>{isCriticality(f.criticality) ? <CriticalityBadge criticality={f.criticality} /> : "—"}</dd>
                  <dt className="text-muted-foreground">Tag host</dt>
                  <dd>{f.tags?.length ? <OwnerTagChips tags={f.tags} /> : "—"}</dd>
                </>
              )}
              <dt className="text-muted-foreground">Prima vista</dt>
              <dd>{formatDate(f.first_seen)}</dd>
              <dt className="text-muted-foreground">Ultima vista</dt>
              <dd>{formatDate(f.last_seen)}</dd>
              <dt className="text-muted-foreground">Risolto</dt>
              <dd>{formatDate(f.resolved_at)}</dd>
              <dt className="text-muted-foreground">Scadenza SLA</dt>
              <dd className={cn(f.overdue && "font-medium text-sev-critical")}>
                {f.due_at ? `${formatDate(f.due_at)}${dueInfo(f) ? ` · ${dueInfo(f)!.text}` : ""}` : "nessuna"}
              </dd>
              <dt className="text-muted-foreground">Workflow / run</dt>
              <dd className="font-mono">
                #{f.workflow_id} / #{f.last_run_id}
              </dd>
              <dt className="text-muted-foreground">Fingerprint</dt>
              <dd className="truncate font-mono" title={f.fingerprint}>
                {f.fingerprint}
              </dd>
            </dl>

            <TriagePanel f={f} />

            <section className="space-y-2">
              <h3 className="text-xs font-medium uppercase tracking-wider text-muted-foreground">Evidenze</h3>
              {f.evidence && Object.keys(f.evidence).length ? <JsonViewer value={f.evidence} /> : <p className="text-xs text-muted-foreground">Nessuna evidenza allegata.</p>}
            </section>

            {!!f.references?.length && (
              <section className="space-y-2">
                <h3 className="text-xs font-medium uppercase tracking-wider text-muted-foreground">Riferimenti</h3>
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
              <h3 className="text-xs font-medium uppercase tracking-wider text-muted-foreground">Storia</h3>
              {!f.events?.length ? (
                <p className="text-xs text-muted-foreground">Nessun evento.</p>
              ) : (
                <ol className="relative ml-1.5 space-y-4 border-l pl-5">
                  {[...f.events]
                    .sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at))
                    .map((e) => {
                      const s = EVENT_LABEL[e.type] ?? { label: e.type, cls: "bg-muted-foreground" };
                      return (
                        <li key={e.id} className="relative">
                          <span className={cn("absolute top-1 -left-[26px] size-2.5 rounded-full ring-4 ring-background", s.cls)} />
                          <div className="flex flex-wrap items-center gap-2 text-sm">
                            <b className="font-medium">{s.label}</b>
                            <SeverityBadge severity={e.severity} />
                            <span className="font-mono text-xs text-muted-foreground">run #{e.run_id}</span>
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
