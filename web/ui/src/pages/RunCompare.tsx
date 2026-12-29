// Confronto fra due esecuzioni: cosa compare, cosa sparisce e cosa cambia
// dalla più vecchia (base) alla più recente (target), e i nodi affiancati.

import { Link, useSearchParams } from "react-router";
import { ArrowRight, GitCompare } from "lucide-react";
import { PageHeader } from "@/components/layout/AppShell";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { RunStatusBadge, SeverityBadge } from "@/components/badges";
import { DigestEvents, DigestStrip } from "@/components/RunDigestView";
import { ErrorState, RowsSkeleton } from "@/components/states";
import { useApiQuery } from "@/hooks/api";
import * as ep from "@/api/endpoints";
import type { RunFinding, RunRef } from "@/api/types";
import { formatDate, timeAgo } from "@/lib/format";
import { formatParams } from "@/lib/params";
import { orderPair } from "@/lib/runs";
import { formatDuration } from "@/features/flow/nodeview";
import { cn } from "@/lib/utils";

function RunCard({ r, label }: { r: RunRef; label: string }) {
  return (
    <Link to={`/runs/${r.id}`} className="block min-w-0 flex-1 rounded-lg border p-3 hover:bg-accent/50">
      <div className="text-[11px] font-medium text-muted-foreground uppercase">{label}</div>
      <div className="mt-1 flex items-center gap-2">
        <span className="font-mono text-sm">#{r.id}</span>
        <RunStatusBadge status={r.status} />
        <span className="ml-auto text-xs text-muted-foreground" title={formatDate(r.started_at)}>
          {timeAgo(r.started_at)}
        </span>
      </div>
      {r.params && <div className="mt-1 truncate font-mono text-[11px] text-muted-foreground">{formatParams(r.params)}</div>}
      <div className="mt-2 flex flex-wrap items-center gap-2">
        <span className="text-xs tabular-nums">{r.summary?.findings ?? "—"} finding</span>
        <DigestStrip d={r.summary} />
        <DigestEvents d={r.summary} />
      </div>
    </Link>
  );
}

function FindingList({ title, items, cls, empty }: { title: string; items: RunFinding[]; cls: string; empty: string }) {
  return (
    <section className="rounded-lg border">
      <h3 className={cn("border-b px-3 py-2 text-sm font-semibold", cls)}>
        {title} <span className="tabular-nums">({items.length})</span>
      </h3>
      {items.length ? (
        <ul className="max-h-96 divide-y overflow-y-auto">
          {items.map((f) => (
            <li key={f.fingerprint} className="flex items-start gap-2 px-3 py-2">
              <SeverityBadge severity={f.severity} />
              <div className="min-w-0">
                <div className="truncate text-sm" title={f.title}>{f.title}</div>
                <div className="truncate font-mono text-[11px] text-muted-foreground" title={f.asset}>{f.asset}</div>
              </div>
            </li>
          ))}
        </ul>
      ) : (
        <p className="px-3 py-4 text-xs text-muted-foreground">{empty}</p>
      )}
    </section>
  );
}

export default function RunCompare() {
  const [sp] = useSearchParams();
  const a = Number(sp.get("base"));
  const b = Number(sp.get("target"));
  const valid = a > 0 && b > 0 && a !== b;
  const { base, target } = orderPair(a, b);
  const q = useApiQuery(["run-compare", base, target], () => ep.compareRuns(base, target), { enabled: valid });

  const header = <PageHeader title="Confronto fra esecuzioni" description="Cosa cambia dalla più vecchia alla più recente: i finding comparsi, spariti e cambiati, e i nodi affiancati." />;
  if (!valid) return (<>{header}<ErrorState error={new Error("Servono due esecuzioni diverse: base e target nell'indirizzo.")} /></>);
  if (q.error) return (<>{header}<ErrorState error={q.error} /></>);
  if (!q.data) return (<>{header}<RowsSkeleton rows={8} /></>);
  const c = q.data;

  return (
    <>
      {header}
      <div className="mb-4 flex flex-col items-stretch gap-2 sm:flex-row sm:items-center">
        <RunCard r={c.base} label="Prima (base)" />
        <ArrowRight className="mx-auto size-4 shrink-0 rotate-90 text-muted-foreground sm:rotate-0" />
        <RunCard r={c.target} label="Dopo (target)" />
      </div>
      {c.base.workflow_id !== c.target.workflow_id && (
        <p className="mb-3 text-xs text-muted-foreground">Le due esecuzioni sono di workflow diversi: i finding si riconoscono dall'impronta, i nodi solo se sono gli stessi.</p>
      )}

      <div className="mb-4 grid grid-cols-2 gap-2 sm:grid-cols-4">
        {[
          { n: c.added.length ? `+${c.added.length}` : "0", l: "comparsi", cls: c.added.length ? "text-sev-high" : "" },
          { n: c.removed.length ? `−${c.removed.length}` : "0", l: "spariti", cls: c.removed.length ? "text-emerald-500" : "" },
          { n: String(c.changed.length), l: "cambiati", cls: c.changed.length ? "text-sev-medium" : "" },
          { n: String(c.unchanged), l: "invariati", cls: "" },
        ].map((x) => (
          <div key={x.l} className="rounded-lg border px-3 py-2">
            <div className={cn("text-2xl font-semibold tabular-nums", x.cls || "text-muted-foreground")}>{x.n}</div>
            <div className="text-xs text-muted-foreground">{x.l}</div>
          </div>
        ))}
      </div>
      {c.truncated && <p className="mb-3 text-xs text-muted-foreground">Elenchi troncati a 1000 finding ciascuno.</p>}

      <div className="mb-6 grid gap-3 lg:grid-cols-3">
        <FindingList title="Comparsi" items={c.added} cls="text-sev-high" empty="Nessun finding nuovo rispetto alla base." />
        <FindingList title="Spariti" items={c.removed} cls="text-emerald-500" empty="Nessun finding della base è sparito." />
        <section className="rounded-lg border">
          <h3 className="border-b px-3 py-2 text-sm font-semibold text-sev-medium">
            Cambiati <span className="tabular-nums">({c.changed.length})</span>
          </h3>
          {c.changed.length ? (
            <ul className="max-h-96 divide-y overflow-y-auto">
              {c.changed.map((x) => (
                <li key={x.after.fingerprint} className="space-y-1 px-3 py-2">
                  <div className="flex items-center gap-1.5">
                    <SeverityBadge severity={x.before.severity} />
                    <ArrowRight className="size-3 text-muted-foreground" />
                    <SeverityBadge severity={x.after.severity} />
                  </div>
                  {x.before.title !== x.after.title && <div className="truncate text-xs text-muted-foreground line-through" title={x.before.title}>{x.before.title}</div>}
                  <div className="truncate text-sm" title={x.after.title}>{x.after.title}</div>
                  <div className="truncate font-mono text-[11px] text-muted-foreground">{x.after.asset}</div>
                </li>
              ))}
            </ul>
          ) : (
            <p className="px-3 py-4 text-xs text-muted-foreground">Nessun finding ha cambiato gravità o titolo.</p>
          )}
        </section>
      </div>

      <section>
        <h3 className="mb-2 flex items-center gap-1.5 text-sm font-semibold">
          <GitCompare className="size-4" /> Nodi affiancati
        </h3>
        <div className="rounded-lg border">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="pl-3">Nodo</TableHead>
                <TableHead>Esito prima → dopo</TableHead>
                <TableHead className="hidden sm:table-cell">Durata</TableHead>
                <TableHead className="pr-3 text-right">Finding</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {c.nodes.map((n) => {
                const esito = n.base_status !== n.target_status;
                const delta = n.target_findings - n.base_findings;
                return (
                  <TableRow key={n.node_id} className={cn((esito || delta) && "bg-accent/30")}>
                    <TableCell className="pl-3">
                      <div className="font-medium">{n.name}</div>
                      {n.plugin_id && <div className="font-mono text-[11px] text-muted-foreground">{n.plugin_id}</div>}
                    </TableCell>
                    <TableCell>
                      <span className="inline-flex items-center gap-1.5">
                        {n.base_status ? <RunStatusBadge status={n.base_status} /> : <span className="text-xs text-muted-foreground">assente</span>}
                        <ArrowRight className="size-3 text-muted-foreground" />
                        {n.target_status ? <RunStatusBadge status={n.target_status} /> : <span className="text-xs text-muted-foreground">assente</span>}
                      </span>
                    </TableCell>
                    <TableCell className="hidden text-xs text-muted-foreground tabular-nums sm:table-cell">
                      {formatDuration(n.base_duration_ms) || "—"} → {formatDuration(n.target_duration_ms) || "—"}
                    </TableCell>
                    <TableCell className="pr-3 text-right text-xs tabular-nums">
                      {n.base_findings} → {n.target_findings}
                      {delta !== 0 && <span className={cn("ml-1.5", delta > 0 ? "text-sev-high" : "text-emerald-500")}>({delta > 0 ? `+${delta}` : delta})</span>}
                    </TableCell>
                  </TableRow>
                );
              })}
              {!c.nodes.length && (
                <TableRow>
                  <TableCell colSpan={4} className="py-6 text-center text-sm text-muted-foreground">
                    Nessun nodo in comune.
                  </TableCell>
                </TableRow>
              )}
            </TableBody>
          </Table>
        </div>
      </section>
    </>
  );
}
