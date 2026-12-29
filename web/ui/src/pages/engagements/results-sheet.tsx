// Il pannello laterale con i risultati di un ingaggio: cosa impone a un run
// legato (soglia, perimetro, finestre) e l'elenco dei run legati.

import { Link } from "react-router";
import { AlertTriangle, ShieldCheck } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { EmptyState, ErrorState, RowsSkeleton } from "@/components/states";
import { RunStatusBadge } from "@/components/badges";
import { useEngagementResults } from "@/hooks/api";
import { ENGAGEMENT_STATUS_LABEL, livelloLabel } from "@/lib/engagements";
import { formatDate, timeAgo } from "@/lib/format";
import { cn } from "@/lib/utils";

export function ResultsSheet({ id, onClose }: { id: number | null; onClose: () => void }) {
  const q = useEngagementResults(id);
  const d = q.data;
  const versioneAttuale = d?.engagement.versione ?? 0;
  return (
    <Sheet open={id != null} onOpenChange={(o) => !o && onClose()}>
      <SheetContent className="w-full overflow-y-auto sm:max-w-xl">
        <SheetHeader>
          <SheetTitle>{d ? d.engagement.nome : "Risultati dell'ingaggio"}</SheetTitle>
          <SheetDescription>{d ? `Ingaggio #${d.engagement.id} · ${ENGAGEMENT_STATUS_LABEL[d.engagement.stato]} · v${d.engagement.versione}` : ""}</SheetDescription>
        </SheetHeader>
        <div className="space-y-4 px-4 pb-6 text-sm">
          {q.error ? (
            <ErrorState error={q.error} onRetry={() => q.refetch()} />
          ) : !d ? (
            <RowsSkeleton rows={4} />
          ) : (
            <>
              {(d.preview.avvisi ?? []).map((a, i) => (
                <p key={i} className="flex items-start gap-2 rounded-md border border-sev-medium/40 bg-sev-medium/10 p-2 text-xs">
                  <AlertTriangle className="mt-0.5 size-3.5 shrink-0 text-sev-medium" /> {a}
                </p>
              ))}
              <div>
                <div className="mb-1 flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
                  <ShieldCheck className="size-3.5" /> Cosa impone a un run legato
                </div>
                <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-xs">
                  <dt className="text-muted-foreground">Soglia</dt>
                  <dd>{livelloLabel(d.preview.livello)}</dd>
                  <dt className="text-muted-foreground">Perimetro</dt>
                  <dd className="font-mono break-words">{d.preview.targets.join(", ") || "—"}</dd>
                  <dt className="text-muted-foreground">Finestre</dt>
                  <dd className="font-mono break-words">{d.preview.finestre.join(" · ") || "a ogni ora"}</dd>
                </dl>
              </div>
              <div>
                <div className="mb-1 text-xs font-medium text-muted-foreground">Run legati ({d.runs.length})</div>
                {!d.runs.length ? (
                  <EmptyState title="Nessun run legato">I run che si legano a questo ingaggio compaiono qui, dal più recente.</EmptyState>
                ) : (
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead className="pl-0">Run</TableHead>
                        <TableHead>Stato</TableHead>
                        <TableHead className="hidden sm:table-cell">Avvio</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody className={cn(q.isFetching && "opacity-70")}>
                      {d.runs.map((r) => {
                        const superata = r.ingaggio_versione != null && r.ingaggio_versione < versioneAttuale;
                        return (
                          <TableRow key={r.id}>
                            <TableCell className="pl-0">
                              <Link className="font-medium text-primary hover:underline" to={`/runs/${r.id}`}>
                                run #{r.id}
                              </Link>
                              <div className="text-xs text-muted-foreground">
                                workflow #{r.workflow_id}
                                {r.ingaggio_versione ? <span className="ml-1">· v{r.ingaggio_versione}</span> : null}
                                {superata && (
                                  <Badge variant="outline" className="ml-2 border-sev-high/40 text-sev-high" title="Il run è partito con una versione dell'ingaggio ormai superata: l'approvazione del nodo è stata invalidata (§2.4)">
                                    ingaggio modificato dopo
                                  </Badge>
                                )}
                              </div>
                              {r.error && <div className="mt-0.5 max-w-80 truncate text-xs text-sev-critical" title={r.error}>{r.error}</div>}
                            </TableCell>
                            <TableCell>
                              <RunStatusBadge status={r.status} />
                            </TableCell>
                            <TableCell className="hidden text-xs whitespace-nowrap text-muted-foreground sm:table-cell" title={formatDate(r.started_at)}>
                              {timeAgo(r.started_at)}
                            </TableCell>
                          </TableRow>
                        );
                      })}
                    </TableBody>
                  </Table>
                )}
              </div>
            </>
          )}
        </div>
      </SheetContent>
    </Sheet>
  );
}
