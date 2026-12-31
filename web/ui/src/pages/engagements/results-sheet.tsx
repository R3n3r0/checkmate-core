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
import { ENGAGEMENT_STATUS_KEY, livelloLabel } from "@/lib/engagements";
import { formatDate, timeAgo } from "@/lib/format";
import { cn } from "@/lib/utils";
import { useT } from "@/lib/i18n";

export function ResultsSheet({ id, onClose }: { id: number | null; onClose: () => void }) {
  const t = useT();
  const q = useEngagementResults(id);
  const d = q.data;
  const versioneAttuale = d?.engagement.versione ?? 0;
  return (
    <Sheet open={id != null} onOpenChange={(o) => !o && onClose()}>
      <SheetContent className="w-full overflow-y-auto sm:max-w-xl">
        <SheetHeader>
          <SheetTitle>{d ? d.engagement.nome : t("eng.resultsFallback")}</SheetTitle>
          <SheetDescription>{d ? t("eng.resultsDesc", { id: d.engagement.id, status: t(ENGAGEMENT_STATUS_KEY[d.engagement.stato]), v: d.engagement.versione }) : ""}</SheetDescription>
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
                  <ShieldCheck className="size-3.5" /> {t("eng.imposes")}
                </div>
                <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-xs">
                  <dt className="text-muted-foreground">{t("eng.threshold")}</dt>
                  <dd>{livelloLabel(d.preview.livello)}</dd>
                  <dt className="text-muted-foreground">{t("eng.perimeterWord")}</dt>
                  <dd className="font-mono break-words">{d.preview.targets.join(", ") || "—"}</dd>
                  <dt className="text-muted-foreground">{t("eng.windowsWord")}</dt>
                  <dd className="font-mono break-words">{d.preview.finestre.join(" · ") || t("eng.everyHour")}</dd>
                </dl>
              </div>
              <div>
                <div className="mb-1 text-xs font-medium text-muted-foreground">{t("eng.boundRuns", { n: d.runs.length })}</div>
                {!d.runs.length ? (
                  <EmptyState title={t("eng.noBoundRuns")}>{t("eng.noBoundRunsHint")}</EmptyState>
                ) : (
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead className="pl-0">{t("eng.col.run")}</TableHead>
                        <TableHead>{t("eng.col.status")}</TableHead>
                        <TableHead className="hidden sm:table-cell">{t("eng.col.started")}</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody className={cn(q.isFetching && "opacity-70")}>
                      {d.runs.map((r) => {
                        const superata = r.ingaggio_versione != null && r.ingaggio_versione < versioneAttuale;
                        return (
                          <TableRow key={r.id}>
                            <TableCell className="pl-0">
                              <Link className="font-medium text-primary hover:underline" to={`/runs/${r.id}`}>
                                {t("eng.runN", { id: r.id })}
                              </Link>
                              <div className="text-xs text-muted-foreground">
                                {t("eng.workflowN", { id: r.workflow_id })}
                                {r.ingaggio_versione ? <span className="ml-1">· v{r.ingaggio_versione}</span> : null}
                                {superata && (
                                  <Badge variant="outline" className="ml-2 border-sev-high/40 text-sev-high" title={t("eng.engChangedTip")}>
                                    {t("eng.engChangedAfter")}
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
