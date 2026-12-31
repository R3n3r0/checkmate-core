import { useState } from "react";
import { ChevronLeft, ChevronRight } from "lucide-react";
import { PageHeader } from "@/components/layout/AppShell";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { EmptyState, ErrorState, RowsSkeleton } from "@/components/states";
import { useAudit } from "@/hooks/api";
import { formatDate, timeAgo } from "@/lib/format";
import { cn } from "@/lib/utils";
import { useT } from "@/lib/i18n";

const SIZE = 30;

const METHOD: Record<string, string> = {
  GET: "text-muted-foreground",
  POST: "text-sev-low",
  PUT: "text-sev-medium",
  DELETE: "text-sev-critical",
};

function statusCls(s: number) {
  if (s >= 500) return "text-sev-critical";
  if (s === 401 || s === 403) return "text-sev-high";
  if (s >= 400) return "text-sev-medium";
  return "text-emerald-500";
}

export default function Audit() {
  const t = useT();
  const [page, setPage] = useState(1);
  const q = useAudit(page, SIZE);
  const pages = Math.max(1, Math.ceil((q.data?.total ?? 0) / SIZE));
  return (
    <>
      <PageHeader title={t("nav.audit")} description={t("aud.subtitle")} />
      <Card className="gap-0 overflow-hidden p-0">
        {q.error ? (
          <ErrorState error={q.error} onRetry={() => q.refetch()} className="m-3" />
        ) : !q.data ? (
          <div className="p-3">
            <RowsSkeleton rows={10} />
          </div>
        ) : !q.data.items.length ? (
          <EmptyState title={t("aud.empty")} className="m-3" />
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="pl-4">{t("aud.when")}</TableHead>
                <TableHead>{t("aud.request")}</TableHead>
                <TableHead>{t("aud.status")}</TableHead>
                <TableHead className="hidden sm:table-cell">{t("aud.who")}</TableHead>
                <TableHead className="hidden md:table-cell">{t("aud.object")}</TableHead>
                <TableHead className="hidden pr-4 md:table-cell">{t("aud.origin")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody className={cn(q.isPlaceholderData && "opacity-60")}>
              {q.data.items.map((a) => (
                <TableRow key={a.id}>
                  <TableCell className="pl-4 text-xs whitespace-nowrap" title={formatDate(a.at)}>
                    {timeAgo(a.at)}
                  </TableCell>
                  <TableCell className="max-w-0 w-full font-mono text-xs">
                    <span className={cn("mr-2 font-semibold", METHOD[a.method] ?? "")}>{a.method}</span>
                    <span className="break-all">{a.path}</span>
                  </TableCell>
                  <TableCell className={cn("font-mono text-xs font-medium", statusCls(a.status))}>{a.status}</TableCell>
                  <TableCell className="hidden text-xs sm:table-cell">
                    <div>{a.role || "—"}</div>
                    {a.user && <div className="max-w-48 truncate text-muted-foreground" title={a.user}>{a.user}</div>}
                  </TableCell>
                  <TableCell className="hidden font-mono text-xs text-muted-foreground md:table-cell">{a.target_id || "—"}</TableCell>
                  <TableCell className="hidden pr-4 font-mono text-xs text-muted-foreground md:table-cell">{a.remote_addr}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
        <div className="flex items-center justify-between border-t px-4 py-2 text-xs text-muted-foreground">
          <span>
            {t("aud.footer", { total: q.data?.total ?? 0, page, pages })}
          </span>
          <div className="flex gap-1">
            <Button variant="outline" size="icon" className="size-8" disabled={page <= 1} onClick={() => setPage(page - 1)} aria-label={t("aud.prevPage")}>
              <ChevronLeft />
            </Button>
            <Button variant="outline" size="icon" className="size-8" disabled={page >= pages} onClick={() => setPage(page + 1)} aria-label={t("aud.nextPage")}>
              <ChevronRight />
            </Button>
          </div>
        </div>
      </Card>
    </>
  );
}
