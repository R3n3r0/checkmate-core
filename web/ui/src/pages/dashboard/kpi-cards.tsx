import { Link } from "react-router";
import { Card, CardContent, CardDescription, CardHeader } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { SEVERITIES, SEVERITY_CLASSES, SEVERITY_LABEL } from "@/lib/severity";
import { cn } from "@/lib/utils";
import type { DashboardSummary } from "@/api/types";
import type { Severity } from "@/api/types";

function KpiCard({ sev, value }: { sev: Severity; value: number }) {
  const c = SEVERITY_CLASSES[sev];
  return (
    <Link to={`/findings?severity=${sev}&status=open`} className="group">
      <Card className="relative gap-2 overflow-hidden py-4 transition-colors group-hover:border-foreground/20">
        <div className={cn("absolute inset-x-0 top-0 h-0.5", c.bg)} />
        <CardHeader className="px-4">
          <CardDescription className="flex items-center gap-1.5 text-xs">
            <span className={cn("size-2 rounded-full", c.dot)} />
            {SEVERITY_LABEL[sev]}
          </CardDescription>
        </CardHeader>
        <CardContent className="px-4">
          <div className="text-3xl font-semibold tabular-nums tracking-tight">{value}</div>
          <div className="text-[11px] text-muted-foreground" title="Senza rischi accettati e falsi positivi">
            aperti attivi
          </div>
        </CardContent>
      </Card>
    </Link>
  );
}

export function KpiGrid({ d }: { d: DashboardSummary | undefined }) {
  return (
    <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
      {SEVERITIES.map((s) => (d ? <KpiCard key={s} sev={s} value={d.open_by_severity?.[s] ?? 0} /> : <Skeleton key={s} className="h-28" />))}
    </div>
  );
}
